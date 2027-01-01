//! Cryptographic posture — `classical`, `hybrid` or `pq` — and the plan of a
//! posture change (`vta/dids/_shared/0.5` CONVENTIONS §21;
//! `vta/dids/posture/set/1.0`).
//!
//! Pure: [`plan`] reads a base document and a target posture and says, role by
//! role, which keys a change mints, carries and retires, which DIDComm
//! `accept` lists it rewrites, whether it turns pre-rotation on and what it
//! declares. Nothing is minted here. The VTA mints the keys a plan names (for
//! an identity that is not its own, `vta-service`'s `key_roles_posture`; for
//! its own identity, `own_raise::apply_own_role_change`, which recomputes the
//! plan from the document it holds and never takes a serialised one from a
//! request), then [`render_change`] writes the next document.
//!
//! **The operational ML-DSA-65 key** ([`PLAN_OPERATIONAL_ML_DSA`], on) is
//! minted under `authentication`. It signs "Trust Task request and response
//! proofs, TSP signatures, audit checkpoints" (§21.2), not TSP alone:
//! VTI-KEY-223 asks for a post-quantum key in `operational`, beside the
//! classical one, "wherever it signs messages or Trust Task requests and
//! replies under a binding that defines one". §21.5 says what a `hybrid` or
//! `pq` identity then does:
//!
//! - Trust Task proofs it signs: "a proof set: Ed25519 and ML-DSA-65";
//! - Trust Task proofs it verifies, at `hybrid`: "requires the ML-DSA proof
//!   wherever the signer publishes an ML-DSA key"; at `pq` it "also refuses a
//!   signer that publishes no post-quantum key".
//!
//! That is the framework's published-algorithm rule (SPEC §4.7.4), for either
//! relationship. VTI-KEY-222, which states it for attestation artefacts, does
//! not limit it to them.
//!
//! **What the workspace does today is less.** The VTA's own identity signs
//! every reply with a proof set once its DID lists the key
//! (`vta/contexts/secrets/2.0` *Conformance* item 10; `vta-service`'s
//! `trust_tasks::sign_response`). Other signers still send requests with one
//! Ed25519 proof, and `vta_sdk::trust_task_proof` requires the ML-DSA proof
//! only of a signer that declares `pq`, whatever the verifier's own posture.
//! A `hybrid` recipient that applies §21.5 refuses such a request, so signers
//! come first, then the verifier.
//!
//! **The `mlkem768x25519` TSP key** (`keys/_shared/0.5` §10; §21.3, §21.6):
//! a `hybrid` or `pq` change to a document with a `TSPTransport` service mints
//! one `messaging` key of this type, and the rendered document names it in
//! every TSP service's `encryptionKey` ([`TSP_ENCRYPTION_KEY_MEMBER`]), so a
//! sender finds one TSP key beside the X25519 key DIDComm needs. Going down to
//! `classical` retires it with the other post-quantum keys, and the member is
//! removed.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use vta_sdk::did_templates::PQ_HYBRID_ACCEPT;
use vta_sdk::key_assurance::KeyAssuranceLevel;
use vta_sdk::specs::vta::dids::create::v1_5::{IdentityKeyRole, KeyType};

use crate::add::{AddKeyError, held_keys};
use crate::identity::{check_key_role_identity, is_single_key_identity};
use crate::registry::ROLES;
use crate::render::{
    Assurance, RenderError, RoleKey, fragment_for, key_type_of_multikey, public_key_multibase,
    render,
};

/// Whether a `hybrid` or `pq` plan mints the operational ML-DSA-65 key of
/// suite `2026` (§21.2 item 1), under `authentication` (VTI-KEY-223): the
/// key of the ML-DSA proof in a Trust Task proof set, and of TSP signatures
/// (§21.5; the module documentation says which signers send a set today).
/// Turning it off again is this one line, and leaves `hybrid` undeclared.
pub const PLAN_OPERATIONAL_ML_DSA: bool = true;

/// `vta/dids:postureUnsupported` (CONVENTIONS §17, §21).
pub const POSTURE_UNSUPPORTED: &str = "vta/dids:postureUnsupported";
/// `vta/dids:ownIdentityClassical` (CONVENTIONS §21.5).
pub const OWN_IDENTITY_CLASSICAL: &str = "vta/dids:ownIdentityClassical";
/// `vta/dids:pqRequired` (CONVENTIONS §21.5).
pub const PQ_REQUIRED: &str = "vta/dids:pqRequired";

/// The JSON-LD term of `cryptoPosture` (§21.1).
pub fn crypto_posture_term() -> Value {
    json!({ "@id": "https://w3id.org/vti#cryptoPosture" })
}

/// The DIDComm v2 profile a classical sender speaks.
pub const DIDCOMM_V2: &str = "didcomm/v2";
/// The Trust Spanning Protocol service type (§21.3).
pub const TSP_SERVICE_TYPE: &str = "TSPTransport";
/// The DIDComm messaging service type.
pub const DIDCOMM_SERVICE_TYPE: &str = "DIDCommMessaging";
/// The member of a TSP service naming the key TSP encrypts to
/// (`vta/dids/_shared/0.5` §21.6 item 2).
pub const TSP_ENCRYPTION_KEY_MEMBER: &str = "encryptionKey";

/// A cryptographic posture (§21; `CryptoPosture`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum CryptoPosture {
    /// Classical algorithms only; the posture of every identity that declares
    /// none.
    Classical,
    /// Post-quantum keys beside the classical ones; classical peers still
    /// served.
    Hybrid,
    /// The hybrid keys, and only the post-quantum DIDComm profile accepted.
    Pq,
}

impl CryptoPosture {
    /// The wire name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Classical => "classical",
            Self::Hybrid => "hybrid",
            Self::Pq => "pq",
        }
    }

    /// Whether the posture holds the post-quantum suite.
    pub fn is_post_quantum(self) -> bool {
        !matches!(self, Self::Classical)
    }
}

impl std::fmt::Display for CryptoPosture {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for CryptoPosture {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        match s {
            "classical" => Ok(Self::Classical),
            "hybrid" => Ok(Self::Hybrid),
            "pq" => Ok(Self::Pq),
            other => Err(format!(
                "`{other}` is not a posture: classical, hybrid or pq"
            )),
        }
    }
}

/// One key a plan names. A key to mint has no identifier, key or path until
/// it is minted; the minter fills them in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct PlannedKey {
    /// Its algorithm.
    pub key_type: KeyType,
    /// Its absolute verification method id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification_method: Option<String>,
    /// Its `publicKeyMultibase`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key_multibase: Option<String>,
    /// Its recorded derivation path, where the caller read or minted it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub derivation_path: Option<String>,
}

impl PlannedKey {
    /// A key to mint.
    pub fn to_mint(key_type: KeyType) -> Self {
        Self {
            key_type,
            verification_method: None,
            public_key_multibase: None,
            derivation_path: None,
        }
    }

    /// A key the document already lists.
    pub fn held(
        key_type: KeyType,
        verification_method: String,
        public_key_multibase: String,
    ) -> Self {
        Self {
            key_type,
            verification_method: Some(verification_method),
            public_key_multibase: Some(public_key_multibase),
            derivation_path: None,
        }
    }
}

/// What a change does to one role.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct RoleChange {
    /// The role.
    pub role: IdentityKeyRole,
    /// Fresh keys. Moving up never brings a retired key back (§21.7 item 3).
    pub mint: Vec<PlannedKey>,
    /// Keys that stay, or that a raise moves into the role.
    pub carry: Vec<PlannedKey>,
    /// Keys retired for good (§21.7 item 3).
    pub retire: Vec<PlannedKey>,
}

/// One DIDComm service's `accept` list after the change (§21.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct AcceptChange {
    /// The service's `id`, as the document has it.
    pub service: String,
    /// The whole list after the change.
    pub accept: Vec<String>,
}

/// The plan of a posture change: one version (§21.7 item 1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct RoleKeyChange {
    /// The identity.
    pub did: String,
    /// The version the plan was computed against.
    pub base_version_id: String,
    /// The base version's posture, declared then capped (§21.1 item 3).
    pub from: CryptoPosture,
    /// The posture asked for.
    pub to: CryptoPosture,
    /// `Some(2)` when a level-1 identity is raised in place (§21.7 item 2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raise_to: Option<u8>,
    /// The roles touched, in registry order.
    pub roles: Vec<RoleChange>,
    /// Whether the entry reveals the committed update key and commits a
    /// fresh one: every entry of a key-role identity under did:webvh.
    pub rotate_update_key: bool,
    /// Whether this change turns pre-rotation on (§21.3).
    pub require_pre_rotation: bool,
    /// The DIDComm services whose `accept` list changes.
    pub accept: Vec<AcceptChange>,
    /// `cryptoPosture` after the change; `None` declares nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub declaration: Option<CryptoPosture>,
    /// Whether the base version declares a posture.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub declared_before: Option<CryptoPosture>,
}

impl RoleKeyChange {
    /// Whether the change changes nothing: the posture is already held and
    /// declared as it would be (posture/set: an empty preview).
    pub fn is_empty(&self) -> bool {
        self.raise_to.is_none()
            && !self.require_pre_rotation
            && self.accept.is_empty()
            && self.declaration == self.declared_before
            && self
                .roles
                .iter()
                .all(|r| r.mint.is_empty() && r.retire.is_empty())
    }

    /// Every key to mint, with its role.
    pub fn mints(&self) -> impl Iterator<Item = (IdentityKeyRole, &PlannedKey)> {
        self.roles
            .iter()
            .flat_map(|r| r.mint.iter().map(move |k| (r.role, k)))
    }

    /// Every key retired, with its role.
    pub fn retirements(&self) -> impl Iterator<Item = (IdentityKeyRole, &PlannedKey)> {
        self.roles
            .iter()
            .flat_map(|r| r.retire.iter().map(move |k| (r.role, k)))
    }

    /// Whether the plan leaves the full suite of `to` in place, so that it
    /// declares it.
    pub fn completes_suite(&self) -> bool {
        self.declaration == Some(self.to)
    }
}

/// What a plan is computed with besides the document.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct PlanOptions {
    /// `attestationKeyType`: the ML-DSA parameter set of a new post-quantum
    /// `attestation` key. `None` reads as `mldsa44`.
    pub attestation_key_type: Option<KeyType>,
    /// Whether the base version has pre-rotation on (`nextKeyHashes`).
    pub pre_rotation_on: bool,
}

impl PlanOptions {
    /// Options with `attestationKeyType` and the base version's pre-rotation.
    pub fn new(attestation_key_type: Option<KeyType>, pre_rotation_on: bool) -> Self {
        Self {
            attestation_key_type,
            pre_rotation_on,
        }
    }
}

/// Why no plan was computed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum PostureRefusal {
    /// The posture needs a key this build cannot mint or the method cannot
    /// publish (`vta/dids:postureUnsupported`; `details.missing`).
    #[error("{reason}")]
    Unsupported {
        /// What is missing, by key type or capability.
        missing: Vec<String>,
        /// The sentence for the operator.
        reason: String,
    },
    /// `attestationKeyType` is not an ML-DSA parameter set
    /// (`vta/dids:unsupportedKeyType`).
    #[error("attestationKeyType `{0}` is not mldsa44, mldsa65 or mldsa87")]
    AttestationKeyType(KeyType),
    /// The document is neither a single-key nor a key-role identity this VTA
    /// renders.
    #[error(transparent)]
    Document(#[from] AddKeyError),
}

impl From<RenderError> for PostureRefusal {
    fn from(e: RenderError) -> Self {
        Self::Document(AddKeyError::Render(e))
    }
}

impl PostureRefusal {
    /// The family code.
    pub fn code(&self) -> Option<&'static str> {
        match self {
            Self::Unsupported { .. } => Some(POSTURE_UNSUPPORTED),
            Self::AttestationKeyType(_) => Some(crate::UNSUPPORTED_KEY_TYPE),
            Self::Document(e) => e.code(),
        }
    }
}

fn is_ml_dsa(t: KeyType) -> bool {
    matches!(t, KeyType::Mldsa44 | KeyType::Mldsa65 | KeyType::Mldsa87)
}

/// Whether `t` is a post-quantum key (§21.7 item 3 retires these going down).
pub fn is_post_quantum_key(t: KeyType) -> bool {
    is_ml_dsa(t)
        || matches!(
            t,
            KeyType::Mlkem768 | KeyType::Mlkem1024 | KeyType::Mlkem768x25519
        )
}

fn has_type(service: &Value, wanted: &str) -> bool {
    match service.get("type") {
        Some(Value::String(t)) => t == wanted,
        Some(Value::Array(a)) => a.iter().any(|t| t.as_str() == Some(wanted)),
        _ => false,
    }
}

fn services(document: &Value) -> Vec<&Value> {
    match document.get("service") {
        Some(Value::Array(a)) => a.iter().collect(),
        Some(v @ Value::Object(_)) => vec![v],
        _ => Vec::new(),
    }
}

/// Whether `document` has a service of `service_type`.
pub fn has_service(document: &Value, service_type: &str) -> bool {
    services(document).iter().any(|s| has_type(s, service_type))
}

/// `cryptoPosture` as `document` declares it; `None` when absent or not a
/// posture.
pub fn declared_posture(document: &Value) -> Option<CryptoPosture> {
    document
        .get("cryptoPosture")
        .and_then(Value::as_str)
        .and_then(|s| s.parse().ok())
}

/// The accept lists of a DIDComm service's endpoints, in order (and the
/// service's own, the DIDComm v2.0 placement, first).
fn accept_lists(service: &Value) -> Vec<Vec<String>> {
    let list = |v: &Value| -> Option<Vec<String>> {
        v.get("accept").and_then(Value::as_array).map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
    };
    let mut out: Vec<Vec<String>> = list(service).into_iter().collect();
    match service.get("serviceEndpoint") {
        Some(Value::Array(es)) => out.extend(es.iter().filter_map(list)),
        Some(e @ Value::Object(_)) => out.extend(list(e)),
        _ => {}
    }
    out
}

/// Whether `document` reaches a post-quantum DIDComm sender: it lists an
/// ML-KEM-1024 key in `keyAgreement` and a DIDComm service accepting
/// `didcomm/v2;env=pq-hybrid` (keys/_shared/0.5 §8). What `ownIdentityClassical`
/// asks of the VTA's own identity: a `pq` identity accepts only that profile,
/// so a VTA whose own identity cannot speak it could not reach it (§21.5).
pub fn reaches_pq_hybrid(document: &Value) -> bool {
    let did = document
        .get("id")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let ml_kem_methods: Vec<String> = document
        .get("verificationMethod")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|vm| vm.get("revoked").is_none())
        .filter(|vm| {
            vm.get("publicKeyMultibase")
                .and_then(Value::as_str)
                .and_then(key_type_of_multikey)
                == Some(KeyType::Mlkem1024)
        })
        .filter_map(|vm| vm.get("id").and_then(Value::as_str))
        .map(|id| absolute(did, id))
        .collect();
    let in_key_agreement = document
        .get("keyAgreement")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|e| e.as_str().or_else(|| e.get("id").and_then(Value::as_str)))
        .any(|r| ml_kem_methods.contains(&absolute(did, r)));
    in_key_agreement
        && services(document)
            .iter()
            .filter(|s| has_type(s, DIDCOMM_SERVICE_TYPE))
            .flat_map(|s| accept_lists(s))
            .any(|l| l.iter().any(|a| a == PQ_HYBRID_ACCEPT))
}

/// Take the post-quantum DIDComm `accept` profile out of every
/// `DIDCommMessaging` service of `document` unless the document can serve it
/// ([`reaches_pq_hybrid`]: a live ML-KEM-1024 key in `keyAgreement`); whether
/// anything was taken out. A document that does not advertise the profile is
/// left as it is.
///
/// Every change that renders a document from keys calls this before the
/// document is signed, so no entry advertises a capability its keys cannot
/// serve: a sender following the profile would find no key to encapsulate
/// to, which `keys/_shared/0.5` §8 makes an error rather than a fallback to
/// X25519 (`vta/dids/_shared/0.4` CONVENTIONS §14 item 8).
pub fn drop_unservable_pq_accept(document: &mut Value) -> bool {
    if reaches_pq_hybrid(document) {
        return false;
    }
    crate::render::drop_pq_hybrid_accept(document)
}

/// The first transport `document` advertises and serves today that no key of
/// `messaging`, the `messaging` algorithms a change would leave it, could serve
/// (`vta/dids/_shared/0.7` CONVENTIONS §22.6): the service's id, and what it
/// needs. Plain `didcomm/v2` needs a classical key-agreement key, and TSP that
/// or an `MLKEM768-X25519` one. The post-quantum DIDComm profile is not asked
/// about: a change that ends it takes it out of the document
/// ([`drop_unservable_pq_accept`]). A service no listed key serves today is not
/// stranded by the change.
pub fn stranded_transport(
    document: &Value,
    messaging: &[KeyType],
) -> Option<(String, &'static str)> {
    stranded_transports(document, messaging).into_iter().next()
}

/// The first transport a change from the `before` algorithms in use to `after`
/// strands: what [`stranded_transport`] finds with `after`, and not one
/// `before` leaves without a key already.
pub fn newly_stranded_transport(
    document: &Value,
    before: &[KeyType],
    after: &[KeyType],
) -> Option<(String, &'static str)> {
    let already = stranded_transports(document, before);
    stranded_transports(document, after)
        .into_iter()
        .find(|s| !already.contains(s))
}

fn stranded_transports(document: &Value, messaging: &[KeyType]) -> Vec<(String, &'static str)> {
    let post_quantum = |t: KeyType| {
        matches!(
            t,
            KeyType::Mlkem768 | KeyType::Mlkem1024 | KeyType::Mlkem768x25519
        )
    };
    let serves_didcomm = |t: KeyType| !post_quantum(t);
    let serves_tsp = |t: KeyType| !post_quantum(t) || t == KeyType::Mlkem768x25519;
    let listed = key_agreement_types(document);
    let ends = |serves: &dyn Fn(KeyType) -> bool| {
        listed.iter().any(|t| serves(*t)) && !messaging.iter().any(|t| serves(*t))
    };
    services(document)
        .into_iter()
        .enumerate()
        .filter_map(|(i, service)| {
            let accepts = accept_lists(service);
            let plain =
                accepts.is_empty() || accepts.iter().any(|l| l.iter().any(|a| a == DIDCOMM_V2));
            let needs = if has_type(service, DIDCOMM_SERVICE_TYPE) && plain && ends(&serves_didcomm)
            {
                "an `x25519` key for `didcomm/v2`"
            } else if has_type(service, TSP_SERVICE_TYPE) && ends(&serves_tsp) {
                "an `x25519` or `mlkem768x25519` key for TSP"
            } else {
                return None;
            };
            let id = service.get("id").and_then(Value::as_str);
            Some((
                id.map_or_else(|| format!("#service-{i}"), str::to_string),
                needs,
            ))
        })
        .collect()
}

/// The algorithm of every key `document` lists in `keyAgreement` and does not
/// mark `revoked`.
fn key_agreement_types(document: &Value) -> Vec<KeyType> {
    let did = document
        .get("id")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let array = |member: &str| {
        document
            .get(member)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
    };
    array("keyAgreement")
        .filter_map(|entry| match entry {
            Value::Object(_) => Some(entry),
            _ => {
                let id = absolute(did, entry.as_str()?);
                array("verificationMethod").find(|vm| {
                    vm.get("id")
                        .and_then(Value::as_str)
                        .is_some_and(|v| absolute(did, v) == id)
                })
            }
        })
        .filter(|vm| vm.get("revoked").is_none())
        .filter_map(|vm| vm.get("publicKeyMultibase").and_then(Value::as_str))
        .filter_map(key_type_of_multikey)
        .collect()
}

fn absolute(did: &str, id: &str) -> String {
    if id.starts_with('#') {
        format!("{did}{id}")
    } else {
        id.to_string()
    }
}

/// The suite of `posture` for a role an identity holds, given the keys it
/// holds there: `(missing types, held keys the posture does not keep)`.
fn suite_for_role(
    role: IdentityKeyRole,
    held: &[KeyType],
    to: CryptoPosture,
    has_didcomm: bool,
    has_tsp: bool,
    attestation: KeyType,
) -> (Vec<KeyType>, Vec<KeyType>) {
    let classical = match role {
        IdentityKeyRole::Messaging => KeyType::X25519,
        _ => KeyType::Ed25519,
    };
    let mut mint = Vec::new();
    let mut retire = Vec::new();
    let holds = |t: KeyType| held.contains(&t);
    if !to.is_post_quantum() {
        retire.extend(held.iter().copied().filter(|t| is_post_quantum_key(*t)));
        if !held.iter().any(|t| !is_post_quantum_key(*t)) {
            mint.push(classical);
        }
        return (mint, retire);
    }
    if !holds(classical) {
        mint.push(classical);
    }
    match role {
        IdentityKeyRole::Operational if PLAN_OPERATIONAL_ML_DSA && !holds(KeyType::Mldsa65) => {
            mint.push(KeyType::Mldsa65);
        }
        // An attestation key's algorithm is never changed by a posture
        // change: any ML-DSA key it holds is kept.
        IdentityKeyRole::Attestation if !held.iter().any(|t| is_ml_dsa(*t)) => {
            mint.push(attestation);
        }
        IdentityKeyRole::Messaging => {
            if has_didcomm && !holds(KeyType::Mlkem1024) {
                mint.push(KeyType::Mlkem1024);
            }
            if has_tsp && !holds(KeyType::Mlkem768x25519) {
                mint.push(KeyType::Mlkem768x25519);
            }
        }
        _ => {}
    }
    (mint, retire)
}

/// Whether the keys `held` (by role) are the full suite of `posture`
/// (§21.1 item 2, §21.2).
fn holds_full_suite(
    held: &[(IdentityKeyRole, KeyType)],
    posture: CryptoPosture,
    has_didcomm: bool,
    has_tsp: bool,
) -> bool {
    if !posture.is_post_quantum() {
        return true;
    }
    let has = |role, t: &dyn Fn(KeyType) -> bool| held.iter().any(|(r, k)| *r == role && t(*k));
    let attestation_ok = !held.iter().any(|(r, _)| *r == IdentityKeyRole::Attestation)
        || has(IdentityKeyRole::Attestation, &is_ml_dsa);
    has(IdentityKeyRole::Operational, &|t| t == KeyType::Ed25519)
        && has(IdentityKeyRole::Operational, &|t| t == KeyType::Mldsa65)
        && attestation_ok
        && has(IdentityKeyRole::Messaging, &|t| t == KeyType::X25519)
        && (!has_didcomm || has(IdentityKeyRole::Messaging, &|t| t == KeyType::Mlkem1024))
        && (!has_tsp
            || has(IdentityKeyRole::Messaging, &|t| {
                t == KeyType::Mlkem768x25519
            }))
}

/// The posture a reader takes from `document`: the declaration, capped at the
/// keys it publishes (§21.1 item 3). Undeclared is `classical`.
pub fn effective_posture(document: &Value) -> CryptoPosture {
    let Some(declared) = declared_posture(document) else {
        return CryptoPosture::Classical;
    };
    let Ok((keys, _)) = held_keys(document) else {
        return CryptoPosture::Classical;
    };
    let held: Vec<(IdentityKeyRole, KeyType)> = keys.iter().map(|k| (k.role, k.key_type)).collect();
    if holds_full_suite(
        &held,
        declared,
        has_service(document, DIDCOMM_SERVICE_TYPE),
        has_service(document, TSP_SERVICE_TYPE),
    ) {
        declared
    } else {
        CryptoPosture::Classical
    }
}

/// The `accept` list a DIDComm endpoint holds under `to` (§21.4), from the
/// list it holds now.
pub fn accept_for(current: &[String], to: CryptoPosture) -> Vec<String> {
    match to {
        CryptoPosture::Classical => {
            let mut out: Vec<String> = current
                .iter()
                .filter(|a| *a != PQ_HYBRID_ACCEPT)
                .cloned()
                .collect();
            if out.is_empty() {
                out.push(DIDCOMM_V2.into());
            }
            out
        }
        CryptoPosture::Hybrid => {
            let mut out: Vec<String> = current.to_vec();
            if !out.iter().any(|a| a == DIDCOMM_V2) {
                out.insert(0, DIDCOMM_V2.into());
            }
            if !out.iter().any(|a| a == PQ_HYBRID_ACCEPT) {
                out.push(PQ_HYBRID_ACCEPT.into());
            }
            out
        }
        CryptoPosture::Pq => vec![PQ_HYBRID_ACCEPT.into()],
    }
}

/// The `accept` changes of `to` on `document`'s DIDComm services.
fn accept_changes(document: &Value, to: CryptoPosture) -> Vec<AcceptChange> {
    let mut out = Vec::new();
    for (i, service) in services(document).into_iter().enumerate() {
        if !has_type(service, DIDCOMM_SERVICE_TYPE) {
            continue;
        }
        let lists = accept_lists(service);
        // A string endpoint has no list: it accepts plain DIDComm v2.
        let lists = if lists.is_empty() {
            vec![vec![DIDCOMM_V2.to_string()]]
        } else {
            lists
        };
        let after: Vec<Vec<String>> = lists.iter().map(|l| accept_for(l, to)).collect();
        if after != lists
            || (service.get("accept").is_none()
                && !matches!(service.get("serviceEndpoint"), Some(Value::Object(_)))
                && !endpoint_objects_have_accept(service)
                && to.is_post_quantum())
        {
            out.push(AcceptChange {
                service: service
                    .get("id")
                    .and_then(Value::as_str)
                    .map(str::to_string)
                    .unwrap_or_else(|| format!("#service-{i}")),
                accept: after.into_iter().next().unwrap_or_default(),
            });
        }
    }
    out
}

fn endpoint_objects_have_accept(service: &Value) -> bool {
    match service.get("serviceEndpoint") {
        Some(Value::Array(es)) => !es.is_empty() && es.iter().all(|e| e.get("accept").is_some()),
        _ => false,
    }
}

/// Plan the change of `document` (at `base_version_id`) to `to`.
///
/// A single-key (level-1) identity asked for `hybrid` or `pq` is raised in
/// place (§21.7 item 2): its single key becomes the `operational` key, its
/// X25519 and ML-KEM-1024 keys are carried into `messaging`, and any other
/// key it lists is retired. Asked for `classical`, it has nothing to do.
pub fn plan(
    document: &Value,
    base_version_id: &str,
    to: CryptoPosture,
    opts: &PlanOptions,
) -> Result<RoleKeyChange, PostureRefusal> {
    let attestation = match opts.attestation_key_type {
        None => KeyType::Mldsa44,
        Some(t) if is_ml_dsa(t) => t,
        Some(t) => return Err(PostureRefusal::AttestationKeyType(t)),
    };
    let did = document
        .get("id")
        .and_then(Value::as_str)
        .ok_or(AddKeyError::Render(RenderError::NotADocument))?
        .to_string();
    let has_didcomm = has_service(document, DIDCOMM_SERVICE_TYPE);
    let has_tsp = has_service(document, TSP_SERVICE_TYPE);
    let declared_before = declared_posture(document);
    let from = effective_posture(document);

    // The keys the base version holds, role by role.
    let single = is_single_key_identity(document);
    let held: Vec<(IdentityKeyRole, PlannedKey)> = if single {
        if !to.is_post_quantum() {
            return Ok(RoleKeyChange {
                did,
                base_version_id: base_version_id.into(),
                from,
                to,
                raise_to: None,
                roles: Vec::new(),
                rotate_update_key: false,
                require_pre_rotation: false,
                accept: Vec::new(),
                declaration: None,
                declared_before,
            });
        }
        level_one_keys(document, &did)?
    } else {
        let identity =
            check_key_role_identity(document).map_err(AddKeyError::NotKeyRoleIdentity)?;
        let level = identity.declared_level();
        if level != KeyAssuranceLevel::RoleSeparated {
            return Err(PostureRefusal::Unsupported {
                missing: vec!["level-3 role keys".into()],
                reason: format!(
                    "{did} is at key assurance level {}; this VTA cannot yet hold level-3 keys \
                     (generated, under a role-key KEK), so it cannot mint the keys of a posture \
                     change there",
                    level.number()
                ),
            });
        }
        let (keys, _revoked) = held_keys(document)?;
        keys.iter()
            .map(|k| {
                let pkmb = public_key_multibase(k.key_type, &k.public_key)?;
                let id = format!("{did}#{}", fragment_for(k.key_type, &k.public_key)?);
                Ok((k.role, PlannedKey::held(k.key_type, id, pkmb)))
            })
            .collect::<Result<_, RenderError>>()?
    };

    let mut roles = Vec::new();
    for role in ROLES {
        let in_role: Vec<&PlannedKey> = held
            .iter()
            .filter(|(r, _)| *r == role)
            .map(|(_, k)| k)
            .collect();
        let touched = match role {
            IdentityKeyRole::Operational | IdentityKeyRole::Messaging => true,
            IdentityKeyRole::Attestation => !in_role.is_empty(),
            _ => false,
        };
        if !touched {
            continue;
        }
        let types: Vec<KeyType> = in_role.iter().map(|k| k.key_type).collect();
        let (mint, retire_types) =
            suite_for_role(role, &types, to, has_didcomm, has_tsp, attestation);
        let mut retire = Vec::new();
        let mut carry = Vec::new();
        for k in in_role {
            if retire_types.contains(&k.key_type) {
                retire.push(k.clone());
            } else {
                carry.push(k.clone());
            }
        }
        roles.push(RoleChange {
            role,
            mint: mint.into_iter().map(PlannedKey::to_mint).collect(),
            carry,
            retire,
        });
    }
    // On a raise, a level-1 key no role keeps is retired with the raise.
    if single {
        let others: Vec<PlannedKey> = level_one_unkept(document, &did)?;
        if !others.is_empty()
            && let Some(op) = roles
                .iter_mut()
                .find(|r| r.role == IdentityKeyRole::Operational)
        {
            op.retire.extend(others);
        }
    }

    let after: Vec<(IdentityKeyRole, KeyType)> = roles
        .iter()
        .flat_map(|r| {
            r.carry
                .iter()
                .chain(&r.mint)
                .map(move |k| (r.role, k.key_type))
        })
        .collect();
    let declaration =
        (to.is_post_quantum() && holds_full_suite(&after, to, has_didcomm, has_tsp)).then_some(to);
    let accept = if has_didcomm {
        accept_changes(document, to)
    } else {
        Vec::new()
    };
    let mut change = RoleKeyChange {
        did,
        base_version_id: base_version_id.into(),
        from,
        to,
        raise_to: single.then_some(KeyAssuranceLevel::RoleSeparated.number()),
        roles,
        rotate_update_key: true,
        require_pre_rotation: to.is_post_quantum() && !opts.pre_rotation_on,
        accept,
        declaration,
        declared_before,
    };
    // A classical move off a declaration removes it; one with nothing else
    // to do is empty.
    if change.is_empty() {
        change.rotate_update_key = false;
    }
    Ok(change)
}

/// The keys a new identity created at `to` mints beside its layout
/// (`vta/dids/create/1.5` item 8): the posture suite's keys the layout lacks,
/// by role, for the services `non_key` (the document's non-key members)
/// has. Empty for `classical`.
pub fn create_mints(
    non_key: &Value,
    layout: &[(IdentityKeyRole, KeyType)],
    to: CryptoPosture,
    opts: &PlanOptions,
) -> Result<Vec<(IdentityKeyRole, KeyType)>, PostureRefusal> {
    if !to.is_post_quantum() {
        return Ok(Vec::new());
    }
    let attestation = match opts.attestation_key_type {
        None => KeyType::Mldsa44,
        Some(t) if is_ml_dsa(t) => t,
        Some(t) => return Err(PostureRefusal::AttestationKeyType(t)),
    };
    let has_tsp = has_service(non_key, TSP_SERVICE_TYPE);
    let has_didcomm = has_service(non_key, DIDCOMM_SERVICE_TYPE);
    let mut out = Vec::new();
    for role in ROLES {
        let held: Vec<KeyType> = layout
            .iter()
            .filter(|(r, _)| *r == role)
            .map(|(_, t)| *t)
            .collect();
        let touched = match role {
            IdentityKeyRole::Operational | IdentityKeyRole::Messaging => true,
            IdentityKeyRole::Attestation => !held.is_empty(),
            _ => false,
        };
        if !touched {
            continue;
        }
        let (mint, _) = suite_for_role(role, &held, to, has_didcomm, has_tsp, attestation);
        out.extend(mint.into_iter().map(|t| (role, t)));
    }
    Ok(out)
}

/// Write `to`'s `accept` lists and, with the full suite, its declaration
/// into a new identity's first document, rendered with every key it mints.
pub fn finish_new_document(document: &mut Value, to: CryptoPosture) -> Result<(), PostureRefusal> {
    if !to.is_post_quantum() {
        return Ok(());
    }
    let change = plan(document, "", to, &PlanOptions::new(None, true))?;
    finish_document(document, &change)
}

/// A level-1 document's keys its raise keeps: the single key as
/// `operational`, its X25519 and ML-KEM-1024 key-agreement keys as
/// `messaging`.
fn level_one_keys(
    document: &Value,
    did: &str,
) -> Result<Vec<(IdentityKeyRole, PlannedKey)>, PostureRefusal> {
    Ok(level_one_methods(document, did)?
        .into_iter()
        .filter_map(|(k, authenticates)| {
            let role = if authenticates {
                IdentityKeyRole::Operational
            } else if matches!(
                k.key_type,
                KeyType::X25519 | KeyType::Mlkem1024 | KeyType::Mlkem768x25519
            ) {
                IdentityKeyRole::Messaging
            } else {
                return None;
            };
            Some((role, k))
        })
        .collect())
}

fn level_one_unkept(document: &Value, did: &str) -> Result<Vec<PlannedKey>, PostureRefusal> {
    Ok(level_one_methods(document, did)?
        .into_iter()
        .filter(|(k, authenticates)| {
            !authenticates
                && !matches!(
                    k.key_type,
                    KeyType::X25519 | KeyType::Mlkem1024 | KeyType::Mlkem768x25519
                )
        })
        .map(|(k, _)| k)
        .collect())
}

fn level_one_methods(
    document: &Value,
    did: &str,
) -> Result<Vec<(PlannedKey, bool)>, PostureRefusal> {
    let authentication: Vec<String> = document
        .get("authentication")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|e| e.as_str().or_else(|| e.get("id").and_then(Value::as_str)))
        .map(|r| absolute(did, r))
        .collect();
    let mut out = Vec::new();
    for vm in document
        .get("verificationMethod")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let id = absolute(
            did,
            vm.get("id").and_then(Value::as_str).unwrap_or_default(),
        );
        let pkmb = vm
            .get("publicKeyMultibase")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                AddKeyError::NotRenderedHere(format!("{id} has no publicKeyMultibase"))
            })?;
        let key_type = key_type_of_multikey(pkmb)
            .ok_or_else(|| AddKeyError::NotRenderedHere(format!("{id} is not a known Multikey")))?;
        let authenticates = authentication.contains(&id);
        out.push((
            PlannedKey::held(key_type, id, pkmb.to_string()),
            authenticates,
        ));
    }
    Ok(out)
}

/// The next document of a level-2 identity under `change`, with `minted`
/// (role, key type, raw public key) in place of the plan's keys to mint:
/// re-rendered (§15), each role's carried keys first and its minted keys after
/// them, the retired keys gone, every `accept` list set and the declaration
/// written. A raise is rendered by the upgrade machinery instead; its
/// document is then finished with [`finish_document`].
pub fn render_change(
    document: &Value,
    change: &RoleKeyChange,
    minted: &[RoleKey],
) -> Result<Value, PostureRefusal> {
    let (held, revoked) = held_keys(document)?;
    let retired: Vec<&str> = change
        .retirements()
        .filter_map(|(_, k)| k.public_key_multibase.as_deref())
        .collect();
    let mut keys: Vec<RoleKey> = Vec::new();
    for k in held {
        let pkmb = public_key_multibase(k.key_type, &k.public_key)?;
        if !retired.contains(&pkmb.as_str()) {
            keys.push(k);
        }
    }
    for m in minted {
        let at = keys
            .iter()
            .rposition(|k| k.role == m.role)
            .map_or(keys.len(), |i| i + 1);
        keys.insert(at, m.clone());
    }
    let mut next = document.clone();
    set_declaration(&mut next, change.declaration);
    let mut next = render(&next, &keys, &revoked, &Assurance::RoleSeparated)?;
    set_accept(&mut next, change.to, &change.accept);
    set_tsp_encryption_key(&mut next);
    Ok(next)
}

/// Write `change`'s `accept` lists and declaration into `document`, a
/// document already rendered with the change's keys (the raise's).
pub fn finish_document(document: &mut Value, change: &RoleKeyChange) -> Result<(), PostureRefusal> {
    set_declaration(document, change.declaration);
    let (keys, revoked) = held_keys(document)?;
    *document = render(document, &keys, &revoked, &Assurance::RoleSeparated)?;
    set_accept(document, change.to, &change.accept);
    set_tsp_encryption_key(document);
    Ok(())
}

/// The absolute id of the first live `mlkem768x25519` key `document` lists
/// under `keyAgreement`, in document order; `None` when it lists none.
pub fn tsp_key_id(document: &Value) -> Option<String> {
    let did = document.get("id").and_then(Value::as_str)?;
    let tsp_methods: Vec<String> = document
        .get("verificationMethod")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|vm| vm.get("revoked").is_none())
        .filter(|vm| {
            vm.get("publicKeyMultibase")
                .and_then(Value::as_str)
                .and_then(key_type_of_multikey)
                == Some(KeyType::Mlkem768x25519)
        })
        .filter_map(|vm| vm.get("id").and_then(Value::as_str))
        .map(|id| absolute(did, id))
        .collect();
    document
        .get("keyAgreement")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|e| e.as_str().or_else(|| e.get("id").and_then(Value::as_str)))
        .map(|r| absolute(did, r))
        .find(|r| tsp_methods.contains(r))
}

/// Name the TSP key in every TSP service's `encryptionKey` (§21.6 item 2):
/// the document's live `mlkem768x25519` key where it lists one, so a sender
/// finds one TSP encryption key beside the X25519 key DIDComm needs. Without
/// one, a member naming a key the document no longer lists under
/// `keyAgreement` (the retired TSP key) is removed, and any other is left as
/// the operator set it.
fn set_tsp_encryption_key(document: &mut Value) {
    let key = tsp_key_id(document);
    let did = document
        .get("id")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let live: Vec<String> = document
        .get("keyAgreement")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|e| e.as_str().or_else(|| e.get("id").and_then(Value::as_str)))
        .map(|r| absolute(&did, r))
        .collect();
    let Some(services) = document.get_mut("service") else {
        return;
    };
    let mut set = |service: &mut Value| {
        if !has_type(service, TSP_SERVICE_TYPE) {
            return;
        }
        if let Some(o) = service.as_object_mut() {
            match &key {
                Some(id) => {
                    o.insert(TSP_ENCRYPTION_KEY_MEMBER.into(), json!(id));
                }
                None => {
                    let dangling = o
                        .get(TSP_ENCRYPTION_KEY_MEMBER)
                        .and_then(Value::as_str)
                        .is_some_and(|named| !live.contains(&absolute(&did, named)));
                    if dangling {
                        o.remove(TSP_ENCRYPTION_KEY_MEMBER);
                    }
                }
            }
        }
    };
    match services {
        Value::Array(a) => a.iter_mut().for_each(&mut set),
        v @ Value::Object(_) => set(v),
        _ => {}
    }
}

fn set_declaration(document: &mut Value, declaration: Option<CryptoPosture>) {
    if let Some(o) = document.as_object_mut() {
        match declaration {
            Some(p) => {
                o.insert("cryptoPosture".into(), json!(p.as_str()));
            }
            None => {
                o.remove("cryptoPosture");
            }
        }
    }
}

/// Set every DIDComm endpoint's `accept` list of a service `accept` names.
fn set_accept(document: &mut Value, to: CryptoPosture, accept: &[AcceptChange]) {
    let Some(services) = document.get_mut("service").and_then(Value::as_array_mut) else {
        return;
    };
    for (i, service) in services.iter_mut().enumerate() {
        if !has_type(service, DIDCOMM_SERVICE_TYPE) {
            continue;
        }
        let id = service
            .get("id")
            .and_then(Value::as_str)
            .map(str::to_string)
            .unwrap_or_else(|| format!("#service-{i}"));
        if !accept.iter().any(|a| a.service == id) {
            continue;
        }
        let set = |holder: &mut Value| {
            let current: Vec<String> = holder
                .get("accept")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_else(|| vec![DIDCOMM_V2.to_string()]);
            holder["accept"] = json!(accept_for(&current, to));
        };
        if service.get("accept").is_some() {
            set(service);
        }
        let Some(endpoint) = service.get_mut("serviceEndpoint") else {
            continue;
        };
        match endpoint {
            Value::String(uri) => {
                let uri = std::mem::take(uri);
                *endpoint = json!([{ "uri": uri, "accept": accept_for(&[DIDCOMM_V2.into()], to) }]);
            }
            Value::Object(_) => set(endpoint),
            Value::Array(entries) => {
                for entry in entries.iter_mut() {
                    match entry {
                        Value::String(uri) => {
                            let uri = std::mem::take(uri);
                            *entry = json!({ "uri": uri, "accept": accept_for(&[DIDCOMM_V2.into()], to) });
                        }
                        Value::Object(_) => set(entry),
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
}

#[cfg(test)]
#[path = "posture_tests.rs"]
mod tests;
