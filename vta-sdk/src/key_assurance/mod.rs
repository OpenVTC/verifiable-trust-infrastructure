//! Key assurance levels, for verifiers (VTI-KEY-191, VTI-KEY-197 – VTI-KEY-201).
//!
//! A service DID has a key assurance level of 1, 2 or 3 (VTI-KEY-194). It
//! **declares** level 2 or 3 in a top-level `keyAssurance` member of its
//! document (VTI-KEY-197). A verifier never takes that declaration on trust:
//! it **establishes** the level for each version from the version and its
//! history, capping the declaration at what the structure supports
//! (VTI-KEY-199). This module does that, in two layers:
//!
//! - [`establish_levels`] is method-neutral. It reads a [`History`]: one
//!   [`VersionFacts`] per version, each holding the document and the facts the
//!   identifier method shows about that version (its next-key commitments,
//!   whether it was witnessed and by whom, which committed keys authorized it,
//!   the witness set it configures).
//! - A method adapter builds the history from a verified log. The did:webvh one
//!   is [`webvh::history`] (feature `key-assurance-webvh`).
//!
//! The answer is an [`EstablishedLevel`], which only [`establish_levels`] can
//! construct, and [`KeyAssurancePolicy`] takes only that form or an
//! [`ArtefactLevel`] (VTI-KEY-200). A verifier cannot apply its policy to a
//! declared level by mistake: there is no constructor to call.
//!
//! [`artefact_level`] judges an attestation artefact by the versions in which
//! its signing key was bound (VTI-KEY-201). [`persona`] reads a persona DID's
//! keys (VTI-KEY-191).
//!
//! The default policy accepts level 1, so a verifier that adopts this module
//! changes no decision until its operator raises a minimum.

use std::collections::BTreeSet;

use serde_json::Value;

pub mod approver;
pub mod persona;
mod policy;
#[cfg(feature = "key-assurance-webvh")]
pub mod webvh;

pub use policy::{AssuranceUse, BelowMinimum, KeyAssurancePolicy};

/// The verification relationships a document may list a method in.
const RELATIONSHIPS: &[&str] = &[
    "authentication",
    "assertionMethod",
    "keyAgreement",
    "capabilityInvocation",
    "capabilityDelegation",
];

/// A key assurance level (VTI-KEY-194). Ordered: `SingleKey < RoleSeparated <
/// Recoverable`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum KeyAssuranceLevel {
    /// Level 1: one signing key for everything, no `keyRoles`.
    SingleKey,
    /// Level 2: keys bound to roles; the VTA holds `attestation` and `update`.
    RoleSeparated,
    /// Level 3: level 2 with generated keys in no backup, a recovery key held
    /// outside the VTA, and a witness enforcing it.
    Recoverable,
}

impl KeyAssuranceLevel {
    /// The level's number, as `keyAssurance.level` writes it.
    pub fn number(self) -> u8 {
        match self {
            Self::SingleKey => 1,
            Self::RoleSeparated => 2,
            Self::Recoverable => 3,
        }
    }

    /// The level a number names; `None` for anything but 1, 2 or 3.
    pub fn from_number(n: u64) -> Option<Self> {
        match n {
            1 => Some(Self::SingleKey),
            2 => Some(Self::RoleSeparated),
            3 => Some(Self::Recoverable),
            _ => None,
        }
    }
}

impl std::fmt::Display for KeyAssuranceLevel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "level {}", self.number())
    }
}

impl<'de> serde::Deserialize<'de> for KeyAssuranceLevel {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let n = u64::deserialize(d)?;
        Self::from_number(n).ok_or_else(|| {
            serde::de::Error::custom(format!("a key assurance level is 1, 2 or 3, not {n}"))
        })
    }
}

impl serde::Serialize for KeyAssuranceLevel {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_u8(self.number())
    }
}

/// `keyAssurance.recoveryCommitment` (VTI-KEY-197): which of the version's
/// next-key commitments the recovery key — or a threshold custodian's members —
/// answer to, in the form the method writes its commitments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecoveryCommitment {
    /// One recovery key.
    Single(String),
    /// A threshold custodian: `threshold` of `commitments` must authorize a
    /// recovery (VTI-KEY-210, VTI-KEY-215).
    Threshold {
        /// t.
        threshold: u64,
        /// Each member's commitment.
        commitments: Vec<String>,
    },
}

impl RecoveryCommitment {
    /// The commitments it names.
    pub fn commitments(&self) -> Vec<&str> {
        match self {
            Self::Single(c) => vec![c.as_str()],
            Self::Threshold { commitments, .. } => commitments.iter().map(String::as_str).collect(),
        }
    }

    /// How many of the named keys must authorize a change it governs.
    pub fn required(&self) -> u64 {
        match self {
            Self::Single(_) => 1,
            Self::Threshold { threshold, .. } => *threshold,
        }
    }

    /// Same commitments and threshold, whatever their order.
    fn same_as(&self, other: &Self) -> bool {
        fn set(c: &RecoveryCommitment) -> BTreeSet<&str> {
            c.commitments().into_iter().collect()
        }
        self.required() == other.required() && set(self) == set(other)
    }
}

/// What a version's document declares in `keyAssurance` (VTI-KEY-197). A
/// declaration is a claim; [`establish_levels`] decides what it is worth.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Declaration {
    /// The declared level; level 1 where the document declares none.
    pub level: KeyAssuranceLevel,
    /// The declared recovery commitment, at level 3 only.
    pub recovery_commitment: Option<RecoveryCommitment>,
}

/// Why a `keyAssurance` member could not be read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum DeclarationError {
    /// `keyAssurance` is present but is not an object.
    #[error("keyAssurance is not an object")]
    NotAnObject,
    /// `level` is missing, or not 1, 2 or 3.
    #[error("keyAssurance.level is missing or is not 1, 2 or 3")]
    BadLevel,
    /// A member other than `level` and `recoveryCommitment`, which VTI-KEY-197
    /// forbids.
    #[error("keyAssurance carries `{0}`, and may carry only `level` and `recoveryCommitment`")]
    UnknownMember(String),
    /// `recoveryCommitment` at a level other than 3.
    #[error("keyAssurance.recoveryCommitment is present at a level other than 3")]
    CommitmentBelowLevel3,
    /// `recoveryCommitment` has neither of its two forms.
    #[error(
        "keyAssurance.recoveryCommitment is neither a commitment nor {{threshold, commitments}}"
    )]
    BadCommitment,
}

/// Read a document's `keyAssurance` member (VTI-KEY-197). A document without
/// one declares level 1.
pub fn read_declaration(document: &Value) -> Result<Declaration, DeclarationError> {
    let Some(ka) = document.get("keyAssurance") else {
        return Ok(Declaration {
            level: KeyAssuranceLevel::SingleKey,
            recovery_commitment: None,
        });
    };
    let ka = ka.as_object().ok_or(DeclarationError::NotAnObject)?;
    if let Some(other) = ka
        .keys()
        .find(|k| k.as_str() != "level" && k.as_str() != "recoveryCommitment")
    {
        return Err(DeclarationError::UnknownMember(other.clone()));
    }
    let level = ka
        .get("level")
        .and_then(Value::as_u64)
        .and_then(KeyAssuranceLevel::from_number)
        .ok_or(DeclarationError::BadLevel)?;
    let recovery_commitment = match ka.get("recoveryCommitment") {
        None => None,
        Some(_) if level != KeyAssuranceLevel::Recoverable => {
            return Err(DeclarationError::CommitmentBelowLevel3);
        }
        Some(Value::String(c)) => Some(RecoveryCommitment::Single(c.clone())),
        Some(Value::Object(o)) => {
            if o.keys().any(|k| k != "threshold" && k != "commitments") {
                return Err(DeclarationError::BadCommitment);
            }
            let threshold = o
                .get("threshold")
                .and_then(Value::as_u64)
                .ok_or(DeclarationError::BadCommitment)?;
            let commitments = o
                .get("commitments")
                .and_then(Value::as_array)
                .ok_or(DeclarationError::BadCommitment)?
                .iter()
                .map(|c| c.as_str().map(str::to_string))
                .collect::<Option<Vec<_>>>()
                .ok_or(DeclarationError::BadCommitment)?;
            Some(RecoveryCommitment::Threshold {
                threshold,
                commitments,
            })
        }
        Some(_) => return Err(DeclarationError::BadCommitment),
    };
    Ok(Declaration {
        level,
        recovery_commitment,
    })
}

/// The registered key roles (VTI-KEY-072) whose binding makes a document a
/// key-role identity: every one but `authenticator`, which a persona DID binds
/// alone (VTI-KEY-191).
const SEPARATING_ROLES: &[&str] = &["attestation", "operational", "messaging", "update"];

/// Why [`separates_keys_by_role`] could not judge a document.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum RoleSeparationError {
    /// The document's `keyRoles` is present but is not an object.
    #[error("keyRoles is not an object")]
    MalformedKeyRoles,
    /// The document's `keyAssurance` cannot be read.
    #[error(transparent)]
    MalformedDeclaration(#[from] DeclarationError),
}

/// Whether `document` separates its keys by role: it binds a registered role
/// other than `authenticator` in `keyRoles` (a role this verifier does not
/// know is ignored, VTI-KEY-074), or declares level 2 or 3 (VTI-KEY-101).
///
/// Such a document is judged by role, never as level 1 because a member is
/// missing: the declaration is not taken on trust as a raise, but neither is
/// a missing `keyRoles` taken as a waiver. A persona DID binds `authenticator`
/// alone (VTI-KEY-191), which separates nothing else, so its other methods
/// are judged by their relationships (VTI-KEY-022).
///
/// This is the one predicate both a verifier of an approver's decision
/// ([`approver::require_approver_method`]) and a node reading its own keys
/// ([`crate::node_keys::NodeKeyIds::from_document`]) apply.
///
/// # Errors
/// [`RoleSeparationError`] when `keyRoles` or `keyAssurance` is malformed:
/// never read as absent.
pub fn separates_keys_by_role(document: &Value) -> Result<bool, RoleSeparationError> {
    let declared = read_declaration(document)?.level;
    let binds_a_role = match document.get("keyRoles") {
        None => false,
        // Only a registered role other than `authenticator` separates keys;
        // a role identifier this verifier does not know is ignored
        // (VTI-KEY-074).
        Some(Value::Object(roles)) => roles.keys().any(|k| SEPARATING_ROLES.contains(&k.as_str())),
        Some(_) => return Err(RoleSeparationError::MalformedKeyRoles),
    };
    Ok(binds_a_role || declared > KeyAssuranceLevel::SingleKey)
}

/// Whether a version was witnessed, as its method shows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WitnessFact {
    /// The method offers witnesses and this version was witnessed.
    Witnessed,
    /// The method offers witnesses and this version was not witnessed.
    NotWitnessed,
    /// The method has no witnesses, so VTI-KEY-199 item 3 asks for none.
    MethodHasNone,
}

/// A witness set and threshold a version configures (VTI-KEY-129 item 4,
/// VTI-KEY-199 item 3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitnessSet {
    /// How many of `witnesses` must approve a version.
    pub threshold: u64,
    /// Each witness's identifier, in the form the method writes it.
    pub witnesses: Vec<String>,
}

impl WitnessSet {
    fn members(&self) -> BTreeSet<&str> {
        self.witnesses.iter().map(String::as_str).collect()
    }
}

/// The witnesses whose approval of a version **verified**, and the threshold
/// the version had to meet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitnessApprovals {
    /// The threshold the witnesses governing the version set.
    pub threshold: u64,
    /// Each approving witness, in the form [`WitnessSet::witnesses`] uses.
    pub witnesses: Vec<String>,
}

/// What one version of an identifier shows, as its method adapter read it
/// from a **verified** log.
#[derive(Debug, Clone)]
pub struct VersionFacts {
    /// The method's version identifier (`versionId` for did:webvh).
    pub version_id: String,
    /// The version's document.
    pub document: Value,
    /// The version's next-key commitments, in the form `recoveryCommitment`
    /// names them. `None` where the method cannot show them, which caps the
    /// version at level 2 (VTI-KEY-199, final paragraph).
    pub next_key_hashes: Option<Vec<String>>,
    /// Whether the version was witnessed.
    pub witness: WitnessFact,
    /// The commitments, in the same form, of the keys whose proofs on this
    /// version **verified**. An adapter lists a key only after checking its
    /// proof; one it merely names in the version's update keys does not count.
    pub authorizing_commitments: Vec<String>,
    /// The witness set and threshold the version configures — in force from
    /// it — or `None` where it configures none or the method has no
    /// witnesses. Compared with the previous version's for the last condition
    /// of VTI-KEY-199 item 3.
    pub witness_set: Option<WitnessSet>,
    /// Which witnesses' approvals of this version verified, or `None` where
    /// the method cannot attribute them. Read only while VTI-KEY-199 item 5
    /// disregards the witnesses an unauthorized change admitted; `None` then
    /// counts as not witnessed.
    pub witness_approvals: Option<WitnessApprovals>,
    /// Whether the version is accompanied by verifiable evidence of the quorum
    /// approvals VTI-KEY-181 requires for a change of the witness set or
    /// threshold (VTI-KEY-129 item 4). An adapter sets it only after verifying
    /// that evidence.
    pub quorum_evidence: bool,
}

/// An identifier's verified history, oldest version first.
#[derive(Debug, Clone)]
pub struct History {
    /// One entry per version, oldest first.
    pub versions: Vec<VersionFacts>,
    /// True only where the method's next-key threshold makes the recovery
    /// custodian's signature necessary for every change of the change
    /// authority **and** the history is published at the one location its
    /// identifier names: the case in which VTI-KEY-199 item 3 lets the
    /// threshold stand in for a witness. False for did:webvh, which has no
    /// threshold.
    pub threshold_stands_in_for_witness: bool,
}

/// Why a version's established level is lower than its declaration.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Cap {
    /// `keyAssurance` could not be read; the version is at level 1.
    MalformedDeclaration(DeclarationError),
    /// Level 2 or 3 declared without `keyRoles` (item 2).
    NoKeyRoles,
    /// A verification method in more than one relationship (item 2).
    MethodInTwoRelationships(String),
    /// Level 3 declared without `recoveryCommitment` (item 3).
    NoRecoveryCommitment,
    /// The method cannot show its next-key commitments (item 3, final
    /// paragraph).
    CommitmentsNotShown,
    /// A named recovery commitment is not among the next-key commitments.
    CommitmentNotCommitted(String),
    /// The named commitments are all of the next-key commitments, so there is
    /// no routine successor besides the recovery key.
    CommitmentIsEveryCommitment,
    /// A threshold t with t < 2 or t ≥ the number of commitments.
    BadThreshold,
    /// The method has witnesses and the version was not witnessed.
    NotWitnessed,
    /// The recovery commitment changed in a version neither authorized by the
    /// previous recovery key (by t members, for a threshold) nor witnessed.
    CommitmentChangedUnauthorized,
    /// An earlier version declared a higher level (item 4): this version and
    /// every later one are at level 1.
    LevelLowered,
    /// The witness set was altered or the witness threshold lowered from the
    /// previous version's, in a version neither authorized by the previous
    /// recovery key (by t members, for a threshold) nor accompanied by
    /// verifiable evidence of the VTI-KEY-181 quorum (item 3, last condition).
    WitnessChangeUnauthorized,
    /// An earlier version was capped by [`Cap::WitnessChangeUnauthorized`] and
    /// no version since has restored a witness set and threshold the recovery
    /// key authorizes (item 5): at most level 2.
    WitnessChangeUnrestored,
}

/// A version's level as a verifier established it (VTI-KEY-199). Only
/// [`establish_levels`] constructs one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EstablishedLevel {
    version_id: String,
    declared: KeyAssuranceLevel,
    level: KeyAssuranceLevel,
    caps: Vec<Cap>,
}

impl EstablishedLevel {
    /// The version this level is for.
    pub fn version_id(&self) -> &str {
        &self.version_id
    }

    /// The level the version declared (level 1 where it declared none or its
    /// declaration was malformed).
    pub fn declared(&self) -> KeyAssuranceLevel {
        self.declared
    }

    /// The established level: what the verifier may rely on.
    pub fn level(&self) -> KeyAssuranceLevel {
        self.level
    }

    /// Why the level is below the declaration, if it is.
    pub fn caps(&self) -> &[Cap] {
        &self.caps
    }
}

/// Establish the level of every version of `history` (VTI-KEY-199).
///
/// Never higher than the version declares, and never higher than its
/// structure and history support.
pub fn establish_levels(history: &History) -> Vec<EstablishedLevel> {
    let mut out: Vec<EstablishedLevel> = Vec::with_capacity(history.versions.len());
    let mut highest_declared = KeyAssuranceLevel::SingleKey;
    let mut lowered = false;
    let mut previous: Option<&Declaration> = None;
    let mut previous_witness_set: Option<&WitnessSet> = None;
    // Item 5: an unauthorized change of the witness set or threshold, until a
    // version the recovery key authorizes restores one.
    let mut witness_taint: Option<WitnessTaint> = None;
    let declarations: Vec<Result<Declaration, DeclarationError>> = history
        .versions
        .iter()
        .map(|v| read_declaration(&v.document))
        .collect();

    for (version, declaration) in history.versions.iter().zip(&declarations) {
        let mut caps = Vec::new();
        let (declared, decl) = match declaration {
            Ok(d) => (d.level, Some(d)),
            Err(e) => {
                caps.push(Cap::MalformedDeclaration(e.clone()));
                (KeyAssuranceLevel::SingleKey, None)
            }
        };

        // Item 4: a version declaring less than an earlier one makes it and
        // every later version level 1. A malformed declaration counts as
        // level 1, so it lowers too.
        if declared < highest_declared {
            lowered = true;
        }
        highest_declared = highest_declared.max(declared);

        let mut level = declared;
        if lowered {
            caps.push(Cap::LevelLowered);
            level = KeyAssuranceLevel::SingleKey;
        }

        if level >= KeyAssuranceLevel::RoleSeparated {
            let structural = structural_caps(&version.document);
            if !structural.is_empty() {
                caps.extend(structural);
                level = KeyAssuranceLevel::SingleKey;
            }
        }

        // Item 5: whether this version lifts an earlier unauthorized witness
        // change — it is authorized by the recovery key in force before that
        // change. While one stands, a witness it admitted does not witness.
        let restores = witness_taint
            .as_ref()
            .is_some_and(|t| authorized_by(version, t.recovery.as_ref()));
        let witnessed = match &witness_taint {
            None => version.witness == WitnessFact::Witnessed,
            Some(t) => version.witness == WitnessFact::Witnessed && t.witnessed(version),
        };

        if level == KeyAssuranceLevel::Recoverable
            && let Some(d) = decl
        {
            let level3 = level3_caps(version, d, previous, history, witnessed);
            if !level3.is_empty() {
                caps.extend(level3);
                level = KeyAssuranceLevel::RoleSeparated;
            }
        }

        // Item 3, last condition: judged for a version declaring level 3
        // against a previous version that declared it too, whatever other cap
        // applies, because item 5 carries it forward.
        let unauthorized_witness_change = declared == KeyAssuranceLevel::Recoverable
            && previous.is_some_and(|p| p.level == KeyAssuranceLevel::Recoverable)
            && witness_set_weakened(previous_witness_set, version.witness_set.as_ref())
            && !version.quorum_evidence
            && !authorized_by(
                version,
                previous.and_then(|p| p.recovery_commitment.as_ref()),
            );
        if unauthorized_witness_change {
            caps.push(Cap::WitnessChangeUnauthorized);
            level = level.min(KeyAssuranceLevel::RoleSeparated);
        } else if witness_taint.is_some() && !restores {
            caps.push(Cap::WitnessChangeUnrestored);
            level = level.min(KeyAssuranceLevel::RoleSeparated);
        }

        if unauthorized_witness_change {
            let admitted = admitted_by(previous_witness_set, version.witness_set.as_ref());
            match &mut witness_taint {
                Some(t) => t.admitted.extend(admitted),
                None => {
                    witness_taint = Some(WitnessTaint {
                        recovery: previous.and_then(|p| p.recovery_commitment.clone()),
                        admitted,
                    })
                }
            }
        } else if restores {
            witness_taint = None;
        }

        out.push(EstablishedLevel {
            version_id: version.version_id.clone(),
            declared,
            level,
            caps,
        });
        previous = decl;
        previous_witness_set = version.witness_set.as_ref();
    }
    out
}

/// An unauthorized change of the witness set or threshold not yet restored
/// (VTI-KEY-199 item 5).
struct WitnessTaint {
    /// The recovery commitment in force before the change: what must authorize
    /// the version that restores the witness set. Never one declared after the
    /// change, which the change's own witnesses may have let through.
    recovery: Option<RecoveryCommitment>,
    /// Every witness the unauthorized change (or changes) admitted.
    admitted: BTreeSet<String>,
}

impl WitnessTaint {
    /// Whether `version` was witnessed by witnesses the change did not admit:
    /// enough of them to meet its threshold. A method that cannot attribute
    /// approvals cannot show this.
    fn witnessed(&self, version: &VersionFacts) -> bool {
        version.witness_approvals.as_ref().is_some_and(|a| {
            let counted: BTreeSet<&str> = a
                .witnesses
                .iter()
                .map(String::as_str)
                .filter(|w| !self.admitted.contains(*w))
                .collect();
            a.threshold >= 1 && counted.len() as u64 >= a.threshold
        })
    }
}

/// Whether `version` is authorized by `recovery`: by t of its members, for a
/// threshold custodian (VTI-KEY-215). No recovery commitment authorizes
/// nothing.
fn authorized_by(version: &VersionFacts, recovery: Option<&RecoveryCommitment>) -> bool {
    recovery.is_some_and(|rc| {
        let named: BTreeSet<&str> = rc.commitments().into_iter().collect();
        let by: BTreeSet<&str> = version
            .authorizing_commitments
            .iter()
            .map(String::as_str)
            .filter(|c| named.contains(c))
            .collect();
        by.len() as u64 >= rc.required()
    })
}

/// Whether `current` alters the witness set of `previous` or lowers its
/// threshold (VTI-KEY-199 item 3, VTI-KEY-129 item 4). Removing every witness
/// alters the set; adding witnesses where there were none does too.
fn witness_set_weakened(previous: Option<&WitnessSet>, current: Option<&WitnessSet>) -> bool {
    match (previous, current) {
        (None, None) => false,
        (Some(p), Some(c)) => p.members() != c.members() || c.threshold < p.threshold,
        _ => true,
    }
}

/// The witnesses `current` has that `previous` did not.
fn admitted_by(previous: Option<&WitnessSet>, current: Option<&WitnessSet>) -> BTreeSet<String> {
    let before = previous.map(WitnessSet::members).unwrap_or_default();
    current
        .map(|c| {
            c.witnesses
                .iter()
                .filter(|w| !before.contains(w.as_str()))
                .cloned()
                .collect()
        })
        .unwrap_or_default()
}

/// Item 2: `keyRoles` present, and no method in two relationships.
fn structural_caps(document: &Value) -> Vec<Cap> {
    let mut caps = Vec::new();
    if !document.get("keyRoles").is_some_and(Value::is_object) {
        caps.push(Cap::NoKeyRoles);
    }
    let did = document.get("id").and_then(Value::as_str).unwrap_or("");
    let mut seen = BTreeSet::new();
    let mut reported = BTreeSet::new();
    for rel in RELATIONSHIPS {
        // A relationship lists each method once for this rule; a method listed
        // twice in the same relationship is not "in two relationships".
        let ids: BTreeSet<String> = relationship_ids(document, did, rel).into_iter().collect();
        for id in ids {
            if !seen.insert(id.clone()) && reported.insert(id.clone()) {
                caps.push(Cap::MethodInTwoRelationships(id));
            }
        }
    }
    caps
}

/// Item 3, for a version that declares level 3 and survived items 2 and 4.
///
/// `witnessed` is whether the version counts as witnessed: its method's word,
/// less the witnesses item 5 disregards.
fn level3_caps(
    version: &VersionFacts,
    declaration: &Declaration,
    previous: Option<&Declaration>,
    history: &History,
    witnessed: bool,
) -> Vec<Cap> {
    let mut caps = Vec::new();
    let Some(rc) = &declaration.recovery_commitment else {
        return vec![Cap::NoRecoveryCommitment];
    };
    let Some(committed) = &version.next_key_hashes else {
        return vec![Cap::CommitmentsNotShown];
    };
    let committed: BTreeSet<&str> = committed.iter().map(String::as_str).collect();
    let named: BTreeSet<&str> = rc.commitments().into_iter().collect();
    for c in &named {
        if !committed.contains(c) {
            caps.push(Cap::CommitmentNotCommitted((*c).to_string()));
        }
    }
    if !committed.is_empty() && committed.iter().all(|c| named.contains(c)) {
        caps.push(Cap::CommitmentIsEveryCommitment);
    }
    if let RecoveryCommitment::Threshold {
        threshold,
        commitments,
    } = rc
        && (*threshold < 2 || *threshold >= commitments.len() as u64)
    {
        caps.push(Cap::BadThreshold);
    }
    if version.witness != WitnessFact::MethodHasNone
        && !witnessed
        && !history.threshold_stands_in_for_witness
    {
        caps.push(Cap::NotWitnessed);
    }
    if let Some(prev) = previous {
        let changed = match &prev.recovery_commitment {
            Some(prev_rc) => !prev_rc.same_as(rc),
            None => true,
        };
        if changed && !witnessed && !authorized_by(version, prev.recovery_commitment.as_ref()) {
            caps.push(Cap::CommitmentChangedUnauthorized);
        }
    }
    caps
}

/// The absolute ids of the methods a relationship lists, embedded or by
/// reference.
fn relationship_ids(document: &Value, did: &str, relationship: &str) -> Vec<String> {
    document
        .get(relationship)
        .and_then(Value::as_array)
        .map(|entries| {
            entries
                .iter()
                .filter_map(|e| match e {
                    Value::String(s) => Some(absolute(did, s)),
                    Value::Object(o) => o
                        .get("id")
                        .and_then(Value::as_str)
                        .map(|s| absolute(did, s)),
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default()
}

/// A method id made absolute against the document's DID.
pub(crate) fn absolute(did: &str, id: &str) -> String {
    if id.starts_with('#') {
        format!("{did}{id}")
    } else {
        id.to_string()
    }
}

/// The verification method a version publishes under `id`, embedded in a
/// relationship or in `verificationMethod`.
fn method<'a>(document: &'a Value, did: &str, id: &str) -> Option<&'a Value> {
    let matches = |v: &&Value| {
        v.get("id")
            .and_then(Value::as_str)
            .is_some_and(|vid| absolute(did, vid) == id)
    };
    document
        .get("verificationMethod")
        .and_then(Value::as_array)
        .and_then(|vms| vms.iter().find(matches))
        .or_else(|| {
            RELATIONSHIPS.iter().find_map(|rel| {
                document
                    .get(*rel)
                    .and_then(Value::as_array)
                    .and_then(|e| e.iter().filter(|v| v.is_object()).find(matches))
            })
        })
}

/// The key an attestation artefact was verified under: its method id
/// (absolute) and the public key that verified the proof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigningKey {
    /// The verification method's absolute id (`did#fragment`).
    pub method_id: String,
    /// The key that verified the proof, as `publicKeyMultibase`.
    pub public_key_multibase: String,
}

/// An attestation artefact's level, judged by the versions in which its
/// signing key was bound (VTI-KEY-201). Only [`artefact_level`] constructs one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArtefactLevel {
    level: KeyAssuranceLevel,
}

impl ArtefactLevel {
    /// The level the artefact is judged at.
    pub fn level(self) -> KeyAssuranceLevel {
        self.level
    }
}

/// Judge an attestation artefact at the level of the signer's identity in the
/// versions in which the artefact's key is bound — to `attestation` in
/// `keyRoles`, or, in a version at level 1, listed in `assertionMethod` — and
/// not at the current version's level (VTI-KEY-201).
///
/// A key counts as bound only where the version publishes that method id
/// **with that public key**. Where it is bound in several versions, the lowest
/// of their levels is the artefact's. `None` where no version binds it: the
/// artefact has no level, and a verifier refuses it.
///
/// `levels` must be [`establish_levels`] over the same `history`.
pub fn artefact_level(
    history: &History,
    levels: &[EstablishedLevel],
    key: &SigningKey,
) -> Option<ArtefactLevel> {
    let mut lowest: Option<KeyAssuranceLevel> = None;
    for (version, established) in history.versions.iter().zip(levels) {
        if established.version_id != version.version_id {
            return None;
        }
        let doc = &version.document;
        let did = doc.get("id").and_then(Value::as_str).unwrap_or("");
        let publishes_key = method(doc, did, &key.method_id)
            .and_then(|m| m.get("publicKeyMultibase"))
            .and_then(Value::as_str)
            .is_some_and(|pk| pk == key.public_key_multibase);
        if !publishes_key {
            continue;
        }
        let bound = if established.level >= KeyAssuranceLevel::RoleSeparated {
            doc.get("keyRoles")
                .and_then(|r| r.get("attestation"))
                .and_then(Value::as_array)
                .is_some_and(|ids| {
                    ids.iter()
                        .filter_map(Value::as_str)
                        .any(|id| absolute(did, id) == key.method_id)
                })
        } else {
            relationship_ids(doc, did, "assertionMethod").contains(&key.method_id)
        };
        if bound {
            lowest = Some(lowest.map_or(established.level, |l| l.min(established.level)));
        }
    }
    lowest.map(|level| ArtefactLevel { level })
}

#[cfg(test)]
mod tests;
