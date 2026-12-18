//! A verifier's minimum level per use (VTI-KEY-200).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::{ArtefactLevel, EstablishedLevel, KeyAssuranceLevel};

/// What a verifier is about to rely on a service DID's material for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum AssuranceUse<'a> {
    /// An attestation artefact of this kind — a credential type, `statusList`,
    /// an endorsement — as the verifier names its kinds.
    Attestation(&'a str),
    /// Operational material: a Trust Task response, a message, an invitation
    /// link (an invitation credential is an attestation artefact, VTI-KEY-080).
    Operational,
}

/// A verifier's minimum key assurance level for each use (VTI-KEY-200).
///
/// The minimum for a use is the **highest** of `default_minimum`, the entry
/// for the use, and the entry for the issuer: an operator who names a stricter
/// minimum anywhere gets it, and no entry can loosen another. The default
/// accepts level 1 everywhere, which is what a verifier did before levels
/// existed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct KeyAssurancePolicy {
    /// The minimum for every use and issuer not named below.
    #[serde(default = "level_one")]
    pub default_minimum: KeyAssuranceLevel,
    /// The minimum for each kind of attestation artefact.
    #[serde(default)]
    pub attestation: BTreeMap<String, KeyAssuranceLevel>,
    /// The minimum for operational material.
    #[serde(default)]
    pub operational: Option<KeyAssuranceLevel>,
    /// The minimum for each issuer, by DID.
    #[serde(default)]
    pub issuers: BTreeMap<String, KeyAssuranceLevel>,
}

fn level_one() -> KeyAssuranceLevel {
    KeyAssuranceLevel::SingleKey
}

impl Default for KeyAssurancePolicy {
    fn default() -> Self {
        Self {
            default_minimum: KeyAssuranceLevel::SingleKey,
            attestation: BTreeMap::new(),
            operational: None,
            issuers: BTreeMap::new(),
        }
    }
}

/// Material refused because its signer's level is below the verifier's
/// minimum for the use.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{issuer} is at {level}, below the {minimum} this verifier requires for this use")]
pub struct BelowMinimum {
    /// The signer.
    pub issuer: String,
    /// The level established for it.
    pub level: KeyAssuranceLevel,
    /// The minimum it fell below.
    pub minimum: KeyAssuranceLevel,
}

impl KeyAssurancePolicy {
    /// The minimum level this policy requires of `issuer` for `usage`.
    pub fn minimum_for(&self, usage: AssuranceUse<'_>, issuer: &str) -> KeyAssuranceLevel {
        let by_use = match usage {
            AssuranceUse::Attestation(kind) => self.attestation.get(kind).copied(),
            AssuranceUse::Operational => self.operational,
        };
        [
            Some(self.default_minimum),
            by_use,
            self.issuers.get(issuer).copied(),
        ]
        .into_iter()
        .flatten()
        .max()
        .unwrap_or(KeyAssuranceLevel::SingleKey)
    }

    /// Apply the minimum to a version's established level (VTI-KEY-200). Takes
    /// only an [`EstablishedLevel`], never a declared one.
    pub fn check_version(
        &self,
        established: &EstablishedLevel,
        usage: AssuranceUse<'_>,
        issuer: &str,
    ) -> Result<(), BelowMinimum> {
        self.check(established.level(), usage, issuer)
    }

    /// Apply the minimum to an attestation artefact, judged at the level of
    /// the versions binding its key (VTI-KEY-201).
    pub fn check_artefact(
        &self,
        artefact: ArtefactLevel,
        kind: &str,
        issuer: &str,
    ) -> Result<(), BelowMinimum> {
        self.check(artefact.level(), AssuranceUse::Attestation(kind), issuer)
    }

    fn check(
        &self,
        level: KeyAssuranceLevel,
        usage: AssuranceUse<'_>,
        issuer: &str,
    ) -> Result<(), BelowMinimum> {
        let minimum = self.minimum_for(usage, issuer);
        if level < minimum {
            return Err(BelowMinimum {
                issuer: issuer.to_string(),
                level,
                minimum,
            });
        }
        Ok(())
    }
}
