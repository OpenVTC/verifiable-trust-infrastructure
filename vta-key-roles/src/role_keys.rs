//! Role keys by level — the pure half (CONVENTIONS §5.1, §5.5, §6.1;
//! VTI-KEY-110, VTI-KEY-112, VTI-KEY-113, VTI-KEY-116, VTI-KEY-184).
//!
//! What a key-role identity's keys are, before and after the change that
//! publishes them:
//!
//! - [`plan_mint`] decides, for each [`RoleKeyRequest`], whether this VTA may
//!   mint it at the requested level and from where ([`Origin`]). **Level 2
//!   only**: every role a level-2 identity holds is derived from the context's
//!   base (VTI-KEY-110 permits it for `attestation`, VTI-KEY-116 for `update`
//!   and its successor; CONVENTIONS §5.1 requires it for `operational` and
//!   `messaging`). Level 3 needs generated keys under a role-key KEK, which this
//!   build does not have, so it is refused with `vta/dids:unsupportedKeyType`
//!   (*cannot be minted by this VTA*) rather than minted derived.
//! - A minted key is a [`PendingKey`] in the plan that minted it: unusable and
//!   unpublished (CONVENTIONS §6.1) — no key record, no custodian record, no
//!   signing door reaches it. It becomes the identity's only when the plan is
//!   applied, and is destroyed if the plan lapses, is superseded or aborted.
//! - When it is applied, each key gets a custodian record, a [`RoleBinding`]
//!   (CONVENTIONS §2.1 item 6), which says which identity and role it serves
//!   and how it may leave the VTA ([`ExportPolicy`], §5.5).
//!
//! The derivation itself, and the store the records live in, are
//! `vta-service`'s (`operations::dids::role_keys`, through
//! `operations::key_custody`): this module does no I/O and chooses no path.

use serde::{Deserialize, Serialize};
use vta_sdk::key_assurance::KeyAssuranceLevel;
use vta_sdk::specs::vta::dids::create::v1_5::{IdentityKeyRole, KeyType};

use crate::registry::{Origin, registration};
use crate::render::{RenderError, fragment_for, sdk_key_type};

/// `vta/dids:notApplicableToRole` (CONVENTIONS §17).
pub const NOT_APPLICABLE_TO_ROLE: &str = "vta/dids:notApplicableToRole";
/// `vta/dids:assuranceLevelMismatch` (CONVENTIONS §17).
pub const ASSURANCE_LEVEL_MISMATCH: &str = "vta/dids:assuranceLevelMismatch";

/// Which key of a role a minted key is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum KeySlot {
    /// The key that serves the role once the change is published.
    Current,
    /// The routine successor of an `update` key, committed to and not yet
    /// revealed (VTI-KEY-116; CONVENTIONS §8, `committed`). Only `update` has
    /// one.
    Successor,
}

/// One key a change needs: its role, algorithm and slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RoleKeyRequest {
    /// The role it will serve.
    pub role: IdentityKeyRole,
    /// Its algorithm.
    pub key_type: KeyType,
    /// Which key of the role it is.
    pub slot: KeySlot,
}

/// Why a key cannot be minted. Every case is refused; none is repaired by
/// picking another algorithm, level or role (VTI-KEY-184: a substitution is a
/// downgrade nobody approved).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum RoleKeyRefusal {
    /// A role this build does not register (VTI-KEY-074).
    #[error("the role `{0}` is not one this VTA registers")]
    UnregisteredRole(String),
    /// The algorithm does not suit the role (CONVENTIONS §2.2).
    #[error("a {key_type} key cannot serve the `{role}` role")]
    UnsupportedKeyType {
        /// The role.
        role: String,
        /// The algorithm asked for.
        key_type: String,
    },
    /// A role whose keys the VTA never mints: `authenticator` keys are
    /// enrolled by the person's own authenticator (CONVENTIONS §2.3).
    #[error("the VTA never mints `{0}` keys; they are enrolled")]
    NotMinted(String),
    /// A successor asked for a role that has none: only `update` commits to a
    /// successor (VTI-KEY-116).
    #[error("only the `update` role has a successor key; `{0}` has none")]
    NoSuccessor(String),
    /// Level 1 binds no role (VTI-KEY-070), so it has no role keys to mint.
    #[error("a level-1 identity binds no role; it has no role keys")]
    LevelBindsNoRole,
    /// Level 3 keys are generated under a role-key KEK (VTI-KEY-118), which
    /// this build does not hold yet: refused rather than minted derived.
    #[error(
        "this VTA cannot yet mint level-3 role keys (generated, under a role-key KEK); \
         create the identity at level 2"
    )]
    LevelNotMintable,
}

impl RoleKeyRefusal {
    /// The family error code (CONVENTIONS §17).
    pub fn code(&self) -> &'static str {
        match self {
            Self::UnregisteredRole(_) | Self::NotMinted(_) | Self::NoSuccessor(_) => {
                NOT_APPLICABLE_TO_ROLE
            }
            Self::UnsupportedKeyType { .. } | Self::LevelNotMintable => crate::UNSUPPORTED_KEY_TYPE,
            Self::LevelBindsNoRole => ASSURANCE_LEVEL_MISMATCH,
        }
    }
}

/// Decide, for every key a change needs, where this VTA mints it at `level` —
/// or refuse the whole change (CONVENTIONS §6.1: the plan is exactly what is
/// applied, or nothing).
///
/// At level 2 every role this VTA mints is [`Origin::Derived`]: the first
/// origin the registry gives `attestation` and `update` at level 2, and the
/// only one it gives `operational` and `messaging`. A `messaging` key is
/// derived at a path of its own (see [`ExportPolicy`] and the crate docs of
/// `vta-service`'s `operations::dids::role_keys`): VTI-KEY-184 permits an
/// X25519 key computed from an Ed25519 key derived for it alone and published
/// nowhere.
pub fn plan_mint(
    level: KeyAssuranceLevel,
    requests: &[RoleKeyRequest],
) -> Result<Vec<(RoleKeyRequest, Origin)>, RoleKeyRefusal> {
    if level < KeyAssuranceLevel::RoleSeparated {
        return Err(RoleKeyRefusal::LevelBindsNoRole);
    }
    if level >= KeyAssuranceLevel::Recoverable {
        return Err(RoleKeyRefusal::LevelNotMintable);
    }
    let mut out = Vec::with_capacity(requests.len());
    for request in requests {
        let name = request.role.to_string();
        let Some(reg) = registration(request.role) else {
            return Err(RoleKeyRefusal::UnregisteredRole(name));
        };
        let origins = reg.origins(level);
        if origins.contains(&Origin::Enrolled) {
            return Err(RoleKeyRefusal::NotMinted(name));
        }
        if !reg.accepts(request.key_type) || sdk_key_type(request.key_type).is_none() {
            return Err(RoleKeyRefusal::UnsupportedKeyType {
                role: name,
                key_type: request.key_type.to_string(),
            });
        }
        if request.slot == KeySlot::Successor && request.role != IdentityKeyRole::Update {
            return Err(RoleKeyRefusal::NoSuccessor(name));
        }
        // Level 2 derives every role it mints. A registry that stops offering
        // `Derived` at level 2 is refused here, never generated by default.
        if !origins.contains(&Origin::Derived) {
            return Err(RoleKeyRefusal::LevelNotMintable);
        }
        out.push((*request, Origin::Derived));
    }
    Ok(out)
}

/// How a role key may leave the VTA (CONVENTIONS §5.5; VTI-KEY-110,
/// VTI-KEY-112, VTI-KEY-113).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExportPolicy {
    /// `keys/export-secret:neverExportable` whatever the caller's authority,
    /// and `keys/set-exportability:notPermittedForThisKey` for `exportable:
    /// true`: `attestation` and `update` keys.
    pub never_exportable: bool,
    /// Whether the key is in the VTA's own backup. A level-2 key is: it is
    /// derived from the seed, and a restore brings it back (VTI-KEY-112
    /// permits the VTA's own backup and no other).
    pub in_backups: bool,
}

impl ExportPolicy {
    /// The policy of a `role` key at `level`.
    pub fn of(role: IdentityKeyRole, level: KeyAssuranceLevel) -> Self {
        Self {
            never_exportable: matches!(
                role,
                IdentityKeyRole::Attestation | IdentityKeyRole::Update
            ),
            in_backups: level < KeyAssuranceLevel::Recoverable,
        }
    }
}

/// Where a pending key's private half is, while it is pending. Never the
/// private half itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "origin", rename_all = "camelCase", deny_unknown_fields)]
#[non_exhaustive]
pub enum PendingMaterial {
    /// Derived from the seed at a path the VTA allocated under the context's
    /// base. Nothing else is stored: the plan's row is the key's only handle,
    /// so dropping it destroys the key — the path is never handed out again.
    #[serde(rename_all = "camelCase")]
    Derived {
        /// The context whose base the path is under.
        context_id: String,
        /// The allocated path.
        derivation_path: String,
        /// The seed generation it was derived from.
        seed_id: u32,
    },
}

/// A key a plan minted when it was computed, held `pending` — unusable and
/// unpublished — until the plan is applied, and destroyed if it is not
/// (CONVENTIONS §6.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PendingKey {
    /// The role it would serve, by name.
    pub role: String,
    /// Which key of the role.
    pub slot: KeySlot,
    /// Its algorithm.
    pub key_type: KeyType,
    /// Its `publicKeyMultibase`, as the preview shows it: the key the approval
    /// binds.
    pub public_key_multibase: String,
    /// Where its private half is.
    pub material: PendingMaterial,
    /// The operator-facing label the request gave it (`keys/add`'s `label`),
    /// written to its key record when it is activated. Custody data: never
    /// published, never in a preview (CONVENTIONS §11).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// A successor minted for a planned rotation (`keys/rotate`): the
    /// predecessor it replaces and the schedule the request asked for, from
    /// which activation writes both keys' [`crate::rotate::KeySchedule`]
    /// (CONVENTIONS §10.2). `None` for every other key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub switch: Option<crate::rotate::Switch>,
}

impl PendingKey {
    /// The fragment its verification method gets, derived from the key alone
    /// (VTI-KEY-150).
    pub fn fragment(&self) -> Result<String, RenderError> {
        let raw = raw_public_key(self.key_type, &self.public_key_multibase)?;
        fragment_for(self.key_type, &raw)
    }

    /// The raw public key, without its multicodec prefix.
    pub fn raw_public_key(&self) -> Result<Vec<u8>, RenderError> {
        raw_public_key(self.key_type, &self.public_key_multibase)
    }
}

/// The raw public key a Multikey `publicKeyMultibase` of `key_type` carries:
/// refused unless its multicodec is that type's.
pub fn raw_public_key(
    key_type: KeyType,
    public_key_multibase: &str,
) -> Result<Vec<u8>, RenderError> {
    let codec = sdk_key_type(key_type).ok_or(RenderError::MalformedPublicKey(key_type))?;
    let (_, bytes) = vta_sdk::bounded_multibase::decode(public_key_multibase)
        .map_err(|_| RenderError::MalformedPublicKey(key_type))?;
    let prefix = codec.multicodec_public();
    bytes
        .strip_prefix(prefix)
        .map(<[u8]>::to_vec)
        .ok_or(RenderError::MalformedPublicKey(key_type))
}

/// The custodian record of a published role key (CONVENTIONS §2.1 item 6):
/// which identity and role it serves, and how it may leave the VTA. Written
/// with the key's record when the plan that minted it is applied, and read by
/// every `keys/*` surface that could otherwise release, re-open or withdraw it
/// (§5.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RoleBinding {
    /// The key's record id.
    pub key_id: String,
    /// The identity it serves.
    pub did: String,
    /// The role, by name. A key serves one role for its whole life (§2.1
    /// item 3).
    pub role: String,
    /// Which key of the role.
    pub slot: KeySlot,
    /// The identity's level when the key was bound, by number.
    pub assurance_level: u8,
    /// How it may leave the VTA.
    pub export: ExportPolicy,
    /// The plan that minted it.
    pub preview_id: String,
    /// Unix seconds.
    pub bound_at: i64,
}

#[cfg(test)]
#[path = "role_keys_tests.rs"]
mod tests;
