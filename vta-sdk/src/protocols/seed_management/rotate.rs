use serde::{Deserialize, Serialize};

/// Why a seed is not rotated, for every door that refuses it: the VTA, its
/// offline command, and the clients, which ask an older VTA no more either.
///
/// The key a VTA's store is encrypted with is derived from the active seed, and
/// a rotation does not encrypt the store again.
pub const SEED_ROTATION_REFUSED: &str = "a seed rotation is refused and nothing was changed: after \
     one the VTA cannot open its own store when it starts again. To replace the keys of a DID, \
     rotate that DID's keys instead. If the seed of this VTA was rotated before and it has not \
     been stopped since, do not stop it, not even to upgrade it: first export a \
     backup (`pnm backup export`), then set up a new VTA and import the backup there (`pnm \
     backup import --move`)";

#[derive(Clone, Serialize, Deserialize, Default)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct RotateSeedBody {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mnemonic: Option<String>,
}

// Manual Debug — `mnemonic` is the BIP-39 phrase that bootstraps the
// new active seed. Redact via `{:?}`; Serialize is unchanged so the
// rotate-seed wire call still carries the field.
impl std::fmt::Debug for RotateSeedBody {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RotateSeedBody")
            .field("mnemonic", &self.mnemonic.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "camelCase")]
pub struct RotateSeedResultBody {
    #[serde(alias = "previous_seed_id")]
    pub previous_seed_id: u32,
    #[serde(alias = "new_seed_id")]
    pub new_seed_id: u32,
}
