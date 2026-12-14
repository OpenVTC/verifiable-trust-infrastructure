use serde::{Deserialize, Serialize};

use crate::keys::KeyStatus;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "camelCase")]
pub struct RevokeKeyBody {
    #[serde(rename = "keyId", alias = "key_id")]
    pub key_id: String,
    /// `keys/*` 0.2: the owner whose namespace `keyId` is looked up in, where
    /// that is not the caller's own (`keys/_shared/0.2` CONVENTIONS §6.3).
    /// Absent, a name that is not a DID URL resolves in the caller's own
    /// namespace and nowhere else. Grants nothing. Never sent on 0.1.
    #[serde(default, rename = "keyOwner", skip_serializing_if = "Option::is_none")]
    pub key_owner: Option<String>,
    /// Optional human-readable rationale, recorded with the revocation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "camelCase")]
pub struct RevokeKeyResultBody {
    #[serde(rename = "keyId", alias = "key_id")]
    pub key_id: String,
    pub status: KeyStatus,
    #[serde(rename = "updatedAt", alias = "updated_at")]
    #[serde(with = "affinidi_time::serde_rfc3339")]
    #[cfg_attr(feature = "openapi", schema(value_type = String, format = DateTime))]
    pub updated_at: std::time::SystemTime,
}
