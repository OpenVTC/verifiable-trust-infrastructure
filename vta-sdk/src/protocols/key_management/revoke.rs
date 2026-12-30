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

/// The `ext` namespace that names keys whose stored secret was not destroyed,
/// in a reply to `keys/revoke` and `vta/contexts/delete`. The published replies
/// have no member for it.
pub const KEY_SECRET_EXT: &str = "org.openvtc.key-secret";

/// A key that is revoked or deleted, while its stored secret is not known to be
/// destroyed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct KeySecretLeft {
    pub key_id: String,
    pub reason: String,
}

impl KeySecretLeft {
    pub fn new(key_id: impl Into<String>, reason: impl Into<String>) -> Self {
        Self {
            key_id: key_id.into(),
            reason: reason.into(),
        }
    }
}

/// `left` as a reply's `ext` member.
#[must_use]
pub fn secrets_left_ext(left: &[KeySecretLeft]) -> serde_json::Value {
    serde_json::json!({ KEY_SECRET_EXT: { "notDestroyed": left } })
}

/// The keys a reply's `ext` member names, none where it says nothing of them.
/// One that cannot be read is told as such, never as nothing.
#[must_use]
pub fn secrets_left(ext: &serde_json::Value) -> Vec<KeySecretLeft> {
    let Some(said) = ext.get(KEY_SECRET_EXT) else {
        return Vec::new();
    };
    serde_json::from_value(said["notDestroyed"].clone()).unwrap_or_else(|_| {
        vec![KeySecretLeft::new(
            "(unnamed)",
            "the VTA reported a secret it did not destroy, in a form this client cannot read",
        )]
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_reply_names_the_secrets_left() {
        let left = vec![KeySecretLeft::new("k", "why")];
        assert_eq!(secrets_left(&secrets_left_ext(&left)), left);
        assert!(secrets_left(&serde_json::Value::Null).is_empty());
        assert!(secrets_left(&serde_json::json!({ "org.example": {} })).is_empty());
        let unread = serde_json::json!({ KEY_SECRET_EXT: { "other": 1 } });
        assert_eq!(secrets_left(&unread).len(), 1);
    }
}
