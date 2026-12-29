use serde::{Deserialize, Serialize};

use crate::credentials::CredentialBundle;
use crate::did_secrets::SecretEntry;

/// A self-contained bundle for provisioning an application context.
///
/// Contains everything an independent application needs to connect to the VTA,
/// authenticate, and self-administer its context. Optionally includes DID
/// material (document, log entry, keys) when a DID was created during
/// provisioning.
///
/// Post-Phase-5 the canonical transport is [`crate::sealed_transfer`]
/// (`SealedPayloadV1::ContextProvision`) — HPKE-sealed, armored, with a
/// producer assertion anchoring trust. This struct is now only what rides
/// inside that envelope.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContextProvisionBundle {
    /// Context identifier.
    pub context_id: String,
    /// Human-readable context name.
    pub context_name: String,
    /// VTA service public URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vta_url: Option<String>,
    /// VTA service DID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vta_did: Option<String>,
    /// Admin credential bundle for the provisioned context.
    pub credential: CredentialBundle,
    /// DID of the admin identity created for this context.
    pub admin_did: String,
    /// DID material, present when a DID was created during provisioning.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub did: Option<ProvisionedDid>,
}

/// A hand-over of an existing context whose administrator is the
/// **recipient's own key**: the bundle carries no admin private key.
///
/// Produced by `pnm contexts reprovision` / `vta contexts reprovision` by
/// default. The recipient's bootstrap request already names an Ed25519
/// `did:key` the recipient minted and holds (`BootstrapRequest::client_did`,
/// VTI-CLT-001); the producer enrols that DID as an admin of the context in a
/// bootstrap entry whose claim deadline (`claimBy`) is [`Self::expires_at`]
/// (VTI-CLT-014), and seals this record to the same key. The private key never
/// leaves the recipient (VTI-CLT-002). The recipient takes the grant up by
/// rotating the entry onto a long-term key it mints with `acl/swap-key`
/// (VTI-CLT-022, VTI-CLT-025); if it never does, the entry lapses at
/// [`Self::expires_at`] (VTI-ACL-004).
///
/// Sealed as [`crate::sealed_transfer::SealedPayloadV1::ContextAdminGrant`],
/// a variant of its own rather than a change to [`ContextProvisionBundle`],
/// whose `credential` every existing opener requires.
///
/// The admin claim here is informational: the VTA's ACL is the authority, and
/// the recipient learns whether it holds the grant by authenticating.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[non_exhaustive]
pub struct ContextAdminGrantBundle {
    /// Context identifier.
    pub context_id: String,
    /// Human-readable context name.
    pub context_name: String,
    /// VTA service DID.
    pub vta_did: String,
    /// VTA service public URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vta_url: Option<String>,
    /// The DID enrolled as the context's administrator: the recipient's own
    /// request `did:key`.
    pub admin_did: String,
    /// Unix-epoch seconds at which the provisional entry lapses unless the
    /// recipient has rolled it over.
    pub expires_at: u64,
    /// The label written on the provisional entry. The recipient keeps it on
    /// the long-term entry it rolls over to, so a later reprovision can find
    /// it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// DID material, present when the context has a DID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub did: Option<ProvisionedDid>,
}

impl ContextAdminGrantBundle {
    /// A grant of `context_id` to `admin_did` at `vta_did`, provisional until
    /// `expires_at`.
    pub fn new(
        context_id: impl Into<String>,
        context_name: impl Into<String>,
        vta_did: impl Into<String>,
        admin_did: impl Into<String>,
        expires_at: u64,
    ) -> Self {
        Self {
            context_id: context_id.into(),
            context_name: context_name.into(),
            vta_did: vta_did.into(),
            vta_url: None,
            admin_did: admin_did.into(),
            expires_at,
            label: None,
            did: None,
        }
    }

    /// Set the VTA's public URL.
    pub fn with_vta_url(mut self, url: Option<String>) -> Self {
        self.vta_url = url;
        self
    }

    /// Set the label written on the provisional entry.
    pub fn with_label(mut self, label: Option<String>) -> Self {
        self.label = label;
        self
    }

    /// Attach the context DID's material.
    pub fn with_did(mut self, did: Option<ProvisionedDid>) -> Self {
        self.did = did;
        self
    }
}

/// DID material included when a DID is created during context provisioning.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProvisionedDid {
    /// The DID identifier (e.g. `did:webvh:...`).
    pub id: String,
    /// DID document (JSON).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub did_document: Option<serde_json::Value>,
    /// Serialized DID log entry for `did.jsonl`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_entry: Option<String>,
    /// Private keys associated with the DID. An entry of a key type this SDK
    /// does not know is skipped with a warning on reading.
    #[serde(deserialize_with = "crate::did_secrets::deserialize_known_secrets")]
    pub secrets: Vec<SecretEntry>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_credential() -> CredentialBundle {
        CredentialBundle::new("did:key:z6Mk123", "z1234567890", "did:key:z6MkVTA")
    }

    /// The grant round-trips as a sealed payload under its own tag, and has
    /// no member that could carry an admin private key (VTI-CLT-002).
    #[cfg(feature = "sealed-transfer")]
    #[test]
    fn context_admin_grant_round_trips_and_carries_no_admin_key() {
        let grant = ContextAdminGrantBundle::new(
            "my-app",
            "My Application",
            "did:webvh:abc:example.com",
            "did:key:z6MkRecipient",
            1_900_000_000,
        )
        .with_vta_url(Some("https://vta.example.com".into()))
        .with_label(Some("admin-reprovision".into()));
        let payload = crate::sealed_transfer::SealedPayloadV1::ContextAdminGrant(Box::new(grant));
        let json = serde_json::to_value(&payload).unwrap();
        let inner = &json["context_admin_grant"];
        assert_eq!(inner["adminDid"], "did:key:z6MkRecipient");
        assert_eq!(inner["expiresAt"], 1_900_000_000u64);
        assert!(inner.get("credential").is_none());
        assert!(!json.to_string().contains("privateKeyMultibase"));
        let back: crate::sealed_transfer::SealedPayloadV1 = serde_json::from_value(json).unwrap();
        let crate::sealed_transfer::SealedPayloadV1::ContextAdminGrant(back) = back else {
            panic!("the same variant");
        };
        assert_eq!(back.context_id, "my-app");

        // A member it does not know (say, a smuggled credential) is refused.
        let mut extra = serde_json::to_value(&*back).unwrap();
        extra["credential"] = serde_json::json!({"privateKeyMultibase": "z1"});
        assert!(serde_json::from_value::<ContextAdminGrantBundle>(extra).is_err());
    }

    #[test]
    fn test_serde_json_roundtrip_without_did() {
        let bundle = ContextProvisionBundle {
            context_id: "my-app".to_string(),
            context_name: "My Application".to_string(),
            vta_url: Some("https://vta.example.com".to_string()),
            vta_did: Some("did:webvh:abc:example.com".to_string()),
            credential: sample_credential(),
            admin_did: "did:key:z6Mk123".to_string(),
            did: None,
        };
        let json = serde_json::to_string(&bundle).unwrap();
        let decoded: ContextProvisionBundle = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded.context_id, "my-app");
        assert_eq!(decoded.context_name, "My Application");
        assert_eq!(decoded.admin_did, "did:key:z6Mk123");
        assert_eq!(decoded.credential.did, "did:key:z6Mk123");
        assert!(decoded.did.is_none());
    }

    #[test]
    fn test_serde_json_roundtrip_with_did() {
        let bundle = ContextProvisionBundle {
            context_id: "my-app".to_string(),
            context_name: "My Application".to_string(),
            vta_url: None,
            vta_did: None,
            credential: sample_credential(),
            admin_did: "did:key:z6Mk123".to_string(),
            did: Some(ProvisionedDid {
                id: "did:webvh:abc:example.com".to_string(),
                did_document: Some(serde_json::json!({"id": "did:webvh:abc:example.com"})),
                log_entry: Some("{\"log\": \"entry\"}".to_string()),
                secrets: vec![SecretEntry {
                    key_id: "did:webvh:abc:example.com#key-0".to_string(),
                    key_type: crate::keys::KeyType::Ed25519,
                    private_key_multibase: "z6Mk...signing".to_string(),
                }],
            }),
        };
        let json = serde_json::to_string(&bundle).unwrap();
        let decoded: ContextProvisionBundle = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded.context_id, "my-app");
        let did = decoded.did.unwrap();
        assert_eq!(did.id, "did:webvh:abc:example.com");
        assert!(did.did_document.is_some());
        assert!(did.log_entry.is_some());
        assert_eq!(did.secrets.len(), 1);
    }
}
