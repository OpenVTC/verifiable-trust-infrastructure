//! The cleartext a `vta/contexts/secrets` 2.0 answer seals with sealed
//! transfer v3 to the request's `sealingKey`: the generated
//! `ContextSecretsPayload`, carried whole, kept out of `Debug`.

use serde::{Deserialize, Serialize};

/// The generated cleartext of `sealedSecrets`, as the specification defines it.
pub use crate::specs::vta::contexts::secrets::v2_0::ContextSecretsPayload;

/// Sealed form of a context DID's released keys: the generated
/// [`ContextSecretsPayload`], unchanged on the wire (`transparent`), with a
/// `Debug` that names the DID and the key ids and never a private key.
#[derive(Clone, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ContextSecretsSealed(pub ContextSecretsPayload);

/// Written by hand so a private key never reaches a log.
impl std::fmt::Debug for ContextSecretsSealed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let ids: Vec<&str> = self.0.secrets.iter().map(|s| s.key_id.as_str()).collect();
        f.debug_struct("ContextSecretsSealed")
            .field("did", &self.0.did.as_str())
            .field("bundle_version", &self.0.bundle_version)
            .field("key_ids", &ids)
            .field("private_keys", &"<redacted>")
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> ContextSecretsSealed {
        ContextSecretsSealed(
            serde_json::from_value(serde_json::json!({
                "did": "did:webvh:QmExample:example.com",
                "bundleVersion": 3,
                "secrets": [{
                    "keyId": "did:webvh:QmExample:example.com#key-0",
                    "keyType": "ed25519",
                    "privateKeyMultibase": "z3u2en7t5LR2WtQH5PfFqMqtVcSdd7ELrcFtnP63HKq4KLg",
                    "state": "active"
                }]
            }))
            .unwrap(),
        )
    }

    #[test]
    fn debug_never_shows_a_private_key() {
        let shown = format!("{:?}", sample());
        assert!(!shown.contains("z3u2en7t5LR2"), "{shown}");
        assert!(shown.contains("#key-0"));
    }

    #[test]
    fn the_sealed_form_is_the_specifications_json() {
        let json = serde_json::to_value(sample()).unwrap();
        assert_eq!(json["bundleVersion"], 3);
        assert_eq!(json["secrets"][0]["state"], "active");
        let tagged = serde_json::to_value(super::super::SealedPayloadV1::ContextSecrets(Box::new(
            sample(),
        )))
        .unwrap();
        assert!(tagged.get("context_secrets").is_some(), "{tagged}");
    }
}
