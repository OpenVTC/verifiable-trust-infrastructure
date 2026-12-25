//! The cleartext a `vta/contexts/secrets` 2.0 answer seals with sealed
//! transfer v3 to the request's `sealingKey`: the generated
//! `ContextSecretsPayload`, carried whole, kept out of `Debug`, zeroized on
//! drop.

use serde::{Deserialize, Serialize};

/// The generated cleartext of `sealedSecrets`, as the specification defines it.
pub use crate::specs::vta::contexts::secrets::v2_0::ContextSecretsPayload;

/// Sealed form of a context DID's released keys: the generated
/// [`ContextSecretsPayload`], unchanged on the wire (`transparent`), with a
/// `Debug` that names the DID and the key ids and never a private key.
///
/// The payload is private: it is read through accessors ([`Self::entries`]
/// gives each key as a [`SealedSecret`], whose `Debug` redacts it), so neither a
/// `{:?}` nor a clone of the generated entries can carry a key out of the
/// zeroizing wrapper.
///
/// **`Serialize` writes every private key in the clear.** It is there because
/// the producer seals the cleartext ([`super::SealedPayloadV1::ContextSecrets`]
/// is serialized into the sealed bundle); a holder never needs it. Serializing
/// one anywhere else — to a log, a file, a cache — puts the keys there, which
/// 2.0 producer item 8 forbids: install the keys in key storage and drop this.
#[derive(Clone, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ContextSecretsSealed(ContextSecretsPayload);

impl ContextSecretsSealed {
    /// Wrap a cleartext: from here it is zeroized when it drops.
    pub fn new(payload: ContextSecretsPayload) -> Self {
        Self(payload)
    }

    /// The DID the keys belong to.
    pub fn did(&self) -> &str {
        self.0.did.as_str()
    }

    /// The bundle's `bundleVersion`.
    pub fn bundle_version(&self) -> u64 {
        self.0.bundle_version.get()
    }

    /// How many keys the bundle carries.
    pub fn len(&self) -> usize {
        self.0.secrets.len()
    }

    /// Whether the bundle carries no key.
    pub fn is_empty(&self) -> bool {
        self.0.secrets.is_empty()
    }

    /// The keys, in the order sealed.
    pub fn entries(&self) -> impl Iterator<Item = SealedSecret<'_>> {
        self.0.secrets.iter().map(SealedSecret)
    }

    /// `bundleDigest`: lowercase hex SHA-256 over the RFC 8785 form of
    /// `secrets`, the canonical bytes held in a buffer zeroized on drop. The
    /// one computation of it, for the VTA that seals and the holder that
    /// checks.
    pub fn bundle_digest(&self) -> Result<String, BundleDigestError> {
        use sha2::{Digest, Sha256};
        let canonical = zeroize::Zeroizing::new(
            serde_json_canonicalizer::to_vec(&self.0.secrets)
                .map_err(|e| BundleDigestError(e.to_string()))?,
        );
        Ok(crate::hex::lower(
            Sha256::digest(canonical.as_slice()).as_slice(),
        ))
    }
}

/// `bundleDigest` could not be computed: the `secrets` array has no RFC 8785
/// form. The message names the cause, never a key.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("bundleDigest: the secrets have no canonical form: {0}")]
pub struct BundleDigestError(String);

/// One key of a [`ContextSecretsSealed`], borrowed. `Debug` names the key and
/// its state, never the private key; the private key is read only through
/// [`Self::private_key_multibase`], to install it.
#[derive(Clone, Copy)]
pub struct SealedSecret<'a>(&'a crate::specs::vta::contexts::secrets::v2_0::SecretEntry);

impl<'a> SealedSecret<'a> {
    /// The verification method the key backs (`{did}#…`).
    pub fn key_id(&self) -> &'a str {
        self.0.key_id.as_str()
    }

    /// What the key is for, as the bundle states it.
    pub fn key_type(&self) -> &'a crate::specs::vta::contexts::secrets::v2_0::SecretEntryKeyType {
        &self.0.key_type
    }

    /// The key's state as sealed.
    pub fn state(&self) -> &'a crate::specs::vta::contexts::secrets::v2_0::SecretEntryState {
        &self.0.state
    }

    /// `holdUntil`, as sealed.
    pub fn hold_until(&self) -> Option<std::time::SystemTime> {
        self.0.hold_until.as_ref().map(|h| h.system_time())
    }

    /// The private key, multibase as sealed: copy it only into key storage.
    pub fn private_key_multibase(&self) -> &'a str {
        self.0.private_key_multibase.as_str()
    }
}

impl std::fmt::Debug for SealedSecret<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SealedSecret")
            .field("key_id", &self.key_id())
            .field("key_type", self.key_type())
            .field("state", self.state())
            .field("private_key", &"<redacted>")
            .finish()
    }
}

/// Every private key is zeroized when the cleartext drops: the buffer the
/// key was decoded or copied into is overwritten, not just released.
impl Drop for ContextSecretsSealed {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        for entry in &mut self.0.secrets {
            // The generated type gives no `&mut String`; take the key out
            // (moving its buffer, not copying it), leave a one-byte
            // placeholder the type accepts, and zeroize the buffer taken.
            if let Ok(blank) = "0".parse() {
                let mut taken: String =
                    std::mem::replace(&mut entry.private_key_multibase, blank).into();
                taken.zeroize();
            }
        }
    }
}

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
        ContextSecretsSealed::new(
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

    /// `Drop` zeroizes a key only if the generated type accepts its
    /// placeholder; were it refused, keys would be released unzeroized.
    #[test]
    fn drop_takes_every_key_out_for_zeroizing() {
        let placeholder: Result<
            crate::specs::vta::contexts::secrets::v2_0::SecretEntryPrivateKeyMultibase,
            _,
        > = "0".parse();
        assert!(placeholder.is_ok());
        drop(sample());
    }

    #[test]
    fn debug_never_shows_a_private_key() {
        let sealed = sample();
        let entry = sealed.entries().next().unwrap();
        for shown in [
            format!("{sealed:?}"),
            format!("{entry:?}"),
            format!(
                "{:?}",
                super::super::SealedPayloadV1::ContextSecrets(Box::new(sample()))
            ),
        ] {
            assert!(!shown.contains("z3u2en7t5LR2"), "{shown}");
            assert!(shown.contains("#key-0"), "{shown}");
        }
        assert!(entry.private_key_multibase().starts_with("z3u2en7t5LR2"));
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
