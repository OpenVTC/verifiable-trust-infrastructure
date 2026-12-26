//! Test fixtures: bundles shaped like the VTA's delivery for the
//! `oidc-provider` template.

use vta_sdk::did_secrets::{DidSecretsBundle, SecretEntry};
use vta_sdk::keys::KeyType;

use super::{ID_TOKEN_EDDSA, ID_TOKEN_ES256};

pub(crate) const DID: &str = "did:webvh:QmSCID:signin.example.org";

pub(crate) fn entry(key_id: &str, key_type: KeyType, seed: [u8; 32]) -> SecretEntry {
    let mut bytes = key_type.multicodec_private().to_vec();
    bytes.extend_from_slice(&seed);
    SecretEntry {
        key_id: key_id.to_string(),
        key_type,
        private_key_multibase: multibase::encode(multibase::Base::Base58Btc, bytes),
    }
}

/// A bundle shaped like the VTA's delivery for the `oidc-provider` template;
/// `salt` makes one rotation's keys differ from another's.
pub(crate) fn bundle_with(did: &str, salt: u8, skip: &[&str]) -> DidSecretsBundle {
    let all = [
        ("key-0", KeyType::Ed25519, salt),
        ("key-1", KeyType::X25519, salt.wrapping_add(1)),
        (ID_TOKEN_ES256, KeyType::P256, salt.wrapping_add(2)),
        (ID_TOKEN_EDDSA, KeyType::Ed25519, salt.wrapping_add(3)),
    ];
    DidSecretsBundle {
        did: did.to_string(),
        secrets: all
            .into_iter()
            .filter(|(frag, ..)| !skip.contains(frag))
            .map(|(frag, kt, b)| entry(&format!("{did}#{frag}"), kt, [b; 32]))
            .collect(),
    }
}

pub(crate) fn bundle(salt: u8) -> DidSecretsBundle {
    bundle_with(DID, salt, &[])
}
