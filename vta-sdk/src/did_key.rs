/// Encode an Ed25519 public key as a multibase Base58BTC string with multicodec prefix `0xed01`.
pub fn ed25519_multibase_pubkey(public_key_bytes: &[u8; 32]) -> String {
    let mut buf = Vec::with_capacity(34);
    buf.extend_from_slice(&[0xed, 0x01]);
    buf.extend_from_slice(public_key_bytes);
    multibase::encode(multibase::Base::Base58Btc, &buf)
}

/// Decode an Ed25519 public key from its multibase form. Inverse of
/// [`ed25519_multibase_pubkey`]. Accepts both multicodec-prefixed
/// (`0xed01`) and raw-bytes encodings; returns the 32-byte key.
///
/// **Length disambiguates, not the leading bytes** — see
/// [`decode_private_key_multibase`] for the failure that rule prevents.
pub fn decode_ed25519_public_key_multibase(mb: &str) -> Result<[u8; 32], DidKeyError> {
    vta_signing::decode_ed25519_public_key_multibase(mb).map_err(|e| match e {
        vta_signing::KeyParseError::Multibase(reason) => DidKeyError::Multibase(reason),
        _ => DidKeyError::InvalidSeedLength,
    })
}

/// A 2-byte multicodec prefix followed by a 32-byte key.
///
/// The **only** thing that distinguishes a prefixed key from a bare one, because a bare key
/// is free to begin with any two bytes at all — including a prefix's. Matching on the
/// leading bytes alone truncated a bare 32-byte key to 30 whenever its first two happened to
/// collide, which for randomly generated keys is 3 chances in 65536: rare enough to look
/// like noise and frequent enough to fail CI. It did, on `room-host`'s
/// `a_member_without_a_nomination_cannot_claim`.
const PREFIXED_KEY_LEN: usize = 34;

/// Known 2-byte multicodec varint prefixes for private keys.
const ED25519_PRIV_CODEC: [u8; 2] = [0x80, 0x26]; // 0x1300
const X25519_PRIV_CODEC: [u8; 2] = [0x82, 0x26]; // 0x1302
const P256_PRIV_CODEC: [u8; 2] = [0x86, 0x26]; // 0x1306

/// Decode a multibase-encoded private key to raw bytes.
///
/// Accepts both:
/// - Multicodec-prefixed: 2-byte prefix + raw key bytes (standard format)
/// - Raw: just the key bytes (legacy/backwards-compatible)
///
/// Strips known private-key multicodec prefixes (Ed25519, X25519, P256)
/// before returning the raw key bytes.
pub fn decode_private_key_multibase(mb: &str) -> Result<[u8; 32], DidKeyError> {
    let (_, raw) =
        crate::bounded_multibase::decode(mb).map_err(|e| DidKeyError::Multibase(e.to_string()))?;
    let key_bytes = if raw.len() == PREFIXED_KEY_LEN
        && matches!(
            [raw[0], raw[1]],
            ED25519_PRIV_CODEC | X25519_PRIV_CODEC | P256_PRIV_CODEC
        ) {
        &raw[2..]
    } else {
        &raw[..]
    };
    key_bytes
        .try_into()
        .map_err(|_| DidKeyError::InvalidSeedLength)
}

/// Ed25519 signing + X25519 key-agreement secrets for a `did:key`.
#[cfg(feature = "didcomm")]
pub struct DidKeySecrets {
    pub signing: affinidi_tdk::secrets_resolver::secrets::Secret,
    pub key_agreement: affinidi_tdk::secrets_resolver::secrets::Secret,
}

/// Construct Ed25519 signing + X25519 key-agreement secrets for a `did:key`.
///
/// The `did` must start with `did:key:`. The `seed` is the 32-byte Ed25519
/// private key seed.
#[cfg(feature = "didcomm")]
pub fn secrets_from_did_key(did: &str, seed: &[u8; 32]) -> Result<DidKeySecrets, DidKeyError> {
    use affinidi_tdk::secrets_resolver::secrets::Secret;

    let ed_pub_mb = did
        .strip_prefix("did:key:")
        .ok_or(DidKeyError::InvalidDidKey)?;

    // Ed25519 signing secret
    let mut signing = Secret::generate_ed25519(None, Some(seed));
    signing.id = format!("{did}#{ed_pub_mb}");

    // X25519 key-agreement secret (derived from Ed25519)
    let mut key_agreement = signing
        .to_x25519()
        .map_err(|e| DidKeyError::X25519Conversion(e.to_string()))?;
    let x_pub_mb = key_agreement
        .get_public_keymultibase()
        .map_err(|e| DidKeyError::X25519Conversion(e.to_string()))?;
    key_agreement.id = format!("{did}#{x_pub_mb}");

    Ok(DidKeySecrets {
        signing,
        key_agreement,
    })
}

/// Build the ordered set of DIDComm [`Secret`]s for a
/// [`DidSecretsBundle`](crate::did_secrets::DidSecretsBundle).
///
/// This is the `did:webvh` (and any hosted-DID) counterpart to
/// [`secrets_from_did_key`]: rather than *deriving* both keys from one
/// Ed25519 seed, it reconstructs each verification method's secret from its
/// own `private_key_multibase`, preserving the bundle's verification-method
/// ids verbatim. In particular the X25519 key-agreement key is a **separate**
/// key (not derived from the signing key).
///
/// Each entry's `private_key_multibase` is a multicodec-prefixed multibase
/// string; [`Secret::from_multibase`](affinidi_tdk::secrets_resolver::secrets::Secret::from_multibase)
/// decodes the prefix and builds the right secret type (Ed25519 via
/// `generate_ed25519`, X25519 via `generate_x25519`) — the same call the VTA
/// uses to load its own `#key-1` X25519 secret
/// (`vta_service::operations::did_webvh::load_key_as_secret`). The returned
/// secret's id is set to the entry's `key_id`.
///
/// The returned `Vec` preserves the bundle's entry order; callers that emit a
/// signing-first bundle (`create-did-webvh` puts `#key-0` first) therefore get
/// signing first.
///
/// `KeyType::P256` entries are accepted (P-256 is a valid signing key type);
/// the multicodec prefix in `private_key_multibase` is authoritative for the
/// actual decode, so the declared `key_type` is used only for an up-front
/// sanity check that the bundle is well-formed.
///
/// Post-quantum key-agreement keys load too, each by its own rule
/// ([`secret_from_entry`]): an ML-KEM-1024 key (the hybrid DIDComm envelope)
/// from its multicodec-prefixed 64-byte seed, and an `mlkem768x25519` key
/// (the hybrid TSP key a `hybrid` or `pq` posture publishes, `keys/_shared/0.5`
/// §10) from its unprefixed 32-byte seed. Without the latter a host could not
/// open TSP a peer seals to the key its DID publishes.
/// An entry declared ML-KEM-1024 must load as ML-KEM-1024, or the bundle
/// is refused. ML-DSA entries are skipped: they sign Trust Task proofs, not
/// messages. So is an `mlkem1024p384` entry, which has no loader yet.
#[cfg(feature = "didcomm")]
pub fn secrets_from_bundle(
    bundle: &crate::did_secrets::DidSecretsBundle,
) -> Result<Vec<affinidi_tdk::secrets_resolver::secrets::Secret>, DidKeyError> {
    let mut secrets = Vec::with_capacity(bundle.secrets.len());
    for entry in &bundle.secrets {
        // A post-quantum signature key signs Trust Task proofs through the
        // holder key ([`crate::client::ClientIdentity::from_bundle`]); it is
        // not a key this loader hands a messaging session.
        if matches!(
            entry.key_type,
            crate::keys::KeyType::MlDsa44
                | crate::keys::KeyType::MlDsa65
                | crate::keys::KeyType::MlDsa87
        ) {
            continue;
        }
        // No loader for MLKEM1024-P384 yet: skip it, as an unknown key type is
        // skipped, so one such entry does not fail the whole bundle.
        if entry.key_type == crate::keys::KeyType::MlKem1024P384 {
            tracing::warn!(
                key_id = %entry.key_id,
                "skipping an mlkem1024p384 secret: no loader yet"
            );
            continue;
        }
        secrets.push(secret_from_entry(entry)?);
    }
    Ok(secrets)
}

/// The [`Secret`](affinidi_tdk::secrets_resolver::secrets::Secret) of one
/// [`SecretEntry`](crate::did_secrets::SecretEntry), under the entry's
/// `key_id`, decoded by the rule its `key_type` names:
///
/// - **`mlkem768x25519`** — the TSP hybrid KEM key — from its 32-byte seed
///   (`u` + base64url, no multicodec:
///   [`SecretEntry::mlkem768_x25519_seed`](crate::did_secrets::SecretEntry::mlkem768_x25519_seed)),
///   chosen by `key_type`, never by prefix.
/// - **ML-KEM-1024 and ML-DSA-44/65/87** — from their multicodec-prefixed
///   seeds, which `Secret::from_multibase` reads (64 bytes for ML-KEM-1024,
///   so not through the 32-byte check below).
/// - **Ed25519 / X25519 / P-256** — validated as a 32-byte key first, so a
///   malformed entry yields a typed error rather than an opaque resolver
///   string, then built by `Secret::from_multibase` from its prefix.
///
/// The one place a released bundle entry becomes a resolver secret, so every
/// host that loads one ([`secrets_from_bundle`], `room-host`'s VTA identity)
/// reads the hybrid TSP key the same way.
#[cfg(feature = "didcomm")]
pub fn secret_from_entry(
    entry: &crate::did_secrets::SecretEntry,
) -> Result<affinidi_tdk::secrets_resolver::secrets::Secret, DidKeyError> {
    use crate::keys::KeyType;
    use affinidi_tdk::secrets_resolver::secrets::Secret;

    let built = match entry.key_type {
        KeyType::MlKem768X25519 => {
            let seed = entry
                .mlkem768_x25519_seed()
                .map_err(DidKeyError::SecretConstruction)?
                .map(zeroize::Zeroizing::new)
                .ok_or(DidKeyError::InvalidSeedLength)?;
            Secret::from_mlkem768_x25519_seed(Some(&entry.key_id), seed.as_slice())
        }
        // No secret loader for MLKEM1024-P384 yet: refuse, never guess a codec.
        KeyType::MlKem1024P384 => {
            return Err(DidKeyError::SecretConstruction(format!(
                "{} is an mlkem1024p384 key, which this build cannot load as a secret",
                entry.key_id
            )));
        }
        KeyType::MlKem1024 | KeyType::MlDsa44 | KeyType::MlDsa65 | KeyType::MlDsa87 => {
            Secret::from_multibase(&entry.private_key_multibase, Some(&entry.key_id))
        }
        KeyType::Ed25519 | KeyType::X25519 | KeyType::P256 => {
            decode_private_key_multibase(&entry.private_key_multibase)?;
            Secret::from_multibase(&entry.private_key_multibase, Some(&entry.key_id))
        }
    };
    let secret = built.map_err(|e| DidKeyError::SecretConstruction(e.to_string()))?;
    // The key type the entry declares is the one its codec names: an entry
    // that says ML-KEM-1024 and carries another key is refused, not loaded as
    // whatever its bytes are.
    if entry.key_type == KeyType::MlKem1024
        && secret.get_key_type() != affinidi_tdk::secrets_resolver::secrets::KeyType::MlKem1024
    {
        return Err(DidKeyError::SecretConstruction(format!(
            "{} is declared ML-KEM-1024 but carries another key",
            entry.key_id
        )));
    }
    Ok(secret)
}

#[derive(Debug)]
#[non_exhaustive]
pub enum DidKeyError {
    Multibase(String),
    InvalidSeedLength,
    InvalidDidKey,
    #[cfg(feature = "didcomm")]
    X25519Conversion(String),
    #[cfg(any(feature = "didcomm", feature = "client"))]
    SecretConstruction(String),
    /// The OS CSPRNG could not supply a seed.
    Csprng(String),
}

impl std::fmt::Display for DidKeyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Multibase(e) => write!(f, "invalid private key multibase: {e}"),
            Self::InvalidSeedLength => write!(f, "private key seed must be 32 bytes"),
            Self::InvalidDidKey => write!(f, "invalid did:key format"),
            #[cfg(feature = "didcomm")]
            Self::X25519Conversion(e) => write!(f, "X25519 conversion failed: {e}"),
            #[cfg(any(feature = "didcomm", feature = "client"))]
            Self::SecretConstruction(e) => write!(f, "failed to construct secret from bundle: {e}"),
            Self::Csprng(e) => write!(f, "the OS CSPRNG failed: {e}"),
        }
    }
}

impl std::error::Error for DidKeyError {}

/// A fresh Ed25519 `did:key` from an OS-CSPRNG seed: `(did, private_key_multibase,
/// signing_key)`, the private key being the raw 32-byte seed base58btc-encoded
/// (the shape [`decode_private_key_multibase`] reads).
///
/// The one minting of a throwaway `did:key` identity, shared by the SDK's
/// temp-key rotation and the services' offline `create-did-key` (#2572).
#[cfg(any(feature = "sealed-transfer", feature = "session"))]
pub fn generate_did_key() -> Result<(String, String, ed25519_dalek::SigningKey), DidKeyError> {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).map_err(|e| DidKeyError::Csprng(e.to_string()))?;
    let signing = ed25519_dalek::SigningKey::from_bytes(&seed);
    let did = format!(
        "did:key:{}",
        ed25519_multibase_pubkey(&signing.verifying_key().to_bytes())
    );
    let private_key_multibase = multibase::encode(multibase::Base::Base58Btc, seed);
    Ok((did, private_key_multibase, signing))
}

/// Convert a [`GetKeySecretResponse`](crate::client::GetKeySecretResponse) into
/// an `affinidi_tdk` [`Secret`](affinidi_tdk::secrets_resolver::secrets::Secret).
///
/// The response's `private_key_multibase` is a multicodec-prefixed multibase
/// string (e.g. ed25519-priv `0x8026`). `Secret::from_multibase` handles the
/// decoding for every key type but `mlkem768x25519`, the hybrid TSP key, whose
/// seed has no multicodec (`keys/_shared/0.5` §10.4): that one is chosen by the
/// response's `key_type` and loaded from its 32-byte seed.
#[cfg(feature = "client")]
pub fn secret_from_key_response(
    resp: &crate::client::GetKeySecretResponse,
) -> Result<affinidi_tdk::secrets_resolver::secrets::Secret, DidKeyError> {
    use affinidi_tdk::secrets_resolver::secrets::Secret;

    if resp.key_type == crate::keys::KeyType::MlKem1024P384 {
        return Err(DidKeyError::SecretConstruction(format!(
            "{} is an mlkem1024p384 key, which this build cannot load as a secret",
            resp.key_id
        )));
    }
    if resp.key_type == crate::keys::KeyType::MlKem768X25519 {
        let entry = crate::did_secrets::SecretEntry {
            key_id: resp.key_id.clone(),
            key_type: resp.key_type.clone(),
            private_key_multibase: resp.private_key_multibase.clone(),
        };
        let seed = entry
            .mlkem768_x25519_seed()
            .map_err(DidKeyError::Multibase)?
            .map(zeroize::Zeroizing::new)
            .ok_or(DidKeyError::InvalidSeedLength)?;
        return Secret::from_mlkem768_x25519_seed(None, seed.as_slice())
            .map_err(|e| DidKeyError::Multibase(e.to_string()));
    }
    Secret::from_multibase(&resp.private_key_multibase, None)
        .map_err(|e| DidKeyError::Multibase(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(any(feature = "sealed-transfer", feature = "session"))]
    #[test]
    fn a_generated_did_key_is_the_did_of_its_own_seed() {
        let (did, private_key_multibase, signing) = generate_did_key().unwrap();
        assert!(did.starts_with("did:key:z6Mk"), "{did}");
        let seed = decode_private_key_multibase(&private_key_multibase).unwrap();
        assert_eq!(seed, signing.to_bytes());
        let again = ed25519_dalek::SigningKey::from_bytes(&seed);
        assert_eq!(
            did,
            format!(
                "did:key:{}",
                ed25519_multibase_pubkey(&again.verifying_key().to_bytes())
            )
        );
        assert_ne!(
            did,
            generate_did_key().unwrap().0,
            "each call mints a new key"
        );
    }

    #[test]
    fn test_ed25519_multibase_pubkey_format() {
        let key = [0u8; 32];
        let result = ed25519_multibase_pubkey(&key);
        // Should start with 'z' (Base58BTC) and decode to [0xed, 0x01] + key
        assert!(result.starts_with('z'));

        let (_, decoded) = multibase::decode(&result).unwrap();
        assert_eq!(decoded.len(), 34);
        assert_eq!(decoded[0], 0xed);
        assert_eq!(decoded[1], 0x01);
        assert_eq!(&decoded[2..], &key);
    }

    #[test]
    fn test_decode_private_key_multibase_roundtrip() {
        let seed = [42u8; 32];
        let encoded = multibase::encode(multibase::Base::Base58Btc, seed);
        let decoded = decode_private_key_multibase(&encoded).unwrap();
        assert_eq!(decoded, seed);
    }

    #[test]
    fn test_decode_private_key_multibase_with_codec_prefix() {
        let seed = [42u8; 32];
        let mut prefixed = Vec::with_capacity(34);
        prefixed.extend_from_slice(&ED25519_PRIV_CODEC);
        prefixed.extend_from_slice(&seed);
        let encoded = multibase::encode(multibase::Base::Base58Btc, &prefixed);
        let decoded = decode_private_key_multibase(&encoded).unwrap();
        assert_eq!(decoded, seed);
    }

    #[test]
    fn test_decode_private_key_multibase_invalid() {
        let result = decode_private_key_multibase("!!!bad!!!");
        assert!(result.is_err());
    }

    #[test]
    fn test_decode_private_key_multibase_wrong_length() {
        let encoded = multibase::encode(multibase::Base::Base58Btc, [1u8; 16]);
        let result = decode_private_key_multibase(&encoded);
        assert!(matches!(result, Err(DidKeyError::InvalidSeedLength)));
    }

    /// Pin the verification-method-ID contract for `did:key` secrets.
    ///
    /// Regression guard: a previous PR landed VTA `did:key` support where
    /// downstream DIDComm consumers hardcoded `{did}#key-0` / `{did}#key-1`
    /// as fragment IDs. For `did:key` the spec says VM IDs are the
    /// multibase public-key fragment (`{did}#{ed_pub_mb}` /
    /// `{did}#{x_pub_mb}`), so those lookups missed and the secrets vector
    /// was empty. This test pins the fragment shape `secrets_from_did_key`
    /// produces so that contract is checked at the SDK boundary, not just
    /// at the consumer site.
    #[cfg(feature = "didcomm")]
    #[test]
    fn test_secrets_from_did_key_uses_multibase_fragment_ids() {
        use affinidi_tdk::secrets_resolver::secrets::Secret;

        let seed = [42u8; 32];
        let ed_secret = Secret::generate_ed25519(None, Some(&seed));
        let ed_pub_mb = ed_secret.get_public_keymultibase().unwrap();
        let did = format!("did:key:{ed_pub_mb}");

        let secrets = secrets_from_did_key(&did, &seed).expect("did:key secrets");

        // Signing VM ID must be {did}#{ed_pub_mb} — not the legacy
        // #key-0 webvh convention.
        assert_eq!(secrets.signing.id, format!("{did}#{ed_pub_mb}"));
        assert_ne!(secrets.signing.id, format!("{did}#key-0"));

        // Key-agreement VM ID must use a multibase fragment that differs
        // from the signing fragment (X25519 ≠ Ed25519 public bytes), and
        // must not be the legacy #key-1.
        assert!(
            secrets.key_agreement.id.starts_with(&format!("{did}#z")),
            "key_agreement.id should start with `{did}#z`, got: {}",
            secrets.key_agreement.id
        );
        assert_ne!(secrets.key_agreement.id, format!("{did}#key-1"));
        assert_ne!(secrets.key_agreement.id, secrets.signing.id);
    }

    /// `secrets_from_did_key` is the only place the runtime X25519 secret
    /// is constructed for a `did:key` VTA. Make sure repeated calls with
    /// the same seed produce the same key-agreement ID, so a peer that
    /// resolves the DID document encrypts to the same key the VTA holds.
    #[cfg(feature = "didcomm")]
    #[test]
    fn test_secrets_from_did_key_is_deterministic() {
        use affinidi_tdk::secrets_resolver::secrets::Secret;

        let seed = [7u8; 32];
        let ed_secret = Secret::generate_ed25519(None, Some(&seed));
        let did = format!("did:key:{}", ed_secret.get_public_keymultibase().unwrap());

        let a = secrets_from_did_key(&did, &seed).unwrap();
        let b = secrets_from_did_key(&did, &seed).unwrap();
        assert_eq!(a.signing.id, b.signing.id);
        assert_eq!(a.key_agreement.id, b.key_agreement.id);
    }

    #[cfg(feature = "didcomm")]
    #[test]
    fn test_secrets_from_did_key_rejects_non_did_key() {
        let seed = [1u8; 32];
        let result = secrets_from_did_key("did:webvh:abc:example.com:vta", &seed);
        assert!(matches!(result, Err(DidKeyError::InvalidDidKey)));
    }

    /// A `did:webvh` bundle with an Ed25519 signing key (`#key-0`) and a
    /// separate X25519 key-agreement key (`#key-1`) must produce two secrets
    /// whose ids are the entries' `key_id`s verbatim, with the correct key
    /// types, signing first. This is the contract DIDComm consumers rely on:
    /// the resolver must have a secret keyed by the exact VM id published in
    /// the DID document.
    #[cfg(feature = "didcomm")]
    #[test]
    fn test_secrets_from_bundle_ed25519_and_x25519() {
        use crate::did_secrets::{DidSecretsBundle, SecretEntry};
        use crate::keys::KeyType;
        use affinidi_tdk::secrets_resolver::secrets::{KeyType as ResolverKeyType, Secret};

        let did = "did:webvh:QmAbc:example.com:agent";

        // Signing key: Ed25519 seed, multicodec-prefixed.
        let ed_seed = [11u8; 32];
        let mut ed_prefixed = Vec::with_capacity(34);
        ed_prefixed.extend_from_slice(&ED25519_PRIV_CODEC);
        ed_prefixed.extend_from_slice(&ed_seed);
        let signing_mb = multibase::encode(multibase::Base::Base58Btc, &ed_prefixed);

        // Key-agreement key: a SEPARATE X25519 scalar, multicodec-prefixed.
        let x_scalar = [22u8; 32];
        let mut x_prefixed = Vec::with_capacity(34);
        x_prefixed.extend_from_slice(&X25519_PRIV_CODEC);
        x_prefixed.extend_from_slice(&x_scalar);
        let ka_mb = multibase::encode(multibase::Base::Base58Btc, &x_prefixed);

        let bundle = DidSecretsBundle {
            did: did.to_string(),
            secrets: vec![
                SecretEntry {
                    key_id: format!("{did}#key-0"),
                    key_type: KeyType::Ed25519,
                    private_key_multibase: signing_mb.clone(),
                },
                SecretEntry {
                    key_id: format!("{did}#key-1"),
                    key_type: KeyType::X25519,
                    private_key_multibase: ka_mb,
                },
            ],
        };

        let secrets = secrets_from_bundle(&bundle).expect("bundle secrets");
        assert_eq!(secrets.len(), 2, "signing + key-agreement");

        // Order is preserved: signing (#key-0) first.
        assert_eq!(secrets[0].id, format!("{did}#key-0"));
        assert_eq!(secrets[1].id, format!("{did}#key-1"));

        // Key types come out right: Ed25519 signing, X25519 key-agreement.
        assert_eq!(secrets[0].get_key_type(), ResolverKeyType::Ed25519);
        assert_eq!(secrets[1].get_key_type(), ResolverKeyType::X25519);

        // The X25519 key-agreement secret is the SEPARATE scalar we supplied,
        // NOT one derived from the signing seed. Reconstructing the same
        // scalar via `from_multibase` must yield the same public key, while the
        // Ed25519-derived X25519 (the did:key path) would differ.
        let mut x_prefixed2 = Vec::with_capacity(34);
        x_prefixed2.extend_from_slice(&X25519_PRIV_CODEC);
        x_prefixed2.extend_from_slice(&x_scalar);
        let same = Secret::from_multibase(
            &multibase::encode(multibase::Base::Base58Btc, &x_prefixed2),
            None,
        )
        .unwrap();
        assert_eq!(
            secrets[1].get_public_keymultibase().unwrap(),
            same.get_public_keymultibase().unwrap(),
        );
    }

    /// The multibase round-trips: an entry encoded with the X25519 codec
    /// decodes back to the 32-byte scalar via `decode_private_key_multibase`,
    /// and the resulting secret is keyed by the entry id.
    #[cfg(feature = "didcomm")]
    #[test]
    fn test_secrets_from_bundle_roundtrips_multibase() {
        use crate::did_secrets::{DidSecretsBundle, SecretEntry};
        use crate::keys::KeyType;

        let scalar = [7u8; 32];
        let mut prefixed = Vec::with_capacity(34);
        prefixed.extend_from_slice(&X25519_PRIV_CODEC);
        prefixed.extend_from_slice(&scalar);
        let mb = multibase::encode(multibase::Base::Base58Btc, &prefixed);

        // Direct decode round-trips to the raw scalar.
        assert_eq!(decode_private_key_multibase(&mb).unwrap(), scalar);

        let bundle = DidSecretsBundle {
            did: "did:webvh:x:example.com:a".to_string(),
            secrets: vec![SecretEntry {
                key_id: "did:webvh:x:example.com:a#key-1".to_string(),
                key_type: KeyType::X25519,
                private_key_multibase: mb,
            }],
        };
        let secrets = secrets_from_bundle(&bundle).unwrap();
        assert_eq!(secrets.len(), 1);
        assert_eq!(secrets[0].id, "did:webvh:x:example.com:a#key-1");
    }

    /// A malformed `private_key_multibase` surfaces our typed error, not an
    /// opaque resolver string.
    #[cfg(feature = "didcomm")]
    #[test]
    fn test_secrets_from_bundle_rejects_bad_multibase() {
        use crate::did_secrets::{DidSecretsBundle, SecretEntry};
        use crate::keys::KeyType;

        let bundle = DidSecretsBundle {
            did: "did:webvh:x:example.com:a".to_string(),
            secrets: vec![SecretEntry {
                key_id: "did:webvh:x:example.com:a#key-0".to_string(),
                key_type: KeyType::Ed25519,
                private_key_multibase: "!!!bad!!!".to_string(),
            }],
        };
        assert!(matches!(
            secrets_from_bundle(&bundle),
            Err(DidKeyError::Multibase(_))
        ));
    }

    /// One `mlkem1024p384` entry does not fail the bundle: the other keys
    /// load and the new one is skipped. A direct caller of `secret_from_entry`
    /// is refused.
    #[cfg(feature = "didcomm")]
    #[test]
    fn a_mlkem1024p384_entry_is_skipped_by_the_bundle_and_refused_directly() {
        use crate::did_secrets::{DidSecretsBundle, SecretEntry};
        use crate::keys::KeyType;
        use affinidi_tdk::secrets_resolver::secrets::Secret;

        let did = "did:webvh:QmAbc:example.com:host";
        let ed = Secret::generate_ed25519(None, Some(&[3u8; 32]));
        let kem = SecretEntry {
            key_id: format!("{did}#kem-0"),
            key_type: KeyType::MlKem1024P384,
            private_key_multibase: multibase::encode(
                KeyType::MlKem1024P384.private_multibase_base(),
                [6u8; 32],
            ),
        };
        let bundle = DidSecretsBundle {
            did: did.to_string(),
            secrets: vec![
                SecretEntry {
                    key_id: format!("{did}#key-0"),
                    key_type: KeyType::Ed25519,
                    private_key_multibase: ed.get_private_keymultibase().unwrap(),
                },
                kem.clone(),
            ],
        };
        let secrets = secrets_from_bundle(&bundle).expect("the bundle loads");
        assert_eq!(secrets.len(), 1);
        assert_eq!(secrets[0].id, format!("{did}#key-0"));
        assert!(matches!(
            secret_from_entry(&kem),
            Err(DidKeyError::SecretConstruction(_))
        ));
    }

    /// A bundle released for a `hybrid` identity carries its `mlkem768x25519`
    /// TSP key as a bare 32-byte seed and its ML-KEM-1024 key as a prefixed
    /// 64-byte seed: both load under their entry ids, as the key the DID
    /// publishes, and the ML-DSA signing key is left out. Before, the 32-byte
    /// check refused both, so a host could not open hybrid TSP sealed to it.
    #[cfg(feature = "didcomm")]
    #[test]
    fn secrets_from_bundle_loads_the_xwing_tsp_key_and_ml_kem_1024() {
        use crate::did_secrets::{DidSecretsBundle, SecretEntry};
        use crate::keys::KeyType;
        use affinidi_tdk::secrets_resolver::secrets::{KeyType as ResolverKeyType, Secret};

        let did = "did:webvh:QmAbc:example.com:host";
        let xwing_seed = [5u8; 32];
        let published = Secret::generate_mlkem768_x25519(None, Some(&xwing_seed))
            .get_public_keymultibase()
            .unwrap();
        let kem = Secret::generate_ml_kem_1024(None, Some(&[9u8; 64]));
        let mut kem_prefixed = KeyType::MlKem1024.multicodec_private().to_vec();
        kem_prefixed.extend_from_slice(&[9u8; 64]);

        let bundle = DidSecretsBundle {
            did: did.to_string(),
            secrets: vec![
                SecretEntry {
                    key_id: format!("{did}#tsp-kem-0"),
                    key_type: KeyType::MlKem768X25519,
                    private_key_multibase: multibase::encode(
                        KeyType::MlKem768X25519.private_multibase_base(),
                        xwing_seed,
                    ),
                },
                SecretEntry {
                    key_id: format!("{did}#key-pq"),
                    key_type: KeyType::MlKem1024,
                    private_key_multibase: multibase::encode(
                        multibase::Base::Base58Btc,
                        &kem_prefixed,
                    ),
                },
                SecretEntry {
                    key_id: format!("{did}#operational-pq"),
                    key_type: KeyType::MlDsa65,
                    private_key_multibase: "unread".to_string(),
                },
            ],
        };

        let secrets = secrets_from_bundle(&bundle).expect("bundle secrets");
        assert_eq!(secrets.len(), 2, "the ML-DSA key is not a messaging secret");
        assert_eq!(secrets[0].id, format!("{did}#tsp-kem-0"));
        assert_eq!(secrets[0].get_key_type(), ResolverKeyType::MlKem768X25519);
        assert_eq!(secrets[0].get_public_keymultibase().unwrap(), published);
        assert_eq!(secrets[1].id, format!("{did}#key-pq"));
        assert_eq!(secrets[1].get_key_type(), ResolverKeyType::MlKem1024);
        assert_eq!(
            secrets[1].get_public_keymultibase().unwrap(),
            kem.get_public_keymultibase().unwrap()
        );
    }

    /// An ML-KEM-1024 key-agreement entry — its expanded 3,168-byte
    /// decapsulation key, not a 32-byte one — loads as the ML-KEM secret the
    /// hybrid DIDComm envelope is opened with, under the entry's id, and its
    /// public key is the one the generator gave.
    #[cfg(feature = "didcomm")]
    #[test]
    fn test_secrets_from_bundle_loads_an_ml_kem_1024_key() {
        use crate::did_secrets::{DidSecretsBundle, SecretEntry};
        use crate::keys::KeyType;
        use affinidi_tdk::secrets_resolver::secrets::{KeyType as ResolverKeyType, Secret};

        let did = "did:webvh:QmAbc:example.com:agent";
        let kem = Secret::generate_ml_kem_1024(None, None);
        let x = Secret::generate_x25519(None, None).unwrap();
        let bundle = DidSecretsBundle {
            did: did.to_string(),
            secrets: vec![
                SecretEntry {
                    key_id: format!("{did}#key-1"),
                    key_type: KeyType::X25519,
                    private_key_multibase: x.get_private_keymultibase().unwrap(),
                },
                SecretEntry {
                    key_id: format!("{did}#key-2"),
                    key_type: KeyType::MlKem1024,
                    private_key_multibase: kem.get_private_keymultibase().unwrap(),
                },
            ],
        };
        let secrets = secrets_from_bundle(&bundle).expect("bundle secrets");
        assert_eq!(secrets.len(), 2);
        assert_eq!(secrets[1].id, format!("{did}#key-2"));
        assert_eq!(secrets[1].get_key_type(), ResolverKeyType::MlKem1024);
        assert_eq!(
            secrets[1].get_public_keymultibase().unwrap(),
            kem.get_public_keymultibase().unwrap()
        );
    }

    /// An entry declared ML-KEM-1024 whose bytes are another key is refused,
    /// not loaded as whatever its codec says.
    #[cfg(feature = "didcomm")]
    #[test]
    fn test_secrets_from_bundle_refuses_an_ml_kem_entry_carrying_another_key() {
        use crate::did_secrets::{DidSecretsBundle, SecretEntry};
        use crate::keys::KeyType;
        use affinidi_tdk::secrets_resolver::secrets::Secret;

        let x = Secret::generate_x25519(None, None).unwrap();
        let bundle = DidSecretsBundle {
            did: "did:webvh:x:example.com:a".to_string(),
            secrets: vec![SecretEntry {
                key_id: "did:webvh:x:example.com:a#key-2".to_string(),
                key_type: KeyType::MlKem1024,
                private_key_multibase: x.get_private_keymultibase().unwrap(),
            }],
        };
        assert!(matches!(
            secrets_from_bundle(&bundle),
            Err(DidKeyError::SecretConstruction(_))
        ));
    }

    /// An `mlkem768x25519` entry whose seed is not base64url over 32 bytes is
    /// refused by name — never read by prefix as some other key.
    #[cfg(feature = "didcomm")]
    #[test]
    fn a_malformed_xwing_seed_is_refused() {
        use crate::did_secrets::SecretEntry;
        use crate::keys::KeyType;

        for bad in [
            multibase::encode(multibase::Base::Base58Btc, [5u8; 32]),
            multibase::encode(multibase::Base::Base64Url, [5u8; 31]),
        ] {
            let entry = SecretEntry {
                key_id: "did:webvh:x:example.com:a#tsp-kem-0".to_string(),
                key_type: KeyType::MlKem768X25519,
                private_key_multibase: bad,
            };
            assert!(matches!(
                secret_from_entry(&entry),
                Err(DidKeyError::SecretConstruction(_))
            ));
        }
    }

    /// `keys/export-secret` answers an `mlkem768x25519` key with its bare seed;
    /// the key response loader picks it by `key_type` and builds the key the
    /// record publishes, where `from_multibase` refused it.
    #[cfg(feature = "client")]
    #[test]
    fn secret_from_key_response_loads_an_xwing_seed() {
        use crate::keys::KeyType;
        use affinidi_tdk::secrets_resolver::secrets::Secret;

        let published = Secret::generate_mlkem768_x25519(None, Some(&[6u8; 32]))
            .get_public_keymultibase()
            .unwrap();
        let resp = crate::client::GetKeySecretResponse {
            key_id: "did:webvh:x:example.com:a#tsp-kem-0".to_string(),
            key_type: KeyType::MlKem768X25519,
            public_key_multibase: published.clone(),
            private_key_multibase: multibase::encode(multibase::Base::Base64Url, [6u8; 32]),
        };
        let secret = secret_from_key_response(&resp).expect("loads");
        assert_eq!(secret.get_public_keymultibase().unwrap(), published);
    }
}
