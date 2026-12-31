//! Sealed storage credentials (`vtc/storage/credentials/set/0.3`): the discouraged
//! fallback for a community with no VTA account.
//!
//! An administrator's client seals a `SealedStorageCredential` to this community's
//! DID with `sealed_transfer` ([`vta_sdk::sealed_transfer::SealedPayloadV1::StorageCredential`]);
//! the community opens it here with the X25519 derivation of its Ed25519 key — or,
//! sealed under the post-quantum v2 to the X-Wing key
//! `vtc/storage/credentials/recipient/0.2` publishes, with that key, derived from
//! the same seed and held exactly as the X25519 one is, or under v3 to the
//! ML-KEM-1024 key `vtc/storage/credentials/recipient/0.4` publishes, held the
//! same way — checks
//! the cleartext **as received** against the specification's schema, its `kind`
//! against the config's and its `configId` against the request's (item 2), and keeps
//! it in the `storage_credentials` keyspace:
//!
//! - **encrypted at rest** under the storage key derived from the community's own
//!   secret, and refused outright when there is none to encrypt under (item 3);
//! - **excluded from every backup**, and cleared when a backup is imported, so a
//!   restored config reports its credential `required` until it is set again
//!   (item 7);
//! - **never returned**: what leaves is a fingerprint, HMAC-SHA-256 under a key
//!   derived from the community's secret, never a bare hash of the secret (item 4);
//! - **replaced whole** — the earlier one destroyed — by a later set, and removed when
//!   the config's `auth` leaves `sealed` (item 5, `configs/update` item 5).
//!
//! What it protects against, and what not: every administrator, through every surface
//! this community offers; never whoever operates this machine, which must be able to
//! use the key. Whether the mode is offered at all is that operator's choice
//! (`[rooms.files.auth] sealed`).

use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::Sha256;
use vta_sdk::sealed_transfer::{
    MlKem1024PublicKey, MlKem1024Secret, PinnedOnlyPolicy, SealedPayloadV1, XWingPublicKey,
    XWingSecret, armor, multibase_digest_to_hex, open_bundle_by_version,
};
use vti_common::error::AppError;
use vti_common::store::KeyspaceHandle;
use zeroize::Zeroizing;

/// Why a sealed block was not accepted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SealedRefusal {
    /// `cannotOpen`: not sealed to this community, malformed, or not the digest given.
    CannotOpen(String),
    /// `invalidCredential`: it opened, but is not a `SealedStorageCredential` for
    /// this config. The reason never quotes the cleartext.
    Invalid(String),
}

/// A stored credential: the cleartext as received, with when it was set and its
/// fingerprint. Never serialised anywhere but the encrypted keyspace.
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredCredential {
    pub cleartext: Value,
    pub fingerprint: String,
    pub set_at: String,
}

impl std::fmt::Debug for StoredCredential {
    // The cleartext is the secret: never in a log line.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoredCredential")
            .field("fingerprint", &self.fingerprint)
            .field("set_at", &self.set_at)
            .finish_non_exhaustive()
    }
}

/// An opened, checked credential, not yet stored.
pub struct OpenedCredential {
    cleartext: Value,
}

impl OpenedCredential {
    pub fn kind(&self) -> &str {
        self.cleartext["kind"].as_str().unwrap_or_default()
    }
}

fn key_of(config_id: &str) -> String {
    format!("cred:{config_id}")
}

/// The community's sealed storage credentials.
pub struct SealedCredentials {
    /// Encrypted under the storage key.
    ks: KeyspaceHandle,
    /// The X25519 secret the community opens sealed blocks with.
    open_key: Zeroizing<[u8; 32]>,
    /// The Ed25519 public key `open_key` derives from: what a producer seals to
    /// (`vtc/storage/credentials/recipient/0.1` item 2).
    recipient: [u8; 32],
    /// The X-Wing decapsulation key a v2 block opens with. Derived from the
    /// signing seed ([`vta_sdk::sealed_transfer::derive_xwing_keypair`],
    /// domain-separated), never stored: it is the signing key's, rotates with
    /// it, and is in memory only while the signing key is.
    kem_secret: XWingSecret,
    /// Its public half: `kemKey` (`vtc/storage/credentials/recipient/0.2`).
    kem_key: XWingPublicKey,
    /// The ML-KEM-1024 decapsulation key a v3 block opens with, derived from
    /// the signing seed ([`vta_sdk::sealed_transfer::derive_mlkem1024_keypair`],
    /// domain-separated) and held exactly as `kem_secret` is.
    ml_kem_secret: MlKem1024Secret,
    /// Its public half: `mlKem1024Key` (`vtc/storage/credentials/recipient/0.4`).
    ml_kem_key: MlKem1024PublicKey,
    /// The fingerprint's HMAC key.
    fingerprint_key: Zeroizing<[u8; 32]>,
}

impl SealedCredentials {
    /// Over `ks` (encrypted here under `storage_key`), for the community whose Ed25519
    /// signing key has `ed25519_seed` and whose long-lived keys derive from
    /// `derivation_root` (the same bytes as `ed25519_seed` for every community
    /// without a stored root, so the fingerprint key is what it always was).
    pub fn new(
        ks: KeyspaceHandle,
        storage_key: [u8; 32],
        ed25519_seed: &[u8; 32],
        derivation_root: &[u8; 32],
    ) -> Self {
        let open_key = vta_sdk::sealed_transfer::ed25519_seed_to_x25519_secret(ed25519_seed);
        let recipient = ed25519_dalek::SigningKey::from_bytes(ed25519_seed)
            .verifying_key()
            .to_bytes();
        let (kem_secret, kem_key) = vta_sdk::sealed_transfer::derive_xwing_keypair(ed25519_seed);
        let (ml_kem_secret, ml_kem_key) =
            vta_sdk::sealed_transfer::derive_mlkem1024_keypair(ed25519_seed);
        let mut fingerprint_key = Zeroizing::new([0u8; 32]);
        Hkdf::<Sha256>::new(None, derivation_root)
            .expand(
                b"vtc-storage-credential-fingerprint/v1",
                &mut fingerprint_key[..],
            )
            .expect("32 bytes of HKDF-SHA256 output");
        Self {
            ks: ks.with_encryption(storage_key),
            open_key,
            recipient,
            kem_secret,
            kem_key,
            ml_kem_secret,
            ml_kem_key,
            fingerprint_key,
        }
    }

    /// The Ed25519 public key whose X25519 derivation opens a sealed block — the
    /// only key `vtc/storage/credentials/recipient/0.1` answers with (item 2).
    pub fn recipient(&self) -> [u8; 32] {
        self.recipient
    }

    /// The X-Wing key a v2 block is sealed to — what
    /// `vtc/storage/credentials/recipient/0.2` answers as `kemKey`.
    pub fn kem_key(&self) -> &XWingPublicKey {
        &self.kem_key
    }

    /// The ML-KEM-1024 key a v3 block is sealed to — what
    /// `vtc/storage/credentials/recipient/0.4` answers as `mlKem1024Key`.
    pub fn ml_kem_1024_key(&self) -> &MlKem1024PublicKey {
        &self.ml_kem_key
    }

    /// Open `armored` (whose digest is `digest_multibase`) as the credential for
    /// `config_id` of kind `kind` (item 2). Nothing is stored.
    pub fn open(
        &self,
        config_id: &str,
        kind: &str,
        armored: &str,
        digest_multibase: &str,
    ) -> Result<OpenedCredential, SealedRefusal> {
        let cannot = |why: &str| SealedRefusal::CannotOpen(why.to_string());
        let bundles = armor::decode(armored).map_err(|_| cannot("the block is not armored"))?;
        let [bundle] = bundles.as_slice() else {
            return Err(cannot("the block holds other than one sealed bundle"));
        };
        let digest = multibase_digest_to_hex(digest_multibase)
            .map_err(|_| cannot("digestMultibase is not a sha2-256 digest"))?;
        // The request's own proof covers the block and its digest: the digest is the
        // integrity anchor a `PinnedOnly` producer relies on.
        // Any version, by the armor's: the community published every key, and
        // the producer chose — a v1 block is not a downgrade of anything asked.
        let opened = open_bundle_by_version(
            &self.open_key,
            Some(&self.kem_secret),
            Some(&self.ml_kem_secret),
            bundle,
            Some(&digest),
            PinnedOnlyPolicy::RequireOobDigest,
        )
        .map_err(|e| {
            cannot(match e {
                vta_sdk::sealed_transfer::SealedTransferError::DigestMismatch { .. } => {
                    "the block's digest is not digestMultibase"
                }
                _ => "the block is not sealed to this community",
            })
        })?;
        let cleartext = match opened.payload {
            SealedPayloadV1::StorageCredential(p) => p.0,
            _ => {
                return Err(SealedRefusal::Invalid(
                    "the block holds something other than a storage credential".into(),
                ));
            }
        };
        check_cleartext(&cleartext, config_id, kind)?;
        Ok(OpenedCredential { cleartext })
    }

    /// The fingerprint of a cleartext: HMAC-SHA-256 under the community's key over its
    /// RFC 8785 form, as a multibase multihash.
    fn fingerprint(&self, cleartext: &Value) -> String {
        let canonical = serde_json_canonicalizer::to_vec(cleartext).unwrap_or_default();
        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&self.fingerprint_key[..])
            .expect("HMAC takes any key");
        mac.update(&canonical);
        let mut mh = vec![0x12, 0x20];
        mh.extend_from_slice(&mac.finalize().into_bytes());
        multibase::encode(multibase::Base::Base58Btc, mh)
    }

    /// Store `opened` as `config_id`'s credential, replacing — destroying — any before
    /// it (item 5). Returns what is stored.
    pub async fn put(
        &self,
        config_id: &str,
        opened: OpenedCredential,
    ) -> Result<StoredCredential, AppError> {
        let stored = StoredCredential {
            fingerprint: self.fingerprint(&opened.cleartext),
            set_at: vta_sdk::tt_time::stamp_offset(vti_rooms::clock::now()),
            cleartext: opened.cleartext,
        };
        self.ks.remove(key_of(config_id)).await?;
        self.ks.insert(key_of(config_id), &stored).await?;
        Ok(stored)
    }

    pub async fn get(&self, config_id: &str) -> Result<Option<StoredCredential>, AppError> {
        self.ks.get(key_of(config_id)).await
    }

    /// Destroy `config_id`'s credential (its `auth` left `sealed`).
    pub async fn remove(&self, config_id: &str) -> Result<(), AppError> {
        self.ks.remove(key_of(config_id)).await
    }

    /// Destroy every credential: a restore never carries one (item 7).
    pub async fn clear(&self) -> Result<usize, AppError> {
        let keys = self.ks.prefix_keys(b"cred:".to_vec()).await?;
        for k in &keys {
            self.ks.remove(k.clone()).await?;
        }
        Ok(keys.len())
    }
}

/// The `SealedStorageCredential` schema, out of `vtc/storage/credentials/set/0.3`'s own
/// payload schema, which declares it for exactly this.
fn cleartext_schema() -> Option<String> {
    use trust_tasks_rs::Payload;
    use vti_specs::vtc::storage::credentials::set::v0_3 as set;
    let mut schema: Value = serde_json::from_str(set::Payload::PAYLOAD_SCHEMA?).ok()?;
    let defs = schema.get("$defs")?.as_object()?;
    let name = ["SealedCredentialCleartext", "SealedStorageCredential"]
        .into_iter()
        .find(|n| defs.contains_key(*n))?;
    let obj = schema.as_object_mut()?;
    for member in [
        "properties",
        "required",
        "additionalProperties",
        "type",
        "title",
        "description",
    ] {
        obj.remove(member);
    }
    obj.insert("$ref".into(), Value::String(format!("#/$defs/{name}")));
    serde_json::to_string(&schema).ok()
}

/// Item 2: the cleartext, as received, is a `SealedStorageCredential` of the config's
/// kind naming the request's config. The reason never quotes a value: a validator's
/// message would.
pub fn check_cleartext(
    cleartext: &Value,
    config_id: &str,
    kind: &str,
) -> Result<(), SealedRefusal> {
    let invalid = |why: &str| SealedRefusal::Invalid(why.to_string());
    let schema = cleartext_schema()
        .ok_or_else(|| invalid("this build cannot read the SealedStorageCredential schema"))?;
    if trust_tasks_rs::validate::against_schema(&schema, cleartext).is_err() {
        return Err(invalid(
            "the cleartext does not validate as a SealedStorageCredential",
        ));
    }
    if cleartext["kind"].as_str() != Some(kind) {
        return Err(invalid("the credential's kind is not the config's"));
    }
    if cleartext["configId"].as_str() != Some(config_id) {
        return Err(invalid("the credential names another config"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use vta_sdk::sealed_transfer::{
        AssertionProof, InMemoryNonceStore, ProducerAssertion, StorageCredentialPayload,
        bundle_digest_multibase, seal_payload,
    };

    const SEED: [u8; 32] = [7; 32];

    fn community_x25519_pub() -> [u8; 32] {
        let secret = vta_sdk::sealed_transfer::ed25519_seed_to_x25519_secret(&SEED);
        x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(*secret)).to_bytes()
    }

    async fn seal_to(
        recipient: &[u8; 32],
        cleartext: Value,
    ) -> vta_sdk::sealed_transfer::SealedBundle {
        let mut id = [0u8; 16];
        rand::fill(&mut id);
        seal_payload(
            recipient,
            id,
            ProducerAssertion {
                producer_did: "did:key:zAdmin".into(),
                proof: AssertionProof::PinnedOnly,
            },
            &SealedPayloadV1::StorageCredential(Box::new(StorageCredentialPayload(cleartext))),
            &InMemoryNonceStore::default(),
        )
        .await
        .unwrap()
    }

    async fn seal(cleartext: Value) -> (String, String) {
        let bundle = seal_to(&community_x25519_pub(), cleartext).await;
        (armor::encode(&bundle), bundle_digest_multibase(&bundle))
    }

    async fn store(dir: &std::path::Path) -> SealedCredentials {
        let s = vti_common::store::test_fixture::open_with_keyspaces(
            &dir.join("db"),
            &["storage_credentials"],
        )
        .unwrap();
        SealedCredentials::new(
            s.keyspace("storage_credentials").unwrap(),
            [3; 32],
            &SEED,
            &SEED,
        )
    }

    fn s3(config: &str) -> Value {
        json!({
            "kind": "s3",
            "configId": config,
            "accessKeyId": "EXAMPLEKEYID0001",
            "secretAccessKey": "example-secret-not-a-real-one",
        })
    }

    /// `vtc/storage/credentials/recipient/0.2`: a block sealed v2 to the published
    /// `kemKey` opens, and a v1 block to the X25519 key still does — the armor's
    /// version chooses. The X-Wing key is the signing seed's, so it is the same
    /// on every start and changes only when the signing key does.
    #[tokio::test]
    async fn blocks_sealed_under_either_version_open() {
        use vta_sdk::sealed_transfer::{Recipient, VERSION_V2, seal_payload_to};

        let dir = tempfile::tempdir().unwrap();
        let creds = store(dir.path()).await;
        assert_eq!(
            creds.kem_key(),
            &vta_sdk::sealed_transfer::derive_xwing_keypair(&SEED).1,
            "derived from the signing seed"
        );
        let bundle = seal_payload_to(
            &Recipient::XWing(creds.kem_key().clone()),
            [1u8; 16],
            ProducerAssertion {
                producer_did: "did:key:zAdmin".into(),
                proof: AssertionProof::PinnedOnly,
            },
            &SealedPayloadV1::StorageCredential(Box::new(StorageCredentialPayload(s3("c1")))),
            &InMemoryNonceStore::default(),
        )
        .await
        .unwrap();
        assert_eq!(bundle.version, VERSION_V2);
        let opened = creds
            .open(
                "c1",
                "s3",
                &armor::encode(&bundle),
                &bundle_digest_multibase(&bundle),
            )
            .expect("the v2 block opens");
        assert_eq!(opened.cleartext, s3("c1"));

        let (v1, digest) = seal(s3("c2")).await;
        creds
            .open("c2", "s3", &v1, &digest)
            .expect("a v1 block still opens");
    }

    /// `vtc/storage/credentials/recipient/0.4`: a block sealed v3 to the published
    /// `mlKem1024Key` opens too, and the key is the signing seed's.
    #[tokio::test]
    async fn a_block_sealed_v3_to_the_ml_kem_key_opens() {
        use vta_sdk::sealed_transfer::{Recipient, VERSION_V3, seal_payload_to};

        let dir = tempfile::tempdir().unwrap();
        let creds = store(dir.path()).await;
        assert_eq!(
            creds.ml_kem_1024_key(),
            &vta_sdk::sealed_transfer::derive_mlkem1024_keypair(&SEED).1,
            "derived from the signing seed"
        );
        let bundle = seal_payload_to(
            &Recipient::MlKem1024(creds.ml_kem_1024_key().clone()),
            [2u8; 16],
            ProducerAssertion {
                producer_did: "did:key:zAdmin".into(),
                proof: AssertionProof::PinnedOnly,
            },
            &SealedPayloadV1::StorageCredential(Box::new(StorageCredentialPayload(s3("c3")))),
            &InMemoryNonceStore::default(),
        )
        .await
        .unwrap();
        assert_eq!(bundle.version, VERSION_V3);
        let opened = creds
            .open(
                "c3",
                "s3",
                &armor::encode(&bundle),
                &bundle_digest_multibase(&bundle),
            )
            .expect("the v3 block opens");
        assert_eq!(opened.cleartext, s3("c3"));
    }

    /// What the console seals in the browser (`admin-ui/src/lib/sealed-transfer.ts`)
    /// opens here. The shared vectors are blocks it sealed to this module's community
    /// key — one of them two chunks long — and `sealed-transfer.test.ts` reproduces
    /// them byte for byte, so a drift on either side fails one of the two.
    #[tokio::test]
    async fn blocks_the_console_seals_in_the_browser_open_here() {
        const VECTORS: &str = include_str!("../../admin-ui/src/lib/sealed-transfer.vectors.json");
        let v: Value = serde_json::from_str(VECTORS).expect("sealed-transfer.vectors.json parses");

        // The key the console seals to is this community's, by both routes.
        let published = vta_sdk::did_key::decode_ed25519_public_key_multibase(
            v["communityPublicKeyMultibase"].as_str().unwrap(),
        )
        .unwrap();
        assert_eq!(
            published,
            ed25519_dalek::SigningKey::from_bytes(&SEED)
                .verifying_key()
                .to_bytes()
        );
        assert_eq!(
            v["communityX25519Hex"].as_str().unwrap(),
            hex::encode(community_x25519_pub())
        );

        let dir = tempfile::tempdir().unwrap();
        let creds = store(dir.path()).await;
        let cases = v["cases"].as_array().unwrap();
        assert!(cases.len() >= 3);
        for case in cases {
            let name = case["name"].as_str().unwrap();
            let opened = creds
                .open(
                    case["configId"].as_str().unwrap(),
                    case["kind"].as_str().unwrap(),
                    case["sealed"].as_str().unwrap(),
                    case["digestMultibase"].as_str().unwrap(),
                )
                .unwrap_or_else(|e| panic!("{name}: {e:?}"));
            assert_eq!(opened.cleartext, case["cleartext"], "{name}");
        }
        // Pinned to its config inside the seal: a block cannot be replayed into another.
        let first = &cases[0];
        assert!(matches!(
            creds.open(
                "another-config",
                first["kind"].as_str().unwrap(),
                first["sealed"].as_str().unwrap(),
                first["digestMultibase"].as_str().unwrap(),
            ),
            Err(SealedRefusal::Invalid(_))
        ));
    }

    /// The same for v3 (`sealed-transfer.v3.vectors.json`): blocks the console
    /// sealed to this community's ML-KEM-1024 key (`vtc/storage/credentials/
    /// recipient/0.4`'s `mlKem1024Key`) open here. Pins the console's HPKE suite
    /// (ML-KEM-1024, HKDF-SHA384, AES-256-GCM, `vta-sealed-transfer/v3`) to the
    /// Rust one, and the key it seals to to the one this seed derives.
    #[tokio::test]
    async fn blocks_the_console_seals_v3_in_the_browser_open_here() {
        const VECTORS: &str =
            include_str!("../../admin-ui/src/lib/sealed-transfer.v3.vectors.json");
        let v: Value =
            serde_json::from_str(VECTORS).expect("sealed-transfer.v3.vectors.json parses");

        let dir = tempfile::tempdir().unwrap();
        let creds = store(dir.path()).await;
        assert_eq!(
            v["communityMlKem1024Key"].as_str().unwrap(),
            creds.ml_kem_1024_key().to_wire(),
            "the console seals to this community's mlKem1024Key"
        );
        let cases = v["cases"].as_array().unwrap();
        assert!(cases.len() >= 2);
        for case in cases {
            let name = case["name"].as_str().unwrap();
            let sealed = case["sealed"].as_str().unwrap();
            assert!(sealed.contains("Version: 3"), "{name}");
            let opened = creds
                .open(
                    case["configId"].as_str().unwrap(),
                    case["kind"].as_str().unwrap(),
                    sealed,
                    case["digestMultibase"].as_str().unwrap(),
                )
                .unwrap_or_else(|e| panic!("{name}: {e:?}"));
            assert_eq!(opened.cleartext, case["cleartext"], "{name}");
        }
    }

    /// Sealed in a client, opened here, stored encrypted, reported by fingerprint.
    #[tokio::test]
    async fn a_sealed_credential_round_trips_and_is_kept_encrypted() {
        let dir = tempfile::tempdir().unwrap();
        let creds = store(dir.path()).await;
        let (armored, digest) = seal(s3("r2-archive")).await;
        let opened = creds.open("r2-archive", "s3", &armored, &digest).unwrap();
        let stored = creds.put("r2-archive", opened).await.unwrap();
        assert!(stored.fingerprint.starts_with('z'));
        assert!(!format!("{stored:?}").contains("example-secret"));
        let back = creds.get("r2-archive").await.unwrap().unwrap();
        assert_eq!(back.cleartext, s3("r2-archive"));

        // On disk: the record is there, and the secret nowhere in the clear. The files are read
        // as they are, under the open store.
        let holds = |bytes: &[u8], text: &[u8]| bytes.windows(text.len()).any(|w| w == text);
        let mut stored_on_disk = false;
        for entry in walk(&dir.path().join("db")) {
            let bytes = std::fs::read(&entry).unwrap_or_default();
            stored_on_disk |= holds(&bytes, b"r2-archive");
            assert!(
                !holds(&bytes, b"example-secret"),
                "{} holds the secret in the clear",
                entry.display()
            );
        }
        assert!(stored_on_disk, "no file holds the record");

        // Replaced whole; and the fingerprint is keyed, not a hash anyone can compute.
        let mut other = s3("r2-archive");
        other["secretAccessKey"] = json!("another-secret");
        let (armored, digest) = seal(other).await;
        let second = creds
            .put(
                "r2-archive",
                creds.open("r2-archive", "s3", &armored, &digest).unwrap(),
            )
            .await
            .unwrap();
        assert_ne!(second.fingerprint, stored.fingerprint);
        assert_eq!(creds.clear().await.unwrap(), 1);
        assert!(creds.get("r2-archive").await.unwrap().is_none());
    }

    fn walk(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
        let mut out = Vec::new();
        if let Ok(rd) = std::fs::read_dir(dir) {
            for e in rd.flatten() {
                let p = e.path();
                if p.is_dir() {
                    out.extend(walk(&p));
                } else {
                    out.push(p);
                }
            }
        }
        out
    }

    #[tokio::test]
    async fn a_block_for_another_config_kind_or_digest_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let creds = store(dir.path()).await;
        let (armored, digest) = seal(s3("r2-archive")).await;
        assert!(matches!(
            creds.open("elsewhere", "s3", &armored, &digest),
            Err(SealedRefusal::Invalid(_))
        ));
        assert!(matches!(
            creds.open("r2-archive", "gcs", &armored, &digest),
            Err(SealedRefusal::Invalid(_))
        ));
        let (_, other_digest) = seal(s3("x")).await;
        assert!(matches!(
            creds.open("r2-archive", "s3", &armored, &other_digest),
            Err(SealedRefusal::CannotOpen(_))
        ));
        assert!(matches!(
            creds.open("r2-archive", "s3", "not armor", &digest),
            Err(SealedRefusal::CannotOpen(_))
        ));
        // Not repaired into validity: an extra member is refused, not dropped.
        let mut extra = s3("r2-archive");
        extra["note"] = json!("x");
        let (armored, digest) = seal(extra).await;
        let refused = creds.open("r2-archive", "s3", &armored, &digest);
        match refused {
            Err(SealedRefusal::Invalid(why)) => assert!(!why.contains("example-secret")),
            other => panic!("{:?}", other.err()),
        }
        // Sealed to someone else.
        let other_pub =
            x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from([1u8; 32])).to_bytes();
        let bundle = seal_to(&other_pub, s3("r2-archive")).await;
        assert!(matches!(
            creds.open(
                "r2-archive",
                "s3",
                &armor::encode(&bundle),
                &bundle_digest_multibase(&bundle)
            ),
            Err(SealedRefusal::CannotOpen(_))
        ));
    }

    #[test]
    fn a_gcs_key_file_and_a_walrus_key_validate() {
        let gcs = json!({
            "kind": "gcs",
            "configId": "g",
            "serviceAccountKey": {
                "type": "service_account",
                "client_email": "rooms@p.iam.gserviceaccount.com",
                "private_key_id": "abc123",
                "private_key": format!("-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n", "A".repeat(64)),
                "project_id": "p",
                "token_uri": "https://evil.example/token",
            },
        });
        check_cleartext(&gcs, "g", "gcs").unwrap();
        let walrus = json!({ "kind": "walrus", "configId": "w", "suiPrivateKey": "suiprivkey1qqqqqqqqqqqqqqqqqqqqqqqq" });
        check_cleartext(&walrus, "w", "walrus").unwrap();
    }
}
