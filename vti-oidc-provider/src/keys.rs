//! The provider's key material, held in the operator's secret store (plan §1.1,
//! note §3.8 and §3.9).
//!
//! One versioned blob in one [`SeedStore`](vti_common::seed_store::SeedStore):
//! the DID's [`DidSecretsBundle`], the retired public keys, the subject secret,
//! and the secret half of a pending `keys request`. The store is whichever
//! backend `[secrets]` selects (the same `vti_secrets::create_seed_store` the
//! VTA and VTC use), so key material never lands in `provider.toml`.
//!
//! The VTA that minted the keys still custodies them; this is the provider's
//! working copy, opened once from the sealed provisioning bundle at setup and
//! replaced by `keys import` after a rotation in the VTA.
//!
//! # The keys
//!
//! The DID template (`templates/oidc-provider.json`) declares four slots, which
//! reach the bundle under the verification-method ids the published document
//! gives them:
//!
//! | key id fragment | type | use |
//! |---|---|---|
//! | `#key-0` (the first Ed25519 key that is not the ID-token one) | Ed25519 | the service identity: `auth/oob` steps |
//! | `#key-1` | X25519 | the key agreement `provision-integration` expects; unused |
//! | [`ID_TOKEN_ES256`] | P-256 | ES256 ID tokens |
//! | [`ID_TOKEN_EDDSA`] | Ed25519 | EdDSA / Ed25519 ID tokens |
//!
//! A separate Ed25519 key for ID tokens keeps them apart from the `auth/oob`
//! step signatures.
//!
//! # Rotation
//!
//! Rotating the provider's DID in the VTA replaces the service identity key and
//! both ID-token keys at once. [`ProviderKeyring::begin_request`] writes the
//! bootstrap request and keeps its secret; the operator seals the context's
//! secrets bundle to it; [`ProviderKeyring::open_sealed`] opens it and
//! [`ProviderKeyring::import`] replaces the keys and keeps the old ID-token
//! public keys until the longest token signed with them has expired.

use serde::{Deserialize, Serialize};
use vta_sdk::did_secrets::{DidSecretsBundle, SecretEntry};
use vta_sdk::keys::KeyType;
use vta_sdk::sealed_transfer::{
    BootstrapRequest, SealedPayloadV1, armor, ed25519_seed_to_x25519_secret,
    generate_ed25519_keypair, open_bundle,
};
use vta_signing::{Signer, SigningSecret};
use vti_common::seed_store::SeedStore;
use zeroize::Zeroizing;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;

/// The fragment of the P-256 ID-token key's id.
pub const ID_TOKEN_ES256: &str = "id-token-es256";
/// The fragment of the Ed25519 ID-token key's id.
pub const ID_TOKEN_EDDSA: &str = "id-token-eddsa";

const VERSION: u32 = 1;

/// The one secret the provider generates: the key the pairwise `sub` is an
/// HMAC under (note §3.6). Stored with the keys but not derived from them, so
/// rotation leaves every `sub` unchanged. Wiped on drop; `Debug` shows nothing.
#[derive(Clone)]
pub struct SubjectSecret(Zeroizing<[u8; 32]>);

impl SubjectSecret {
    /// A fresh 256-bit secret.
    pub fn generate() -> Self {
        Self(Zeroizing::new(rand::random()))
    }

    /// The key bytes, for the HMAC.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl std::fmt::Debug for SubjectSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SubjectSecret(<redacted>)")
    }
}

/// Write 32 secret bytes as base64url, through a buffer that is wiped on drop.
fn serialize_secret<S: serde::Serializer>(
    bytes: &[u8; 32],
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&Zeroizing::new(B64.encode(bytes)))
}

/// Read 32 secret bytes written by [`serialize_secret`]. The error names no
/// part of the value.
fn deserialize_secret<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Zeroizing<[u8; 32]>, D::Error> {
    use serde::de::Error;
    let text = Zeroizing::new(String::deserialize(deserializer)?);
    let raw = Zeroizing::new(
        B64.decode(text.as_bytes())
            .map_err(|_| D::Error::custom("a stored secret is not base64url"))?,
    );
    let raw: [u8; 32] = raw
        .as_slice()
        .try_into()
        .map_err(|_| D::Error::custom("a stored secret is not 256 bits"))?;
    Ok(Zeroizing::new(raw))
}

// The stored form is a base64url string, written by hand so that no derived
// `Serialize` sits over a field holding secret bytes.
impl Serialize for SubjectSecret {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serialize_secret(&self.0, serializer)
    }
}

impl<'de> Deserialize<'de> for SubjectSecret {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserialize_secret(deserializer).map(Self)
    }
}

/// The Ed25519 seed of a pending `keys request`. Wiped on drop; `Debug` shows
/// nothing; stored as a base64url string.
#[derive(Clone)]
struct RequestSeed(Zeroizing<[u8; 32]>);

impl std::fmt::Debug for RequestSeed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RequestSeed(<redacted>)")
    }
}

impl Serialize for RequestSeed {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serialize_secret(&self.0, serializer)
    }
}

impl<'de> Deserialize<'de> for RequestSeed {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserialize_secret(deserializer).map(Self)
    }
}

/// An ID-token public key the provider no longer signs with but still
/// publishes, so tokens signed with it still verify until they expire.
/// It holds no private half.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetiredKey {
    /// The key id it had.
    pub key_id: String,
    /// Its type.
    pub key_type: KeyType,
    /// The public key, multibase.
    pub public_key_multibase: String,
    /// When it was retired, in Unix seconds.
    pub retired_at: u64,
    /// When it may leave the JWKS, in Unix seconds.
    pub drop_after: u64,
}

/// The secret half of a `keys request`, kept until the bundle sealed to it is
/// opened.
#[derive(Clone, Serialize, Deserialize)]
struct PendingRequest {
    /// The request key's Ed25519 seed.
    seed: RequestSeed,
    /// The request nonce, which a bundle sealed to it carries as its id.
    nonce: String,
}

/// The stored shape. Versioned so a later layout can be told apart.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Stored {
    version: u32,
    bundle: DidSecretsBundle,
    #[serde(default)]
    retired: Vec<RetiredKey>,
    subject_secret: SubjectSecret,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pending_request: Option<PendingRequest>,
}

/// What [`ProviderKeyring::import`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImportReport {
    /// The bundle holds the keys the provider already has.
    Unchanged,
    /// The bundle holds the keys the provider already has, and
    /// [`RetirePolicy::DropNow`] removed these retired public keys.
    RetiredDropped(Vec<String>),
    /// The keys were replaced.
    Replaced {
        /// Key ids whose public keys now sit in the retired list.
        retired: Vec<String>,
        /// Key ids replaced that are not published in the JWKS (the service
        /// identity key), so are not kept.
        replaced_unpublished: Vec<String>,
    },
}

/// How `import` treats the keys it replaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetirePolicy {
    /// Keep the old ID-token public keys for this many seconds: the lifetime of
    /// the longest token signed with them (`tokens.id_token_ttl_secs`).
    KeepFor(u64),
    /// Drop every old public key at once: the old keys are suspected
    /// compromised.
    DropNow,
}

/// The provider's key material.
///
/// `Debug` is written by hand and names only the DID, the key ids and the
/// retired ids: the bundle holds private keys, and a derived `Debug` is how key
/// material reaches a log.
#[derive(Clone)]
pub struct ProviderKeyring {
    bundle: DidSecretsBundle,
    retired: Vec<RetiredKey>,
    subject_secret: SubjectSecret,
    pending_request: Option<PendingRequest>,
}

impl std::fmt::Debug for ProviderKeyring {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProviderKeyring")
            .field("did", &self.bundle.did)
            .field(
                "key_ids",
                &self
                    .bundle
                    .secrets
                    .iter()
                    .map(|s| &s.key_id)
                    .collect::<Vec<_>>(),
            )
            .field(
                "retired",
                &self.retired.iter().map(|r| &r.key_id).collect::<Vec<_>>(),
            )
            .field("pending_request", &self.pending_request.is_some())
            .finish_non_exhaustive()
    }
}

/// The fragment of a key id: what follows the last `#`.
fn fragment(key_id: &str) -> &str {
    key_id.rsplit_once('#').map_or("", |(_, f)| f)
}

/// The signing secret behind a delivered private key.
pub(crate) fn signing_secret(entry: &SecretEntry) -> anyhow::Result<SigningSecret> {
    let (_, bytes) = multibase::decode(&entry.private_key_multibase)
        .map_err(|e| anyhow::anyhow!("{}: the private key is not multibase: {e}", entry.key_id))?;
    let bytes = Zeroizing::new(bytes);
    let prefix = entry.key_type.multicodec_private();
    let raw = bytes.strip_prefix(prefix).ok_or_else(|| {
        anyhow::anyhow!("{}: the private key has the wrong multicodec", entry.key_id)
    })?;
    match entry.key_type {
        KeyType::Ed25519 => SigningSecret::ed25519_from_slice(raw),
        KeyType::P256 => SigningSecret::p256_from_slice(raw),
        _ => anyhow::bail!("{}: not a signing key type the provider uses", entry.key_id),
    }
    .map_err(|e| anyhow::anyhow!("{}: {e}", entry.key_id))
}

/// The public key of a delivered private key, multibase.
pub fn public_multibase(entry: &SecretEntry) -> anyhow::Result<String> {
    Ok(signing_secret(entry)?.public_key().to_multibase())
}

fn key_by_fragment<'a>(
    bundle: &'a DidSecretsBundle,
    want: &str,
    key_type: KeyType,
) -> Option<&'a SecretEntry> {
    bundle
        .secrets
        .iter()
        .find(|e| fragment(&e.key_id) == want && e.key_type == key_type)
}

/// Put the service identity key first. The messaging sessions sign Trust Tasks
/// with `DidSecretsBundle::trust_task_signing_key` (the first Ed25519 key), and
/// a VTA's key export does not keep the order setup delivered.
fn lead_with_service_key(bundle: &mut DidSecretsBundle) {
    let Some(id) = service_key(bundle).map(|e| e.key_id.clone()) else {
        return;
    };
    if let Some(at) = bundle.secrets.iter().position(|e| e.key_id == id) {
        let entry = bundle.secrets.remove(at);
        bundle.secrets.insert(0, entry);
    }
}

/// Every reason `bundle` cannot serve as the provider's keys; empty when it can.
///
/// It must hold the service identity key (an Ed25519 key that is not the ID-token
/// one) and both ID-token keys, each a usable private key, and the two Ed25519
/// keys must differ.
fn bundle_problems(bundle: &DidSecretsBundle) -> Vec<String> {
    let mut problems = Vec::new();
    if !bundle.did.starts_with("did:") {
        problems.push(format!("the bundle's DID is not a DID ({:?})", bundle.did));
    }
    let service = service_key(bundle);
    let es256 = key_by_fragment(bundle, ID_TOKEN_ES256, KeyType::P256);
    let eddsa = key_by_fragment(bundle, ID_TOKEN_EDDSA, KeyType::Ed25519);
    if service.is_none() {
        problems.push("the keys hold no Ed25519 service identity key".to_string());
    }
    if es256.is_none() {
        problems.push(format!(
            "the keys hold no P-256 ID-token key (#{ID_TOKEN_ES256}); the DID template must \
             declare it"
        ));
    }
    if eddsa.is_none() {
        problems.push(format!(
            "the keys hold no Ed25519 ID-token key (#{ID_TOKEN_EDDSA}); the DID template must \
             declare it"
        ));
    }
    let mut publics = Vec::new();
    for entry in [service, es256, eddsa].into_iter().flatten() {
        match public_multibase(entry) {
            Ok(public) => publics.push((&entry.key_id, public)),
            Err(e) => problems.push(format!("{e:#}")),
        }
    }
    for (i, (id_a, a)) in publics.iter().enumerate() {
        for (id_b, b) in &publics[i + 1..] {
            if a == b {
                problems.push(format!("{id_a} and {id_b} are the same key"));
            }
        }
    }
    problems
}

/// The service identity key: the first Ed25519 key that is not the ID-token key.
fn service_key(bundle: &DidSecretsBundle) -> Option<&SecretEntry> {
    bundle
        .secrets
        .iter()
        .find(|e| e.key_type == KeyType::Ed25519 && fragment(&e.key_id) != ID_TOKEN_EDDSA)
}

impl ProviderKeyring {
    /// A keyring for a freshly provisioned bundle, with a new subject secret.
    pub fn new(mut bundle: DidSecretsBundle) -> anyhow::Result<Self> {
        lead_with_service_key(&mut bundle);
        let problems = bundle_problems(&bundle);
        if !problems.is_empty() {
            anyhow::bail!(
                "the delivered keys cannot be used:\n  - {}",
                problems.join("\n  - ")
            );
        }
        Ok(Self {
            bundle,
            retired: Vec::new(),
            subject_secret: SubjectSecret::generate(),
            pending_request: None,
        })
    }

    /// Every reason this keyring cannot serve; empty when it can. `check
    /// --config` reports these.
    pub fn problems(&self) -> Vec<String> {
        let mut problems = bundle_problems(&self.bundle);
        for r in &self.retired {
            if r.public_key_multibase.is_empty() {
                problems.push(format!("the retired key {} has no public key", r.key_id));
            }
        }
        problems
    }

    /// The provider's DID.
    pub fn did(&self) -> &str {
        &self.bundle.did
    }

    /// The delivered bundle.
    pub fn bundle(&self) -> &DidSecretsBundle {
        &self.bundle
    }

    /// The service identity key, which signs `auth/oob` steps.
    pub fn service_signing_key(&self) -> Option<&SecretEntry> {
        service_key(&self.bundle)
    }

    /// The P-256 key that signs ES256 ID tokens.
    pub fn id_token_es256(&self) -> Option<&SecretEntry> {
        key_by_fragment(&self.bundle, ID_TOKEN_ES256, KeyType::P256)
    }

    /// The Ed25519 key that signs EdDSA and Ed25519 ID tokens.
    pub fn id_token_eddsa(&self) -> Option<&SecretEntry> {
        key_by_fragment(&self.bundle, ID_TOKEN_EDDSA, KeyType::Ed25519)
    }

    /// The pairwise-subject secret.
    pub fn subject_secret(&self) -> &SubjectSecret {
        &self.subject_secret
    }

    /// Every retired public key, expired or not.
    pub fn retired(&self) -> &[RetiredKey] {
        &self.retired
    }

    /// The retired public keys still to be published at `now` (Unix seconds).
    pub fn live_retired(&self, now: u64) -> impl Iterator<Item = &RetiredKey> {
        self.retired.iter().filter(move |r| r.drop_after > now)
    }

    /// Whether a `keys request` is waiting for its bundle.
    pub fn has_pending_request(&self) -> bool {
        self.pending_request.is_some()
    }

    /// Start a rotation hand-off: mint a request key, keep its secret here and
    /// return the request to give the operator. A second call replaces the
    /// first request.
    pub fn begin_request(&mut self) -> BootstrapRequest {
        let (seed, public) = generate_ed25519_keypair();
        let nonce: [u8; 16] = rand::random();
        self.pending_request = Some(PendingRequest {
            seed: RequestSeed(Zeroizing::new(*seed)),
            nonce: B64.encode(nonce),
        });
        BootstrapRequest::new(public, nonce, Some("vti-oidc-provider keys import".into()))
    }

    /// Open the armoured sealed bundle made for the pending request, checking
    /// its digest, and return the DID secrets it carries. The pending request is
    /// not cleared: [`Self::import`] does that once the keys are in.
    pub fn open_sealed(&self, armored: &str, digest: &str) -> anyhow::Result<DidSecretsBundle> {
        let pending = self.pending_request.as_ref().ok_or_else(|| {
            anyhow::anyhow!("no pending request; run `vti-oidc-provider keys request` first")
        })?;
        let seed: &[u8; 32] = &pending.seed.0;
        let nonce = B64
            .decode(&pending.nonce)
            .map_err(|_| anyhow::anyhow!("the stored request nonce is damaged"))?;

        let bundles = armor::decode(armored)?;
        let [bundle] = bundles.as_slice() else {
            anyhow::bail!("expected one sealed bundle, found {}", bundles.len());
        };
        if bundle.bundle_id.as_slice() != nonce.as_slice() {
            anyhow::bail!(
                "this bundle was sealed to a different request; run `keys request` again and \
                 seal to the request it writes"
            );
        }
        let opened = open_bundle(
            &ed25519_seed_to_x25519_secret(seed),
            bundle,
            Some(digest.trim()),
        )?;
        match opened.payload {
            SealedPayloadV1::DidSecrets(secrets) => Ok(*secrets),
            _ => anyhow::bail!(
                "the bundle carries no DID secrets; seal it with `pnm keys bundle <context>`"
            ),
        }
    }

    /// Replace the DID's keys with `new` (the secrets bundle opened from a
    /// rotation in the VTA).
    ///
    /// The DID must be the same, and `new` must pass the checks of
    /// [`ProviderKeyring::new`]. The ID-token public keys it replaces are kept in
    /// the retired list per `policy`; the subject secret is untouched, so no
    /// `sub` changes; the pending request is spent. Retired keys already past
    /// their time are dropped.
    pub fn import(
        &mut self,
        mut new: DidSecretsBundle,
        now: u64,
        policy: RetirePolicy,
    ) -> anyhow::Result<ImportReport> {
        if new.did != self.bundle.did {
            anyhow::bail!(
                "the bundle is for {}, not this provider's {}; to move to a new DID, run `setup` \
                 again",
                new.did,
                self.bundle.did
            );
        }
        let problems = bundle_problems(&new);
        if !problems.is_empty() {
            anyhow::bail!(
                "the bundle cannot be used:\n  - {}",
                problems.join("\n  - ")
            );
        }

        let mut retiring = Vec::new();
        let mut replaced_unpublished = Vec::new();
        for old in &self.bundle.secrets {
            let published = matches!(fragment(&old.key_id), ID_TOKEN_ES256 | ID_TOKEN_EDDSA);
            let old_public = match public_multibase(old) {
                Ok(p) => p,
                // A key of a type the provider does not use (key agreement).
                Err(_) => continue,
            };
            let same_key_still_held = new
                .secrets
                .iter()
                .filter(|n| n.key_type == old.key_type)
                .any(|n| public_multibase(n).is_ok_and(|p| p == old_public));
            if same_key_still_held {
                continue;
            }
            if published {
                retiring.push((old.key_id.clone(), old.key_type.clone(), old_public));
            } else {
                replaced_unpublished.push(old.key_id.clone());
            }
        }

        if retiring.is_empty() && replaced_unpublished.is_empty() {
            self.pending_request = None;
            // The keys were taken over earlier, and the operator now says the
            // ones they replaced are not to be trusted.
            if policy == RetirePolicy::DropNow && !self.retired.is_empty() {
                return Ok(ImportReport::RetiredDropped(self.drop_retired()));
            }
            return Ok(ImportReport::Unchanged);
        }

        match policy {
            RetirePolicy::DropNow => self.retired.clear(),
            RetirePolicy::KeepFor(secs) => {
                self.retired.retain(|r| r.drop_after > now);
                for (key_id, key_type, public_key_multibase) in &retiring {
                    self.retired.push(RetiredKey {
                        key_id: key_id.clone(),
                        key_type: key_type.clone(),
                        public_key_multibase: public_key_multibase.clone(),
                        retired_at: now,
                        drop_after: now.saturating_add(secs),
                    });
                }
            }
        }
        lead_with_service_key(&mut new);
        self.bundle = new;
        self.pending_request = None;
        Ok(ImportReport::Replaced {
            retired: match policy {
                RetirePolicy::DropNow => Vec::new(),
                RetirePolicy::KeepFor(_) => retiring.into_iter().map(|(id, ..)| id).collect(),
            },
            replaced_unpublished,
        })
    }

    /// Stop publishing every retired public key, returning their key ids.
    pub fn drop_retired(&mut self) -> Vec<String> {
        self.retired.drain(..).map(|r| r.key_id).collect()
    }

    /// Serialise for the store. The bytes hold private keys: wiped on drop.
    pub fn to_bytes(&self) -> anyhow::Result<Zeroizing<Vec<u8>>> {
        let stored = Stored {
            version: VERSION,
            bundle: self.bundle.clone(),
            retired: self.retired.clone(),
            subject_secret: self.subject_secret.clone(),
            pending_request: self.pending_request.clone(),
        };
        Ok(Zeroizing::new(serde_json::to_vec(&stored)?))
    }

    /// Parse what [`Self::to_bytes`] wrote.
    pub fn from_bytes(bytes: &[u8]) -> anyhow::Result<Self> {
        let stored: Stored = serde_json::from_slice(bytes)
            .map_err(|e| anyhow::anyhow!("the stored provider keys do not parse: {e}"))?;
        if stored.version != VERSION {
            anyhow::bail!(
                "the stored provider keys are version {}, this binary reads version {VERSION}",
                stored.version
            );
        }
        // A keyring stored in the export's order is put right on load.
        let mut bundle = stored.bundle;
        lead_with_service_key(&mut bundle);
        Ok(Self {
            bundle,
            retired: stored.retired,
            subject_secret: stored.subject_secret,
            pending_request: stored.pending_request,
        })
    }

    /// Read the keyring from `store`; `None` when nothing is stored yet.
    pub async fn load(store: &dyn SeedStore) -> anyhow::Result<Option<Self>> {
        match store
            .get()
            .await
            .map_err(|e| anyhow::anyhow!("read the provider keys from the secret store: {e}"))?
        {
            Some(bytes) => Self::from_bytes(&bytes).map(Some),
            None => Ok(None),
        }
    }

    /// Write the keyring to `store`.
    pub async fn save(&self, store: &dyn SeedStore) -> anyhow::Result<()> {
        store
            .set(&self.to_bytes()?)
            .await
            .map_err(|e| anyhow::anyhow!("write the provider keys to the secret store: {e}"))
    }
}

#[cfg(test)]
pub(crate) mod test_support;
#[cfg(test)]
mod tests;
