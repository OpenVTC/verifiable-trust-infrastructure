use std::future::Future;
use std::time::SystemTime;

use serde::{Deserialize, Serialize};

use crate::client::{HeldKey, ReleasedKeyState};
use crate::did_secrets::{DidSecretsBundle, SecretEntry};

/// Local cache for VTA secrets, enabling offline startup when VTA is unreachable.
///
/// Services implement this trait to persist [`KeptSecrets`] using their
/// preferred storage backend (keyring, AWS Secrets Manager, GCP Secret Manager, etc.).
///
/// [`KeptSecrets`] is plain serde: most backends only need to store and
/// retrieve one JSON string. A cache written by an SDK from before
/// `KeptSecrets`, as a [`DidSecretsBundle`], reads as one, and such an SDK reads
/// what is written now as the bundle in it.
pub trait SecretCache: Send + Sync {
    /// Persist the secrets for offline recovery, in place of what is there.
    fn store(
        &self,
        secrets: &KeptSecrets,
    ) -> impl Future<Output = Result<(), Box<dyn std::error::Error + Send + Sync>>> + Send;

    /// Load the last cached secrets, if any.
    ///
    /// Returns `Ok(None)` when no cached data exists (first run before VTA contact).
    /// Return an error, not `None`, when there is something that cannot be
    /// read: with [`KeyRelease::Sealed`](super::KeyRelease::Sealed), what is
    /// here is compared with what the VTA releases, and is then left alone.
    fn load(
        &self,
    ) -> impl Future<Output = Result<Option<KeptSecrets>, Box<dyn std::error::Error + Send + Sync>>> + Send;

    /// Destroy the cached secrets: the VTA says that no key of the DID may be
    /// used any more. No error when there are none.
    fn clear(
        &self,
    ) -> impl Future<Output = Result<(), Box<dyn std::error::Error + Send + Sync>>> + Send;
}

/// What a service keeps of its context's keys between starts.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct KeptSecrets {
    /// The DID and the keys in use.
    #[serde(flatten)]
    pub bundle: DidSecretsBundle,
    /// The `bundleVersion` of the release last loaded whole. `None` when the
    /// keys came from `vta/contexts/secrets/1.0`, which has none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_version: Option<u64>,
    /// Keys held beside those in use.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub set_aside: Vec<SetAsideKey>,
}

impl From<DidSecretsBundle> for KeptSecrets {
    fn from(bundle: DidSecretsBundle) -> Self {
        Self {
            bundle,
            bundle_version: None,
            set_aside: Vec::new(),
        }
    }
}

impl KeptSecrets {
    /// Every key kept, each in the state the VTA gave it.
    pub fn held(&self) -> impl Iterator<Item = HeldKey<'_>> {
        let in_use = self
            .bundle
            .secrets
            .iter()
            .map(|entry| (entry, ReleasedKeyState::Active));
        let set_aside = self.set_aside.iter().map(|k| (&k.entry, k.why.state()));
        in_use.chain(set_aside).map(|(entry, state)| HeldKey {
            key_id: &entry.key_id,
            key_type: &entry.key_type,
            private_key_multibase: &entry.private_key_multibase,
            state,
        })
    }
}

/// A key a service holds and neither signs with nor gives out: at most it
/// decrypts with it.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SetAsideKey {
    /// The key.
    pub entry: SecretEntry,
    /// Why it is not in use.
    pub why: SetAside,
}

impl SetAsideKey {
    pub(super) fn new(entry: SecretEntry, why: SetAside) -> Self {
        Self { entry, why }
    }

    /// Whether the key may decrypt at `now`. A signing key has nothing to
    /// decrypt; load those that can.
    pub fn may_decrypt(&self, now: SystemTime) -> bool {
        match self.why {
            SetAside::Staged | SetAside::Superseded => true,
            SetAside::Retiring { hold_until } => now < hold_until,
            SetAside::Revoked => false,
        }
    }
}

/// Why a key is held and not in use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum SetAside {
    /// The VTA delivered it ahead of the change that will publish it.
    Staged,
    /// It leaves, or has left, the DID's document. Destroyed at `hold_until`.
    Retiring {
        /// The end of the decryption hold.
        hold_until: SystemTime,
    },
    /// The VTA's last release lacked it, while the DID's document still lists
    /// it, and brought another key of its type to use in its place.
    Superseded,
    /// The DID's document marks it `revoked`, and the DID's method has no log
    /// that proves who did (`did:web`). Used for nothing, and kept until the
    /// VTA's release shows it withdrawn.
    Revoked,
}

impl SetAside {
    /// The state the VTA gave the key. An incomplete release and a mark nobody
    /// can prove leave it `active`.
    fn state(self) -> ReleasedKeyState {
        match self {
            Self::Staged => ReleasedKeyState::Staged,
            Self::Retiring { hold_until } => ReleasedKeyState::Retiring { hold_until },
            Self::Superseded | Self::Revoked => ReleasedKeyState::Active,
        }
    }
}
