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

    /// Destroy the cached secrets: none of them may be used any more. No error
    /// when there are none.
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
    /// Who released all of these keys. `None` when that is not known, or when
    /// they are not all from one VTA and context.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub released_by: Option<ReleasedBy>,
    /// Keys that were destroyed and are never taken again.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub given_up: Vec<GivenUp>,
}

/// The VTA and the context that keys were released for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleasedBy {
    /// The VTA's DID.
    pub vta: String,
    /// The context's id.
    pub context: String,
}

/// A key that was given up. This record outlives it, and has nothing secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct GivenUp {
    /// Its public key, multibase. The key is refused under any id.
    pub public: String,
    /// Why.
    pub why: WhyGivenUp,
}

/// Why a key was given up.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum WhyGivenUp {
    /// The DID's document marked it `revoked`, and the DID's log proves it.
    Revoked,
}

impl From<DidSecretsBundle> for KeptSecrets {
    fn from(bundle: DidSecretsBundle) -> Self {
        Self {
            bundle,
            bundle_version: None,
            set_aside: Vec::new(),
            released_by: None,
            given_up: Vec::new(),
        }
    }
}

impl KeptSecrets {
    /// Remove the key `key_id`, and whether there was one. For an operator who
    /// knows that a key named in [`StartupResult::missing`] is meant to be gone:
    /// load the cache, forget the key, store the cache.
    ///
    /// [`StartupResult::missing`]: super::StartupResult::missing
    pub fn forget(&mut self, key_id: &str) -> bool {
        let before = self.held().count();
        self.bundle.secrets.retain(|entry| entry.key_id != key_id);
        self.set_aside.retain(|key| key.entry.key_id != key_id);
        self.held().count() < before
    }

    /// Whether there is any key, in use or not.
    pub(super) fn has_keys(&self) -> bool {
        self.held().next().is_some()
    }

    /// Never take the key with this public key again.
    pub(super) fn give_up(&mut self, public: String) {
        if !self.gave_up(&public) {
            let why = WhyGivenUp::Revoked;
            self.given_up.push(GivenUp { public, why });
        }
    }

    pub(super) fn gave_up(&self, public: &str) -> bool {
        self.given_up.iter().any(|gone| gone.public == public)
    }

    /// Stop the use of every key until the VTA releases it again.
    pub(super) fn halt(&mut self) {
        for entry in self.bundle.secrets.drain(..) {
            self.set_aside
                .push(SetAsideKey::new(entry, SetAside::Halted));
        }
        for key in &mut self.set_aside {
            if key.why != SetAside::Revoked {
                key.why = SetAside::Halted;
            }
        }
    }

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
            SetAside::Revoked | SetAside::Halted => false,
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
    /// The DID's document marks it `revoked`, and nothing proves who did: the
    /// DID's method has no log (`did:web`). Used for nothing, and kept until
    /// the VTA's release shows it withdrawn.
    Revoked,
    /// The VTA said that no key may be used, and it is not known that this key
    /// was released by that VTA for that context. Used for nothing until a
    /// release brings it again.
    Halted,
}

impl SetAside {
    /// The state the VTA gave the key. An incomplete release, a mark nobody
    /// can prove and a refusal leave it `active`.
    fn state(self) -> ReleasedKeyState {
        match self {
            Self::Staged => ReleasedKeyState::Staged,
            Self::Retiring { hold_until } => ReleasedKeyState::Retiring { hold_until },
            Self::Superseded | Self::Revoked | Self::Halted => ReleasedKeyState::Active,
        }
    }
}
