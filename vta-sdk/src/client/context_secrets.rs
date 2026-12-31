//! The client of `vta/contexts/secrets/2.0`: a context DID's private keys,
//! sealed with sealed transfer v3 to a fresh ML-KEM-1024 key the request names.
//!
//! [`VtaClient::fetch_context_secrets_sealed`](super::VtaClient::fetch_context_secrets_sealed)
//! makes the key, sends the request over the client's Trust Task transport and
//! opens the answer;
//! [`DetachedTrustTasks`](super::detached::DetachedTrustTasks) has the same pair
//! for a caller that carries the documents itself. Both open through
//! [`open_context_secrets_response`], crate-private so only a reply this crate
//! has verified reaches it, which is where the specification's producer rules
//! live:
//!
//! - only a v3 bundle sealed to the request's own key opens ([`open_bundle_v3`]
//!   refuses every other version, v2 included);
//! - the cleartext must be a `ContextSecretsPayload` whose `did` and
//!   `bundleVersion` equal the signed response's, naming the DID the caller
//!   expects when it expects one;
//! - `bundleDigest` must be the SHA-256 of the RFC 8785 form of the opened
//!   `secrets`;
//! - every `keyId` is a DID URL under that DID, named once, and `holdUntil` is
//!   present exactly on a `retiring` key.
//!
//! A bundle failing any of these is discarded whole, before a key reaches the
//! caller. The bundle's integrity anchor is the proof on the `#response` that
//! carried it (the assertion inside is `PinnedOnly`). Both callers bind the
//! reply to the request first — `threadId`, `recipient`, a type that answers
//! 2.0, a proof — and verify that proof as the VTA's before opening, even
//! under `trusting_unsigned_replies`, decided by the request's type and never
//! the reply's ([`VtaClient::check_reply_answers`](super::VtaClient::check_reply_answers)).
//! So a forged or replayed `failedPrecondition` never becomes
//! [`VtaError::ContextKeysWithdrawn`], and a bundle anyone sealed to the public
//! `sealingKey` never opens.
//!
//! What opening cannot check needs the DID's document:
//! [`ContextSecretsRelease::check_against`] (producer item 6) is the caller's
//! last step before installing.
//!
//! [`open_bundle_v3`]: crate::sealed_transfer::open_bundle_v3

use std::time::SystemTime;

use crate::error::VtaError;
use crate::sealed_transfer::{ContextSecretsSealed, MlKem1024Secret, SealedSecret};
use crate::specs::vta::contexts::secrets::v2_0 as t;

/// Round-trip budget (seconds) for one release.
pub(super) const CONTEXT_SECRETS_TIMEOUT: u64 = 30;

/// A fresh ML-KEM-1024 key pair for one `vta/contexts/secrets/2.0` request:
/// the encapsulation key is the request's `sealingKey`, and the decapsulation
/// key opens the answer to that request and nothing else.
///
/// One per request, kept in memory only until the answer is opened or the
/// request is abandoned; a retry of the same request document carries the same
/// key (the VTA refuses a key presented with a second document as
/// `sealingKeyInvalid`), and a new request a new key. The decapsulation key is
/// zeroized on drop, and `Debug` never prints it.
pub(crate) struct ContextSecretsSealingKey {
    secret: MlKem1024Secret,
    sealing_key: String,
}

impl ContextSecretsSealingKey {
    /// A new key pair, from the system's CSPRNG.
    pub(crate) fn generate() -> Self {
        let (secret, public) = crate::sealed_transfer::generate_mlkem1024_keypair();
        Self {
            secret,
            sealing_key: public.to_multibase(),
        }
    }

    /// The request's `sealingKey`: base58btc (`z`) of the raw 1568-byte
    /// encapsulation key, with no multicodec prefix.
    pub(crate) fn sealing_key(&self) -> &str {
        &self.sealing_key
    }

    /// The 2.0 payload asking for `context_id`'s keys sealed to this key,
    /// built through the generated type so the schema's rules hold.
    pub(crate) fn payload(&self, context_id: &str) -> Result<serde_json::Value, VtaError> {
        let payload: t::Payload = t::Payload::builder()
            .id(context_id
                .parse::<t::PayloadId>()
                .map_err(|e| VtaError::Validation(format!("context id: {e}")))?)
            .sealing_key(
                self.sealing_key
                    .parse::<t::PayloadSealingKey>()
                    .map_err(|e| VtaError::Validation(format!("sealingKey: {e}")))?,
            )
            .try_into()
            .map_err(|e: t::error::ConversionError| VtaError::Validation(e.to_string()))?;
        serde_json::to_value(payload)
            .map_err(|e| VtaError::Validation(format!("contexts/secrets/2.0 request: {e}")))
    }

    /// Open the payload of the VTA's **verified** answer to the request that
    /// carried this key, destroying the key whatever the outcome (2.0 producer
    /// item 1: once the answer is opened, the decapsulation key goes). See
    /// [`open_context_secrets_response`].
    pub(crate) fn open(
        self,
        response: serde_json::Value,
        expected_did: Option<&str>,
    ) -> Result<ContextSecretsRelease, VtaError> {
        open_context_secrets_response(response, &self.secret, expected_did)
    }
}

impl std::fmt::Debug for ContextSecretsSealingKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ContextSecretsSealingKey")
            .field("secret", &self.secret)
            .finish_non_exhaustive()
    }
}

/// A key's lifecycle state at the VTA, as the release reports it, with what
/// the holder may do with the key in each.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReleasedKeyState {
    /// Delivered ahead of the change that will publish it (VTI-KEY-228): load
    /// it and decrypt with it, but never sign with it or name it as a sender
    /// key until told to switch.
    Staged,
    /// Published and current.
    Active,
    /// Removed, or about to be removed, from the DID document: keep it to
    /// decrypt only until `hold_until`, then destroy it. Never sign or encrypt
    /// with it. A later `hold_until` for the same key extends the hold.
    Retiring {
        /// The end of the decryption hold.
        hold_until: SystemTime,
    },
}

impl ReleasedKeyState {
    /// Whether the key's **state** lets it sign, or be named as a sender key:
    /// `active` only. It says nothing about the key's type — an `x25519` or
    /// ML-KEM key signs nothing in any state ([`ReleasedKey::key_type`]).
    pub fn may_sign(&self) -> bool {
        matches!(self, Self::Active)
    }

    /// Whether the key is to be kept at `now`: always, but for a `retiring` key
    /// whose hold has passed, which the holder destroys.
    pub fn keep_at(&self, now: SystemTime) -> bool {
        match self {
            Self::Retiring { hold_until } => now < *hold_until,
            _ => true,
        }
    }
}

/// One released key and its state, borrowed from a [`ContextSecretsRelease`].
///
/// `Debug` names the key and its state, never the private key, which is read
/// only through [`Self::private_key_multibase`] to install it.
#[derive(Clone, Copy)]
pub struct ReleasedKey<'a> {
    secret: SealedSecret<'a>,
    state: ReleasedKeyState,
}

impl<'a> ReleasedKey<'a> {
    /// The verification method the key backs (`{did}#…`).
    /// [`ContextSecretsRelease::check_against`] checks it is one of the DID's
    /// resolved document, with this key's public half; call it before
    /// installing the key.
    pub fn key_id(&self) -> &'a str {
        self.secret.key_id()
    }

    /// What the key is for (`ed25519`, `x25519`, `mlkem1024`, …).
    pub fn key_type(&self) -> &'a t::SecretEntryKeyType {
        self.secret.key_type()
    }

    /// Its state, `holdUntil` included for a `retiring` key.
    pub fn state(&self) -> ReleasedKeyState {
        self.state
    }

    /// What the key is, as the SDK's own [`KeyType`](crate::keys::KeyType):
    /// the same names as [`Self::key_type`]. `None` for a type a later
    /// version of the task declares that this build does not know.
    pub fn sdk_key_type(&self) -> Option<crate::keys::KeyType> {
        serde_json::to_value(self.key_type())
            .ok()
            .and_then(|v| serde_json::from_value(v).ok())
    }

    /// The private key, multibase as sealed: copy it only into key storage.
    /// Borrowed from the release, which zeroizes it on drop; prefer
    /// [`Self::private_key_zeroizing`] for a copy that must outlive it.
    pub fn private_key_multibase(&self) -> &'a str {
        self.secret.private_key_multibase()
    }

    /// The private key, multibase as sealed, as an owned copy that is zeroized
    /// when it drops: for handing to key storage without leaving an unzeroized
    /// `String` behind.
    pub fn private_key_zeroizing(&self) -> zeroize::Zeroizing<String> {
        zeroize::Zeroizing::new(self.secret.private_key_multibase().to_owned())
    }

    /// Whether this is the key `held` is: the same id and the same public key.
    pub(crate) fn is(&self, held: &HeldKey<'_>) -> bool {
        if self.key_id() != held.key_id {
            return false;
        }
        if self.private_key_multibase() == held.private_key_multibase {
            return true;
        }
        let own = key_pair(&wire_name(self.key_type()), self.private_key_multibase());
        match (own, held.key_pair()) {
            (Ok(own), Ok(held)) => {
                own.get_key_type() == held.get_key_type()
                    && own.get_public_bytes() == held.get_public_bytes()
            }
            _ => false,
        }
    }
}

impl std::fmt::Debug for ReleasedKey<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReleasedKey")
            .field("key_id", &self.key_id())
            .field("key_type", self.key_type())
            .field("state", &self.state)
            .field("private_key", &"<redacted>")
            .finish()
    }
}

/// An opened `vta/contexts/secrets/2.0` release: the zeroizing cleartext, with
/// every producer check that needs no DID document already passed.
///
/// An empty release ([`Self::is_empty`]) is an answer, not a failure: the VTA
/// holds no releasable key for the DID — a context not provisioned yet. It is
/// distinct from [`VtaError::ContextKeysWithdrawn`]
/// (`failedPrecondition`), which tells the holder to stop operating as the DID
/// and destroy its keys.
///
/// **Before installing any key, call [`Self::check_against`] with the DID's
/// resolved document** (2.0 producer item 6): opening checks only that each
/// `keyId` is a DID URL under the DID, named once. Then the holder's own
/// duties: on a higher [`Self::bundle_version`] than the one it holds, destroy
/// every key of the DID this release shows to be withdrawn, and no other, unless
/// the release is incomplete (item 7, [`Self::withdrawn`]); install the keys in
/// key storage and drop this, never keeping or writing the cleartext elsewhere
/// (item 8).
///
/// **Holder of record.** The answer does not say whether this caller is the
/// DID's holder of record: the VTA releases `staged` and `retiring` keys to the
/// holder of record only, and `active` keys alone to any other entitled caller.
/// A release carrying a `staged` or `retiring` key was made to the holder of
/// record ([`Self::shows_holder_of_record`]), and every key it does not carry
/// is withdrawn, unless the release is incomplete; one carrying only `active`
/// keys, or none, may have been made to either, and shows only which keys are
/// `active`. `bundleVersion` is kept over the DID's whole key set, so it can
/// rise while this caller's keys and `bundleDigest` stay the same.
#[derive(Debug)]
#[non_exhaustive]
pub struct ContextSecretsRelease {
    bundle_digest: String,
    states: Vec<ReleasedKeyState>,
    secrets: ContextSecretsSealed,
}

impl ContextSecretsRelease {
    /// A release of `secrets` as though a VTA had sealed and signed it: for a
    /// consumer's own tests of what it does with a release (feature
    /// `test-support`, never in production). The cleartext is held to every
    /// rule opening holds it to that needs no seal or response: each `keyId`
    /// a DID URL under the DID, named once, and `holdUntil` on exactly the
    /// `retiring` keys. Nothing here was verified, so nothing built this way
    /// is evidence of a VTA's answer.
    ///
    /// The route without the feature: `DetachedTrustTasks` with a VTA key of
    /// the test's own, its reply signed with it (see this crate's tests).
    #[cfg(any(test, feature = "test-support"))]
    pub fn from_cleartext_for_tests(secrets: ContextSecretsSealed) -> Result<Self, VtaError> {
        let digest = secrets
            .bundle_digest()
            .map_err(|e| VtaError::Protocol(format!("bundleDigest: {e}")))?;
        release_of(secrets, digest)
    }

    /// The DID the keys belong to.
    pub fn did(&self) -> &str {
        self.secrets.did()
    }

    /// The release's `bundleVersion`: compare it with the version last loaded
    /// to tell a changed bundle from the same one fetched again.
    pub fn bundle_version(&self) -> u64 {
        self.secrets.bundle_version()
    }

    /// The release's `bundleDigest`, recomputed and matched: the name
    /// `vta/contexts/secrets/adopted` gives the bundle a holder loaded.
    pub fn bundle_digest(&self) -> &str {
        &self.bundle_digest
    }

    /// Whether the VTA released no key: an answer, not an error.
    pub fn is_empty(&self) -> bool {
        self.secrets.is_empty()
    }

    /// Whether this release shows it was made to the DID's holder of record
    /// (2.0 producer item 7): it carries a `staged` or `retiring` key, which the
    /// VTA releases to no one else. `false` says nothing either way — an
    /// all-`active` or empty release may have been made to anyone entitled —
    /// and no earlier release or `vta/contexts/secrets/changed` notice makes it
    /// `true`.
    pub fn shows_holder_of_record(&self) -> bool {
        self.states.iter().any(|s| {
            matches!(
                s,
                ReleasedKeyState::Staged | ReleasedKeyState::Retiring { .. }
            )
        })
    }

    /// The keys of `held` that this release shows to be withdrawn, for the
    /// holder to destroy at once (2.0 producer item 7) — or, as the error, that
    /// the release is **incomplete** and shows nothing (2.0 "An incomplete
    /// bundle"). Call it before installing or destroying anything, for a release
    /// whose [`bundle_version`](Self::bundle_version) is higher than the one
    /// held; one with a lower version is not installed at all. The caller
    /// compares the versions.
    ///
    /// `held` is every key the holder has of this DID, each in the state it is
    /// held in, and `document` the DID's document **resolved afresh**, not from
    /// a cache. Pass `None` when it could not be resolved or verified, or is
    /// older than one already acted on: any key the release would withdraw then
    /// makes it incomplete.
    ///
    /// A key the release carries, in any state, is not withdrawn. The same key
    /// means the same id **and** the same public key. One it does not carry is
    /// withdrawn when the release was made to the holder of record
    /// ([`Self::shows_holder_of_record`]), a `retiring` key before its
    /// `holdUntil` included, and otherwise only when held as `active`. But while
    /// the document still lists such a key under a verification relationship,
    /// and does not mark it `revoked`, others encrypt to it and accept its
    /// signatures: then the release lacks it by a fault or an unfinished change,
    /// and is incomplete.
    ///
    /// What ends a key whatever a release carries is not decided here: a
    /// verified `revoke` notice, a revocation in the DID's log, and
    /// [`VtaError::ContextKeysWithdrawn`].
    pub fn withdrawn<'k, 'a>(
        &self,
        held: &'k [HeldKey<'a>],
        document: Option<&serde_json::Value>,
    ) -> Result<Vec<&'k HeldKey<'a>>, IncompleteRelease> {
        let did = self.did();
        let document =
            document.filter(|d| d.get("id").and_then(serde_json::Value::as_str) == Some(did));
        let to_holder_of_record = self.shows_holder_of_record();
        let left_out: Vec<&'k HeldKey<'a>> = held
            .iter()
            .filter(|k| to_holder_of_record || matches!(k.state, ReleasedKeyState::Active))
            .filter(|k| !self.carries(k))
            .collect();
        let missing: Vec<String> = left_out
            .iter()
            .filter(|k| document.is_none_or(|d| !k.listed_under(did, d).is_empty()))
            .map(|k| k.key_id.to_string())
            .collect();
        if missing.is_empty() {
            Ok(left_out)
        } else {
            Err(IncompleteRelease {
                bundle_version: self.bundle_version(),
                missing,
                document_resolved: document.is_some(),
            })
        }
    }

    /// Whether the release carries `held`, in any state.
    pub(crate) fn carries(&self, held: &HeldKey<'_>) -> bool {
        self.keys().any(|k| k.is(held))
    }

    /// The released keys, in the order sealed, each with its state.
    pub fn keys(&self) -> impl Iterator<Item = ReleasedKey<'_>> {
        self.secrets
            .entries()
            .zip(self.states.iter().copied())
            .map(|(secret, state)| ReleasedKey { secret, state })
    }

    /// Check the release against `document`, the DID's document as the holder
    /// resolved it (2.0 producer item 6) — **call this before installing any
    /// key**; opening the bundle does not resolve the DID.
    ///
    /// Refused unless `document`'s `id` is [`did`](Self::did), every `active`
    /// key's `keyId` names a verification method of it (listed under
    /// `verificationMethod` or embedded in a verification relationship), and,
    /// for every key whose `keyId` the document names — every `active` key, and
    /// a `staged` or `retiring` one the document still or already lists — the
    /// public key derived from the released private key is that method's
    /// (`publicKeyMultibase`, or a `publicKeyJwk` naming the key's own
    /// algorithm: `OKP` Ed25519 / X25519, `EC` P-256, `AKP` ML-DSA). A `staged` key
    /// is delivered ahead of the change that publishes it and a `retiring` one
    /// may already be gone from the document, so only those two may be absent.
    ///
    /// Fails closed: a method the check cannot read (no `publicKeyMultibase` or
    /// `publicKeyJwk`) or a private key it cannot derive from is a refusal, not
    /// a pass.
    pub fn check_against(&self, document: &serde_json::Value) -> Result<(), VtaError> {
        let did = self.did();
        let doc_id = document.get("id").and_then(serde_json::Value::as_str);
        if doc_id != Some(did) {
            return Err(VtaError::Protocol(format!(
                "the document checked is {doc_id:?}'s, not the released DID `{did}`'s"
            )));
        }
        for key in self.keys() {
            let method = find_verification_method(document, did, key.key_id());
            let Some(method) = method else {
                if matches!(key.state(), ReleasedKeyState::Active) {
                    return Err(VtaError::Protocol(format!(
                        "the released active key `{}` is not a verification method of `{did}`",
                        key.key_id()
                    )));
                }
                continue;
            };
            public_key_matches(&key, method)?;
        }
        Ok(())
    }

    /// The opened cleartext, zeroized when it drops.
    pub fn bundle(&self) -> &ContextSecretsSealed {
        &self.secrets
    }

    /// The opened cleartext, moved out (still zeroized when it drops).
    pub fn into_bundle(self) -> ContextSecretsSealed {
        self.secrets
    }
}

/// A key a holder has, as it tells [`ContextSecretsRelease::withdrawn`].
/// `Debug` never prints the private key.
pub struct HeldKey<'a> {
    /// The key's id as the release that brought it spelled it
    /// ([`ReleasedKey::key_id`], the absolute DID URL). A relative `#key-1`
    /// reads as another key.
    pub key_id: &'a str,
    /// What the key is.
    pub key_type: &'a crate::keys::KeyType,
    /// The private key, multibase, from which the public one is derived.
    pub private_key_multibase: &'a str,
    /// The state it is held in.
    pub state: ReleasedKeyState,
}

impl HeldKey<'_> {
    fn key_pair(&self) -> Result<affinidi_secrets_resolver::secrets::Secret, String> {
        key_pair(&wire_name(self.key_type), self.private_key_multibase)
    }

    /// The public key, multibase. `None` when the private one cannot be read.
    #[cfg(feature = "integration")]
    pub(crate) fn public(&self) -> Option<String> {
        self.key_pair().ok()?.get_public_keymultibase().ok()
    }

    /// Whether `method` is this very key: its id, and its public key. A method
    /// or a private key that cannot be read counts by its id alone: listed, the
    /// key is not withdrawn, and marked `revoked`, it is not used.
    fn is(&self, did: &str, method: &serde_json::Value) -> bool {
        method
            .get("id")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|id| names(did, id, self.key_id))
            && self.key_pair().map_or(true, |pair| {
                !matches!(method_carries(method, &pair), Carries::Another(_))
            })
    }

    /// The verification relationships `document` lists this key under, without
    /// marking it `revoked` (DID key-role conventions §9.1).
    pub(crate) fn listed_under(
        &self,
        did: &str,
        document: &serde_json::Value,
    ) -> Vec<&'static str> {
        RELATIONSHIPS
            .into_iter()
            .filter(|relationship| {
                let listed = document
                    .get(*relationship)
                    .and_then(serde_json::Value::as_array);
                listed.into_iter().flatten().any(|item| {
                    let method = match item.as_str() {
                        Some(id) if names(did, id, self.key_id) => {
                            match find_verification_method(document, did, self.key_id) {
                                Some(method) => method,
                                // Referred to and not defined: not comparable.
                                None => return true,
                            }
                        }
                        Some(_) => return false,
                        None => item,
                    };
                    self.is(did, method) && !marked_revoked(method)
                })
            })
            .collect()
    }

    /// Whether `document` marks this key `revoked`, in `verificationMethod` or
    /// embedded in a verification relationship. The key is known by its public
    /// key, under any id; where that cannot be compared, by its id.
    #[cfg(feature = "integration")]
    pub(crate) fn revoked_in(&self, did: &str, document: &serde_json::Value) -> bool {
        let pair = self.key_pair();
        let names_it = |method: &serde_json::Value| {
            let id = method.get("id").and_then(serde_json::Value::as_str);
            id.is_some_and(|id| names(did, id, self.key_id))
        };
        RELATIONSHIPS
            .into_iter()
            .chain(["verificationMethod"])
            .filter_map(|list| document.get(list)?.as_array())
            .flatten()
            .filter(|method| marked_revoked(method))
            .any(|method| match &pair {
                Ok(pair) => match method_carries(method, pair) {
                    Carries::Yes => true,
                    Carries::Another(_) => false,
                    Carries::Unreadable(_) => names_it(method),
                },
                Err(_) => names_it(method),
            })
    }
}

impl std::fmt::Debug for HeldKey<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HeldKey")
            .field("key_id", &self.key_id)
            .field("key_type", &self.key_type)
            .field("private_key_multibase", &"<redacted>")
            .field("state", &self.state)
            .finish()
    }
}

/// A release that leaves out keys the holder still needs
/// ([`ContextSecretsRelease::withdrawn`]).
///
/// With one, the holder (2.0 "An incomplete bundle"): destroys no key and
/// changes the state of none because of it; does not record its
/// `bundleVersion` as loaded, nor answer `vta/contexts/secrets/adopted`; tells
/// its operator which keys are missing, and asks again after a delay; and
/// installs the `active` keys it carries beside those held, each checked first
/// ([`ContextSecretsRelease::check_against`]). Only the operator can confirm
/// that a missing key is withdrawn: no message does, and no number of repeated
/// answers.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct IncompleteRelease {
    /// The release's `bundleVersion`, not to be recorded as loaded.
    pub bundle_version: u64,
    /// The ids of the keys it lacks.
    pub missing: Vec<String>,
    /// `false` when the DID's document was not at hand: the release may be
    /// complete, which only the document can show.
    pub document_resolved: bool,
}

impl std::fmt::Display for IncompleteRelease {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "the VTA's release (bundleVersion {}) is incomplete: it does not carry {}, which {}",
            self.bundle_version,
            self.missing.join(", "),
            if self.document_resolved {
                "the DID's document still lists"
            } else {
                "may still be in use, as the DID's current document could not be read"
            }
        )
    }
}

impl std::error::Error for IncompleteRelease {}

/// The verification relationships of a DID document.
const RELATIONSHIPS: [&str; 5] = [
    "authentication",
    "assertionMethod",
    "keyAgreement",
    "capabilityInvocation",
    "capabilityDelegation",
];

/// Whether `id`, absolute or relative to `did`, names `key_id`.
fn names(did: &str, id: &str, key_id: &str) -> bool {
    id == key_id || (id.starts_with('#') && key_id.strip_prefix(did) == Some(id))
}

/// Whether a verification method carries the `revoked` mark.
fn marked_revoked(method: &serde_json::Value) -> bool {
    method.get("revoked").is_some_and(|at| !at.is_null())
}

/// The verification method `key_id` names in `document`: under
/// `verificationMethod`, or embedded in a verification relationship, its `id`
/// absolute or relative to `did`.
fn find_verification_method<'d>(
    document: &'d serde_json::Value,
    did: &str,
    key_id: &str,
) -> Option<&'d serde_json::Value> {
    std::iter::once("verificationMethod")
        .chain(RELATIONSHIPS)
        .filter_map(|h| document.get(h).and_then(serde_json::Value::as_array))
        .flatten()
        .filter(|m| m.is_object())
        .find(|m| {
            m.get("id")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|id| names(did, id, key_id))
        })
}

/// The key pair of `private`, by the rule `key_type` names: an `x25519` key is
/// its X25519 scalar, never an Ed25519 seed read as one, so what is checked is
/// exactly what the holder installs.
fn key_pair(
    key_type: &str,
    private: &str,
) -> Result<affinidi_secrets_resolver::secrets::Secret, String> {
    use affinidi_secrets_resolver::secrets::Secret;
    use base64::Engine as _;

    if key_type == "mlkem768x25519" {
        // A bare 32-byte seed under base64url, chosen by `keyType`, never by
        // prefix (2.0 Definitions).
        let seed = private
            .strip_prefix('u')
            .and_then(|b| {
                base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(b)
                    .ok()
            })
            .map(zeroize::Zeroizing::new)
            .filter(|s| s.len() == 32)
            .ok_or("an mlkem768x25519 key is not a 32-byte base64url seed")?;
        Secret::from_mlkem768_x25519_seed(None, seed.as_slice())
    } else {
        Secret::from_multibase(private, None)
    }
    .map_err(|e| format!("cannot derive its public key ({e})"))
}

/// The name a key type has on the wire.
fn wire_name(key_type: &impl serde::Serialize) -> String {
    serde_json::to_value(key_type)
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_default()
}

/// Whether a verification method carries a key's public half.
enum Carries {
    Yes,
    /// It carries another key; why, for a refusal.
    Another(&'static str),
    /// It cannot be compared; why, for a refusal.
    Unreadable(&'static str),
}

/// Whether the public key derived from `key`'s private key is `method`'s.
fn public_key_matches(key: &ReleasedKey<'_>, method: &serde_json::Value) -> Result<(), VtaError> {
    let refuse = |why: &str| {
        VtaError::Protocol(format!(
            "the released key `{}` does not match its verification method: {why}",
            key.key_id()
        ))
    };
    let derived = key_pair(&wire_name(key.key_type()), key.private_key_multibase())
        .map_err(|why| refuse(&why))?;
    match method_carries(method, &derived) {
        Carries::Yes => Ok(()),
        Carries::Another(why) | Carries::Unreadable(why) => Err(refuse(why)),
    }
}

/// Compare `method` with the public half of `derived`.
fn method_carries(
    method: &serde_json::Value,
    derived: &affinidi_secrets_resolver::secrets::Secret,
) -> Carries {
    use affinidi_secrets_resolver::secrets::KeyType;
    use base64::Engine as _;

    if let Some(published) = method
        .get("publicKeyMultibase")
        .and_then(serde_json::Value::as_str)
    {
        let matches = derived.get_public_keymultibase().ok().as_deref() == Some(published)
            || derived.get_public_multikey().ok().as_deref() == Some(published);
        return if matches {
            Carries::Yes
        } else {
            Carries::Another("its public key is not the method's publicKeyMultibase")
        };
    }
    let Some(jwk) = method.get("publicKeyJwk") else {
        return Carries::Unreadable(
            "the method carries neither publicKeyMultibase nor publicKeyJwk, so it cannot be \
             compared",
        );
    };
    let member = |k: &str| jwk.get(k).and_then(serde_json::Value::as_str);
    let coord = |k: &str| {
        member(k).and_then(|c| {
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(c)
                .ok()
        })
    };
    let public = derived.get_public_bytes();
    // The JWK must name the key's own algorithm (`kty`, and `crv` or
    // `alg`), not merely carry the same bytes.
    let matches = match derived.get_key_type() {
        KeyType::Ed25519 | KeyType::X25519 => {
            let crv = if derived.get_key_type() == KeyType::Ed25519 {
                "Ed25519"
            } else {
                "X25519"
            };
            member("kty") == Some("OKP")
                && member("crv") == Some(crv)
                && coord("x").as_deref() == Some(public)
        }
        KeyType::P256 => {
            // The public bytes are the uncompressed point, `04 ‖ x ‖ y`.
            let xy = public.strip_prefix(&[0x04]).unwrap_or(public);
            member("kty") == Some("EC")
                && member("crv") == Some("P-256")
                && match (coord("x"), coord("y")) {
                    (Some(x), Some(y)) => [x, y].concat() == xy,
                    _ => false,
                }
        }
        kt @ (KeyType::MlDsa44 | KeyType::MlDsa65 | KeyType::MlDsa87) => {
            // An `AKP` JWK (draft-ietf-cose-dilithium): `alg` names the
            // parameter set, `pub` carries the key.
            let alg = match kt {
                KeyType::MlDsa44 => "ML-DSA-44",
                KeyType::MlDsa65 => "ML-DSA-65",
                _ => "ML-DSA-87",
            };
            member("kty") == Some("AKP")
                && member("alg") == Some(alg)
                && coord("pub").as_deref() == Some(public)
        }
        // No JWK form is read for the KEM keys: a refusal, never a pass.
        _ => {
            return Carries::Unreadable(
                "ML-KEM keys are compared only by publicKeyMultibase, and the method has a \
                 publicKeyJwk",
            );
        }
    };
    if matches {
        Carries::Yes
    } else {
        Carries::Another(
            "its public key is not the method's publicKeyJwk (or the JWK names another algorithm)",
        )
    }
}

/// Open the payload of a verified `vta/contexts/secrets/2.0` `#response` with
/// the decapsulation key of the `sealingKey` its request carried.
///
/// Refused, with nothing returned, unless: the payload is the response's
/// schema; its `sealedSecrets` is one v3 bundle sealed to that key (a v2 or v1
/// bundle, or one sealed to another key, is refused unopened); the cleartext is
/// a context-secrets payload whose `did` and `bundleVersion` equal the
/// response's; the DID is `expected_did` when one is given; `bundleDigest` is
/// the SHA-256 of the RFC 8785 form of the opened `secrets`; every `keyId` is a
/// DID URL under the DID and named once; and `holdUntil` is present exactly on
/// `retiring` keys.
///
/// Crate-private: its callers hand it only a payload whose response document
/// they verified as the VTA's, since that proof is the bundle's integrity
/// anchor.
pub(crate) fn open_context_secrets_response(
    response: serde_json::Value,
    sealing_secret: &MlKem1024Secret,
    expected_did: Option<&str>,
) -> Result<ContextSecretsRelease, VtaError> {
    use crate::sealed_transfer::{PinnedOnlyPolicy, SealedPayloadV1, armor, open_bundle_v3};

    let response: t::Response = serde_json::from_value(response).map_err(|e| {
        VtaError::Protocol(format!(
            "contexts/secrets/2.0 response does not match its schema: {e}"
        ))
    })?;
    let did = response.did.as_str();
    if let Some(expected) = expected_did
        && did != expected
    {
        return Err(VtaError::Protocol(format!(
            "the VTA released the keys of `{did}`, not of the expected `{expected}`"
        )));
    }

    let bundles = armor::decode(response.sealed_secrets.as_str())
        .map_err(|e| VtaError::Protocol(format!("sealedSecrets armor: {e}")))?;
    let [bundle] = bundles.as_slice() else {
        return Err(VtaError::Protocol(
            "sealedSecrets must hold exactly one sealed bundle".into(),
        ));
    };
    // The anchor is the `#response`'s proof, verified as the VTA's before
    // this runs: the assertion inside is `PinnedOnly` (2.0 Conformance item 10).
    let opened = open_bundle_v3(
        sealing_secret,
        bundle,
        None,
        PinnedOnlyPolicy::CallerHasIndependentTrustAnchor,
    )
    .map_err(|e| VtaError::Protocol(format!("sealedSecrets did not open: {e}")))?;
    let secrets = match opened.payload {
        SealedPayloadV1::ContextSecrets(p) => *p,
        _ => {
            return Err(VtaError::Protocol(
                "sealedSecrets is not a context-secrets bundle".into(),
            ));
        }
    };

    if secrets.did() != did {
        return Err(VtaError::Protocol(format!(
            "the sealed bundle names `{}`, the response `{did}`",
            secrets.did()
        )));
    }
    if secrets.bundle_version() != response.bundle_version.get() {
        return Err(VtaError::Protocol(format!(
            "the sealed bundle is version {}, the response {}",
            secrets.bundle_version(),
            response.bundle_version
        )));
    }

    let digest = secrets
        .bundle_digest()
        .map_err(|e| VtaError::Protocol(format!("bundleDigest: {e}")))?;
    if digest != response.bundle_digest.as_str() {
        return Err(VtaError::Protocol(
            "the sealed bundle does not match the response's bundleDigest".into(),
        ));
    }

    release_of(secrets, digest)
}

/// The release of an opened, bound cleartext whose digest is `digest`: every
/// `keyId` a DID URL under the DID and named once, and each key's state read
/// with its `holdUntil` rule.
fn release_of(
    secrets: ContextSecretsSealed,
    digest: String,
) -> Result<ContextSecretsRelease, VtaError> {
    let did = secrets.did().to_string();
    let prefix = format!("{did}#");
    let mut seen = std::collections::HashSet::with_capacity(secrets.len());
    let mut states = Vec::with_capacity(secrets.len());
    for entry in secrets.entries() {
        let key_id = entry.key_id();
        if !key_id.starts_with(&prefix) || key_id.len() == prefix.len() {
            return Err(VtaError::Protocol(format!(
                "the sealed key `{key_id}` is not a verification method of `{did}`"
            )));
        }
        // One entry per verification method (`ContextSecretsPayload.secrets`):
        // two under one `keyId` leave the holder to guess which to install.
        if !seen.insert(key_id) {
            return Err(VtaError::Protocol(format!(
                "the sealed bundle names `{key_id}` more than once"
            )));
        }
        let state = match (entry.state(), entry.hold_until()) {
            (t::SecretEntryState::Staged, None) => ReleasedKeyState::Staged,
            (t::SecretEntryState::Active, None) => ReleasedKeyState::Active,
            (t::SecretEntryState::Retiring, Some(hold_until)) => {
                ReleasedKeyState::Retiring { hold_until }
            }
            (t::SecretEntryState::Retiring, None) => {
                return Err(VtaError::Protocol(format!(
                    "the retiring key `{key_id}` carries no holdUntil"
                )));
            }
            (state, Some(_)) => {
                return Err(VtaError::Protocol(format!(
                    "the {state} key `{key_id}` carries a holdUntil, which only a retiring key has"
                )));
            }
            // A state a later version declares: no rule to honour it by, so
            // the bundle is not installed.
            (state, None) => {
                return Err(VtaError::Protocol(format!(
                    "the sealed key `{key_id}` is in state `{state}`, which this client does \
                     not know how to hold"
                )));
            }
        };
        states.push(state);
    }

    Ok(ContextSecretsRelease {
        bundle_digest: digest,
        states,
        secrets,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// [`ContextSecretsSealingKey::open`] without consuming the key, so one key
    /// can be tried against several answers.
    fn open_with(
        key: &ContextSecretsSealingKey,
        response: serde_json::Value,
        expected_did: Option<&str>,
    ) -> Result<ContextSecretsRelease, VtaError> {
        open_context_secrets_response(response, &key.secret, expected_did)
    }
    use crate::sealed_transfer::{
        AssertionProof, InMemoryNonceStore, MlKem1024PublicKey, ProducerAssertion, Recipient,
        SealedPayloadV1, armor, generate_mlkem1024_keypair, generate_xwing_keypair,
        seal_payload_to,
    };
    use serde_json::{Value, json};

    const DID: &str = "did:webvh:QmExample:example.com:services:mediator";

    fn entry(fragment: &str, state: &str, hold_until: Option<&str>) -> Value {
        let mut e = json!({
            "keyId": format!("{DID}#{fragment}"),
            "keyType": "ed25519",
            "privateKeyMultibase": "z3u2en7t5LR2WtQH5PfFqMqtVcSdd7ELrcFtnP63HKq4KLg",
            "state": state,
        });
        if let Some(h) = hold_until {
            e["holdUntil"] = json!(h);
        }
        e
    }

    fn digest_of(secrets: &Value) -> String {
        use sha2::{Digest, Sha256};
        crate::hex::lower(
            Sha256::digest(serde_json_canonicalizer::to_vec(secrets).unwrap()).as_slice(),
        )
    }

    /// A 2.0 response payload as the VTA builds one: the cleartext sealed to
    /// `recipient`, `did`, `bundleVersion` and `bundleDigest` beside it.
    async fn response_to(recipient: Recipient, did: &str, version: u64, secrets: Value) -> Value {
        let cleartext: crate::sealed_transfer::ContextSecretsPayload =
            serde_json::from_value(json!({
                "did": did, "bundleVersion": version, "secrets": secrets.clone(),
            }))
            .unwrap();
        let bundle = seal_payload_to(
            &recipient,
            *uuid::Uuid::new_v4().as_bytes(),
            ProducerAssertion {
                producer_did: "did:webvh:QmVta:vta.example".into(),
                proof: AssertionProof::PinnedOnly,
            },
            &SealedPayloadV1::ContextSecrets(Box::new(ContextSecretsSealed::new(cleartext))),
            &InMemoryNonceStore::new(),
        )
        .await
        .unwrap();
        json!({
            "did": did,
            "bundleVersion": version,
            "bundleDigest": digest_of(&secrets),
            "sealedSecrets": armor::encode(&bundle),
        })
    }

    fn recipient_of(key: &ContextSecretsSealingKey) -> Recipient {
        Recipient::MlKem1024(MlKem1024PublicKey::from_multibase(key.sealing_key()).unwrap())
    }

    #[test]
    fn the_payload_is_the_specifications_and_each_key_is_fresh() {
        let key = ContextSecretsSealingKey::generate();
        let payload = key.payload("services/mediator").unwrap();
        assert_eq!(payload["id"], "services/mediator");
        assert_eq!(payload["sealingKey"], key.sealing_key());
        crate::client::VtaClient::check_payload_conforms(
            crate::trust_tasks::TASK_CONTEXTS_SECRETS_2_0,
            &payload,
        )
        .expect("conforms to 2.0");
        assert_ne!(
            key.sealing_key(),
            ContextSecretsSealingKey::generate().sealing_key(),
            "one key per request"
        );
        assert!(!format!("{key:?}").contains(key.sealing_key()));
    }

    /// 2.0 producer rules: a release sealed v3 to the request's key opens, with
    /// each key's state, `holdUntil` for a retiring key included.
    #[tokio::test]
    async fn a_release_opens_with_each_keys_state() {
        let key = ContextSecretsSealingKey::generate();
        let hold = "2027-01-31T00:00:00Z";
        let secrets = json!([
            entry("key-0", "active", None),
            entry("key-1", "staged", None),
            entry("key-2", "retiring", Some(hold)),
        ]);
        let response = response_to(recipient_of(&key), DID, 4, secrets).await;
        let release = open_with(&key, response, Some(DID)).expect("opens");
        assert_eq!(release.did(), DID);
        assert_eq!(release.bundle_version(), 4);
        assert!(!release.is_empty());
        let keys: Vec<_> = release.keys().collect();
        assert_eq!(keys.len(), 3);
        assert_eq!(keys[0].state(), ReleasedKeyState::Active);
        assert!(keys[0].state().may_sign());
        assert_eq!(keys[1].state(), ReleasedKeyState::Staged);
        assert!(!keys[1].state().may_sign(), "a staged key never signs");
        let hold_until = affinidi_time::parse_rfc3339(hold).unwrap();
        assert_eq!(keys[2].state(), ReleasedKeyState::Retiring { hold_until });
        assert_eq!(keys[2].key_id(), format!("{DID}#key-2"));
        assert!(!keys[2].state().may_sign());
        assert!(
            keys[2]
                .state()
                .keep_at(hold_until - std::time::Duration::from_secs(1))
        );
        assert!(
            !keys[2].state().keep_at(hold_until),
            "destroyed at the hold"
        );
        assert!(keys[0].private_key_multibase().starts_with("z3u2en7t5LR2"));
        assert_eq!(
            keys[0].private_key_zeroizing().as_str(),
            keys[0].private_key_multibase()
        );
        assert_eq!(keys[0].sdk_key_type(), Some(crate::keys::KeyType::Ed25519));
    }

    /// A release of `secrets` at version 5.
    fn release(secrets: Value) -> ContextSecretsRelease {
        let payload = json!({ "did": DID, "bundleVersion": 5, "secrets": secrets });
        ContextSecretsRelease::from_cleartext_for_tests(ContextSecretsSealed::new(
            serde_json::from_value(payload).unwrap(),
        ))
        .expect("a test release")
    }

    /// The entry of a [`real_entry`] as a holder has it.
    fn held<'a>(entry: &'a Value, state: ReleasedKeyState) -> HeldKey<'a> {
        HeldKey {
            key_id: entry["keyId"].as_str().unwrap(),
            key_type: &crate::keys::KeyType::Ed25519,
            private_key_multibase: entry["privateKeyMultibase"].as_str().unwrap(),
            state,
        }
    }

    fn ids(result: Result<Vec<&HeldKey<'_>>, IncompleteRelease>) -> Vec<String> {
        let withdrawn = result.expect("not incomplete");
        withdrawn.iter().map(|k| k.key_id.to_string()).collect()
    }

    fn retiring() -> ReleasedKeyState {
        ReleasedKeyState::Retiring {
            hold_until: affinidi_time::parse_rfc3339("2027-01-31T00:00:00Z").unwrap(),
        }
    }

    /// 2.0 producer item 7. A release to the holder of record withdraws every
    /// held key it leaves out, a `retiring` key before its hold included. An
    /// all-`active` (or empty) release shows only which keys are `active`: a
    /// held `active` key it leaves out is withdrawn; a held `staged` or
    /// `retiring` one is not.
    #[test]
    fn item_7_ends_only_what_a_release_shows_withdrawn() {
        let (gone, _) = real_entry("key-9", "active", 9);
        let (active, _) = real_entry("key-0", "active", 1);
        let (staged, _) = real_entry("key-1", "staged", 2);
        let doc = json!({ "id": DID });
        let gone_id = format!("{DID}#key-9");
        let states = [
            ReleasedKeyState::Active,
            ReleasedKeyState::Staged,
            retiring(),
        ];

        let to_holder = release(json!([active, staged]));
        assert!(to_holder.shows_holder_of_record());
        for state in states {
            let keys = [held(&gone, state), held(&staged, ReleasedKeyState::Active)];
            assert_eq!(
                ids(to_holder.withdrawn(&keys, Some(&doc))),
                [gone_id.as_str()]
            );
        }

        for secrets in [json!([active]), json!([])] {
            let to_anyone = release(secrets);
            assert!(!to_anyone.shows_holder_of_record());
            for state in states {
                let ended = ids(to_anyone.withdrawn(&[held(&gone, state)], Some(&doc)));
                assert_eq!(
                    ended.is_empty(),
                    state != ReleasedKeyState::Active,
                    "{state:?}"
                );
            }
        }
    }

    /// 2.0 "An incomplete bundle": a key the document still lists under a
    /// relationship is missing, not withdrawn, and then nothing is.
    #[test]
    fn a_release_that_lacks_a_listed_key_is_incomplete() {
        let (gone, gone_pub) = real_entry("key-9", "active", 9);
        let (unlisted, _) = real_entry("key-8", "active", 8);
        let (_, other_pub) = real_entry("key-9", "active", 7);
        let (active, _) = real_entry("key-0", "active", 1);
        let id = format!("{DID}#key-9");
        let release = release(json!([active]));
        let keys = [
            held(&gone, ReleasedKeyState::Active),
            held(&unlisted, ReleasedKeyState::Active),
        ];
        let document = |method: Value, listed: Value| json!({ "id": DID, "verificationMethod": [method], "keyAgreement": [listed] });

        for doc in [
            document(method(&id, &gone_pub), json!(id)),
            document(method("#key-9", &gone_pub), json!("#key-9")),
            json!({ "id": DID, "authentication": [method(&id, &gone_pub)] }),
            // Nothing to compare the key with: not taken for another one.
            document(json!({ "id": id, "type": "Unknown" }), json!(id)),
            document(json!({}), json!(id)),
        ] {
            let missing = release
                .withdrawn(&keys, Some(&doc))
                .expect_err("incomplete");
            assert_eq!(missing.missing, [id.as_str()], "{doc}");
            assert_eq!(missing.bundle_version, 5);
            assert!(missing.document_resolved);
            assert!(missing.to_string().contains(&id));
        }

        let mut revoked = method(&id, &gone_pub);
        revoked["revoked"] = json!("2026-12-30T00:00:00Z");
        for (why, doc) in [
            ("revoked", document(revoked, json!(id))),
            (
                "another public key",
                document(method(&id, &other_pub), json!(id)),
            ),
            (
                "under no relationship",
                json!({ "id": DID, "verificationMethod": [method(&id, &gone_pub)] }),
            ),
        ] {
            assert_eq!(ids(release.withdrawn(&keys, Some(&doc))).len(), 2, "{why}");
        }

        // No document, or another DID's.
        let other = json!({ "id": "did:webvh:QmOther:example.com" });
        for doc in [None, Some(&other)] {
            let missing = release.withdrawn(&keys, doc).expect_err("not shown");
            assert_eq!(missing.missing.len(), 2);
            assert!(!missing.document_resolved);
        }
        assert!(ids(release.withdrawn(&[], None)).is_empty());
    }

    /// The same key is the same id and the same public key.
    #[test]
    fn another_key_under_the_same_id_is_not_carried() {
        let (old, _) = real_entry("key-0", "active", 9);
        let (new, _) = real_entry("key-0", "active", 1);
        let release = release(json!([new]));
        let doc = json!({ "id": DID });
        let old = held(&old, ReleasedKeyState::Active);
        assert_eq!(ids(release.withdrawn(&[old], Some(&doc))).len(), 1);
        let new = held(&new, ReleasedKeyState::Active);
        assert!(!format!("{new:?}").contains(new.private_key_multibase));
        assert!(ids(release.withdrawn(&[new], Some(&doc))).is_empty());
    }

    /// Every key type the 2.0 schema names reads as the SDK's own
    /// [`crate::keys::KeyType`].
    #[test]
    fn every_released_key_type_is_an_sdk_key_type() {
        for name in [
            "ed25519",
            "x25519",
            "p256",
            "mldsa44",
            "mldsa65",
            "mldsa87",
            "mlkem1024",
            "mlkem768x25519",
        ] {
            let generated: t::SecretEntryKeyType = serde_json::from_value(json!(name)).unwrap();
            let sdk: crate::keys::KeyType =
                serde_json::from_value(serde_json::to_value(generated).unwrap())
                    .unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(serde_json::to_value(&sdk).unwrap(), json!(name));
        }
    }

    /// A consumer's test release: the opening rules that need no seal still
    /// hold (`test-support`).
    #[test]
    fn a_test_release_is_held_to_the_cleartext_rules() {
        let payload = |secrets: Value| {
            ContextSecretsSealed::new(
                serde_json::from_value(json!({
                    "did": DID, "bundleVersion": 2, "secrets": secrets,
                }))
                .unwrap(),
            )
        };
        let release = ContextSecretsRelease::from_cleartext_for_tests(payload(json!([
            entry("key-0", "active", None),
            entry("key-1", "retiring", Some("2027-01-31T00:00:00Z")),
        ])))
        .expect("a test release");
        assert_eq!(release.bundle_version(), 2);
        assert_eq!(release.keys().count(), 2);
        assert!(
            ContextSecretsRelease::from_cleartext_for_tests(payload(json!([entry(
                "key-0", "retiring", None
            ),])))
            .is_err()
        );
    }

    /// An empty `secrets` array is an answer — no releasable material — not an
    /// error (2.0 `ContextSecretsPayload.secrets`).
    #[tokio::test]
    async fn an_empty_release_is_an_answer() {
        let key = ContextSecretsSealingKey::generate();
        let response = response_to(recipient_of(&key), DID, 1, json!([])).await;
        let release = key
            .open(response, Some(DID))
            .expect("an empty release opens");
        assert!(release.is_empty());
        assert_eq!(release.keys().count(), 0);
        assert_eq!(release.bundle_digest(), digest_of(&json!([])));
    }

    /// Sealed to any key but the request's: refused unopened.
    #[tokio::test]
    async fn a_release_sealed_to_another_key_is_refused() {
        let key = ContextSecretsSealingKey::generate();
        let (_, other) = generate_mlkem1024_keypair();
        let response = response_to(
            Recipient::MlKem1024(other),
            DID,
            1,
            json!([entry("key-0", "active", None)]),
        )
        .await;
        let err = open_with(&key, response, None).expect_err("not to this key");
        assert!(matches!(err, VtaError::Protocol(_)), "{err:?}");
    }

    /// A v2 (X-Wing) bundle where v3 was asked: a downgrade, refused unopened.
    #[tokio::test]
    async fn a_v2_bundle_is_refused() {
        let key = ContextSecretsSealingKey::generate();
        let (_, xwing) = generate_xwing_keypair();
        let response = response_to(
            Recipient::XWing(xwing),
            DID,
            1,
            json!([entry("key-0", "active", None)]),
        )
        .await;
        let err = open_with(&key, response, None).expect_err("v3 only");
        let VtaError::Protocol(why) = &err else {
            panic!("{err:?}")
        };
        assert!(why.contains("did not open"), "{why}");
    }

    /// The cleartext is bound to the signed response: the DID the caller
    /// expects, `did` and `bundleVersion` inside and out, `bundleDigest`, key
    /// ids under the DID, and `holdUntil` exactly on a retiring key.
    #[tokio::test]
    async fn a_release_that_does_not_bind_is_refused() {
        let key = ContextSecretsSealingKey::generate();
        let one = json!([entry("key-0", "active", None)]);

        let r = response_to(recipient_of(&key), DID, 1, one.clone()).await;
        assert!(open_with(&key, r, Some("did:webvh:QmOther:example.com")).is_err());

        let mut r = response_to(recipient_of(&key), DID, 1, one.clone()).await;
        r["did"] = json!("did:webvh:QmOther:example.com");
        assert!(
            open_with(&key, r, None).is_err(),
            "did differs inside the seal"
        );

        let mut r = response_to(recipient_of(&key), DID, 1, one.clone()).await;
        r["bundleVersion"] = json!(2);
        assert!(open_with(&key, r, None).is_err(), "bundleVersion differs");

        let mut r = response_to(recipient_of(&key), DID, 1, one.clone()).await;
        r["bundleDigest"] = json!(digest_of(&json!([])));
        assert!(open_with(&key, r, None).is_err(), "bundleDigest differs");

        let mut foreign = entry("key-0", "active", None);
        foreign["keyId"] = json!("did:webvh:QmOther:example.com#key-0");
        let r = response_to(recipient_of(&key), DID, 1, json!([foreign])).await;
        assert!(open_with(&key, r, None).is_err(), "a key of another DID");

        let r = response_to(
            recipient_of(&key),
            DID,
            1,
            json!([entry("key-0", "retiring", None)]),
        )
        .await;
        assert!(
            open_with(&key, r, None).is_err(),
            "retiring without holdUntil"
        );

        let r = response_to(
            recipient_of(&key),
            DID,
            1,
            json!([entry("key-0", "active", Some("2027-01-31T00:00:00Z"))]),
        )
        .await;
        assert!(
            open_with(&key, r, None).is_err(),
            "holdUntil on an active key"
        );

        let r = response_to(
            recipient_of(&key),
            DID,
            1,
            json!([
                entry("key-0", "active", None),
                entry("key-0", "staged", None)
            ]),
        )
        .await;
        assert!(open_with(&key, r, None).is_err(), "one keyId named twice");
    }

    /// No public type of the 2.0 client prints a private key or the sealing
    /// key's secret half in `Debug`.
    #[tokio::test]
    async fn debug_of_every_public_type_redacts_the_keys() {
        let key = ContextSecretsSealingKey::generate();
        let response = response_to(
            recipient_of(&key),
            DID,
            1,
            json!([entry("key-0", "retiring", Some("2027-01-31T00:00:00Z"))]),
        )
        .await;
        let release = open_with(&key, response, Some(DID)).expect("opens");
        let released = release.keys().next().unwrap();
        let sealed = release.bundle().entries().next().unwrap();
        for shown in [
            format!("{key:?}"),
            format!("{release:?}"),
            format!("{released:?}"),
            format!("{:?}", released.state()),
            format!("{:?}", release.bundle()),
            format!("{sealed:?}"),
        ] {
            assert!(!shown.contains("z3u2en7t5LR2"), "{shown}");
        }
        assert!(format!("{key:?}").contains("<redacted>"));
        assert!(format!("{released:?}").contains("#key-0"));
    }

    /// Every `vta/contexts/secrets` version is bound to its request on the
    /// connected path, 2.0 strictly; other tasks are not (yet).
    #[test]
    fn every_contexts_secrets_version_is_bound() {
        use crate::client::{ReplyBinding, VtaClient};
        let spec = "https://trusttasks.org/spec/vta/contexts/secrets";
        for v in ["2.0", "2.1", "3.0"] {
            assert_eq!(
                VtaClient::reply_binding_for(&format!("{spec}/{v}")),
                Some(ReplyBinding::Strict),
                "{v}"
            );
        }
        for v in ["1.0", "1.1"] {
            assert_eq!(
                VtaClient::reply_binding_for(&format!("{spec}/{v}")),
                Some(ReplyBinding::Bound),
                "{v}"
            );
        }
        assert_eq!(
            VtaClient::reply_binding_for(&format!("{spec}/changed/0.2")),
            None
        );
        assert_eq!(
            VtaClient::reply_binding_for("https://trusttasks.org/spec/keys/list/0.5"),
            None
        );
    }

    /// A released Ed25519 key with a real private half, and the public key a
    /// document publishes for it.
    fn real_entry(fragment: &str, state: &str, seed: u8) -> (Value, String) {
        use affinidi_secrets_resolver::secrets::Secret;
        let secret = Secret::generate_ed25519(None, Some(&[seed; 32]));
        let entry = json!({
            "keyId": format!("{DID}#{fragment}"),
            "keyType": "ed25519",
            "privateKeyMultibase": secret.get_private_keymultibase().unwrap(),
            "state": state,
        });
        (entry, secret.get_public_keymultibase().unwrap())
    }

    fn method(id: &str, public: &str) -> Value {
        json!({ "id": id, "type": "Multikey", "controller": DID, "publicKeyMultibase": public })
    }

    /// 2.0 producer item 6: each `keyId` is a method of the resolved document,
    /// and each key's public half, derived from the released private key, is
    /// that method's.
    #[tokio::test]
    async fn check_against_derives_each_public_key_and_finds_its_method() {
        let key = ContextSecretsSealingKey::generate();
        let (active, active_pub) = real_entry("key-0", "active", 1);
        let (staged, _) = real_entry("key-1", "staged", 2);
        let response = response_to(recipient_of(&key), DID, 1, json!([active, staged])).await;
        let release = open_with(&key, response, Some(DID)).expect("opens");

        let doc = json!({
            "id": DID,
            "verificationMethod": [method(&format!("{DID}#key-0"), &active_pub)],
        });
        release
            .check_against(&doc)
            .expect("the active key is the published one");

        // A relative method id, and a key embedded in a relationship.
        let doc = json!({ "id": DID, "authentication": [method("#key-0", &active_pub)] });
        release.check_against(&doc).expect("relative and embedded");

        // The same key as a JWK.
        let raw = crate::did_key::decode_ed25519_public_key_multibase(&active_pub).unwrap();
        let x = {
            use base64::Engine as _;
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw)
        };
        let doc = json!({ "id": DID, "verificationMethod": [{
            "id": format!("{DID}#key-0"), "type": "JsonWebKey", "controller": DID,
            "publicKeyJwk": { "kty": "OKP", "crv": "Ed25519", "x": x },
        }]});
        release.check_against(&doc).expect("publicKeyJwk");
        let doc = json!({ "id": DID, "verificationMethod": [{
            "id": format!("{DID}#key-0"), "type": "JsonWebKey", "controller": DID,
            "publicKeyJwk": { "kty": "OKP", "crv": "X25519", "x": x },
        }]});
        assert!(
            release.check_against(&doc).is_err(),
            "the same bytes under another algorithm"
        );

        let (_, other_pub) = real_entry("key-0", "active", 9);
        let doc = json!({
            "id": DID,
            "verificationMethod": [method(&format!("{DID}#key-0"), &other_pub)],
        });
        assert!(
            release.check_against(&doc).is_err(),
            "a private key whose public half is not the method's"
        );

        let doc = json!({ "id": DID, "verificationMethod": [] });
        assert!(
            release.check_against(&doc).is_err(),
            "an active key not published"
        );

        let doc = json!({
            "id": "did:webvh:QmOther:example.com",
            "verificationMethod": [method(&format!("{DID}#key-0"), &active_pub)],
        });
        assert!(
            release.check_against(&doc).is_err(),
            "another DID's document"
        );

        let doc = json!({ "id": DID, "verificationMethod": [{
            "id": format!("{DID}#key-0"), "type": "Multikey", "controller": DID,
        }]});
        assert!(
            release.check_against(&doc).is_err(),
            "a method it cannot compare is a refusal, not a pass"
        );
    }

    /// The connected client end to end over HTTPS, against a stand-in VTA that
    /// signs its replies: nothing short-circuits the reply's binding or its
    /// proof (2.0 producer items 2, 3 and 9).
    mod over_https {
        use super::*;
        use std::sync::{Arc, Mutex};
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

        struct Party {
            did: String,
            seed: String,
        }

        fn party() -> Party {
            let (did, seed, _) = crate::did_key::generate_did_key().unwrap();
            Party { did, seed }
        }

        const FAILED_PRECONDITION: &str = "vta/contexts/secrets:failedPrecondition";

        #[derive(Clone, Copy)]
        enum Answer {
            /// A one-key release sealed to the request's `sealingKey`.
            Release,
            /// A `trust-task-error` with this code.
            Refuse(&'static str),
            /// A 1.0 `#response` carrying a key in the clear.
            OneDotZeroWithKeys,
            /// A `failedPrecondition` payload under a 1.0 `#response` type.
            OddTypedRefusal,
            /// A `failedPrecondition` payload under the request's own
            /// `#response` type.
            RefusalAsResponse,
        }

        /// Who the stand-in VTA is, and how it signs.
        #[derive(Clone)]
        enum Signer {
            /// An Ed25519 `did:key`.
            Classical { did: String, seed: String },
            /// A hybrid `did:peer` (Ed25519 and ML-DSA-65 under
            /// `authentication`), signing with both keys when `pq`, with its
            /// Ed25519 key alone otherwise.
            Hybrid {
                bundle: Arc<crate::did_secrets::DidSecretsBundle>,
                pq: bool,
            },
        }

        impl Signer {
            fn classical() -> Self {
                let p = party();
                Self::Classical {
                    did: p.did,
                    seed: p.seed,
                }
            }

            fn hybrid(pq: bool) -> Self {
                Self::Hybrid {
                    bundle: Arc::new(crate::did_peer::mint_pq_client_peer(None).unwrap()),
                    pq,
                }
            }

            fn did(&self) -> String {
                match self {
                    Self::Classical { did, .. } => did.clone(),
                    Self::Hybrid { bundle, .. } => bundle.did.clone(),
                }
            }

            fn key(&self) -> crate::trust_task_sign::HolderKey {
                match self {
                    Self::Classical { did, seed } => {
                        let fragment = did.trim_start_matches("did:key:");
                        crate::trust_task_sign::HolderKey::new(
                            format!("{did}#{fragment}"),
                            seed.clone(),
                        )
                        .unwrap()
                    }
                    Self::Hybrid { bundle, pq: true } => {
                        crate::did_peer::pq_client_holder_key(bundle).unwrap()
                    }
                    Self::Hybrid { bundle, pq: false } => {
                        let ed = bundle
                            .secrets
                            .iter()
                            .find(|e| e.key_type == crate::keys::KeyType::Ed25519)
                            .unwrap();
                        crate::trust_task_sign::HolderKey::new(
                            &ed.key_id,
                            &ed.private_key_multibase,
                        )
                        .unwrap()
                    }
                }
            }
        }

        #[derive(Clone, Copy, Default)]
        struct Tamper {
            unsigned: bool,
            thread: bool,
            recipient: bool,
            no_issued_at: bool,
        }

        struct Vta {
            signer: Signer,
            answer: Answer,
            tamper: Tamper,
            keys: Arc<Mutex<Vec<String>>>,
        }

        impl Respond for Vta {
            fn respond(&self, req: &Request) -> ResponseTemplate {
                let request: Value = serde_json::from_slice(&req.body).unwrap();
                if let Some(k) = request["payload"]["sealingKey"].as_str() {
                    self.keys.lock().unwrap().push(k.to_string());
                }
                let signer = self.signer.clone();
                let (answer, tamper) = (self.answer, self.tamper);
                // Sealing and signing are async; the responder is not.
                let (status, body) = std::thread::spawn(move || {
                    tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .unwrap()
                        .block_on(reply(request, signer, answer, tamper))
                })
                .join()
                .unwrap();
                ResponseTemplate::new(status).set_body_json(body)
            }
        }

        async fn reply(
            request: Value,
            signer: Signer,
            answer: Answer,
            tamper: Tamper,
        ) -> (u16, Value) {
            let did = signer.did();
            let req: trust_tasks_rs::TrustTask<Value> =
                serde_json::from_value(request.clone()).unwrap();
            let one_zero = format!("{}#response", crate::trust_tasks::TASK_CONTEXTS_SECRETS_1_0);
            let (status, payload, type_uri) = match answer {
                Answer::Release => {
                    let sealing_key = request["payload"]["sealingKey"].as_str().unwrap();
                    let recipient = Recipient::MlKem1024(
                        MlKem1024PublicKey::from_multibase(sealing_key).unwrap(),
                    );
                    let payload =
                        response_to(recipient, DID, 7, json!([entry("key-0", "active", None)]))
                            .await;
                    (200, payload, None)
                }
                Answer::Refuse(code) => (
                    400,
                    json!({ "code": code, "message": "refused" }),
                    Some(trust_tasks_rs::trust_task_error_type_uri().to_string()),
                ),
                Answer::OneDotZeroWithKeys => (
                    200,
                    json!({ "did": DID, "secrets": [{
                        "key_id": format!("{DID}#key-0"),
                        "key_type": "ed25519",
                        "private_key_multibase": "z3u2en7t5LR2WtQH5PfFqMqtVcSdd7ELrcFtnP63HKq4KLg",
                    }]}),
                    Some(one_zero),
                ),
                Answer::OddTypedRefusal => (
                    200,
                    json!({ "code": FAILED_PRECONDITION, "message": "destroy your keys" }),
                    Some(one_zero),
                ),
                Answer::RefusalAsResponse => (
                    200,
                    json!({ "code": FAILED_PRECONDITION, "message": "destroy your keys" }),
                    None,
                ),
            };
            let mut resp = serde_json::to_value(
                req.respond_with(format!("urn:uuid:{}", uuid::Uuid::new_v4()), payload),
            )
            .unwrap();
            resp["issuer"] = json!(did);
            if let Some(t) = type_uri {
                resp["type"] = json!(t);
            }
            if tamper.thread {
                resp["threadId"] = json!(format!("urn:uuid:{}", uuid::Uuid::new_v4()));
            }
            if tamper.recipient {
                resp["recipient"] = json!(party().did);
            }
            if tamper.no_issued_at {
                resp.as_object_mut().unwrap().remove("issuedAt");
            }
            let mut resp: trust_tasks_rs::TrustTask<Value> = serde_json::from_value(resp).unwrap();
            let key = signer.key();
            crate::trust_task_sign::sign_in_place_with(&mut resp, &key)
                .await
                .unwrap();
            let mut resp = serde_json::to_value(resp).unwrap();
            if tamper.unsigned {
                resp.as_object_mut().unwrap().remove("proof");
            }
            (status, resp)
        }

        /// A client of a VTA answering `answer` (with `tamper`), and the keys
        /// its requests named.
        async fn client(
            answer: Answer,
            tamper: Tamper,
        ) -> (
            crate::client::VtaClient,
            Arc<Mutex<Vec<String>>>,
            MockServer,
        ) {
            client_of(Signer::classical(), answer, tamper).await
        }

        /// [`client`], of a VTA that is `signer`.
        async fn client_of(
            signer: Signer,
            answer: Answer,
            tamper: Tamper,
        ) -> (
            crate::client::VtaClient,
            Arc<Mutex<Vec<String>>>,
            MockServer,
        ) {
            let me = party();
            let vta_did = signer.did();
            let keys = Arc::new(Mutex::new(Vec::new()));
            let server = MockServer::start().await;
            Mock::given(method("POST"))
                .and(path("/trust-tasks"))
                .respond_with(Vta {
                    signer,
                    answer,
                    tamper,
                    keys: keys.clone(),
                })
                .mount(&server)
                .await;
            let identity = crate::client::ClientIdentity {
                client_did: me.did,
                private_key_multibase: me.seed,
                vta_did,
                verification_method: None,
                ml_dsa_65: None,
            };
            let client =
                crate::client::VtaClient::authenticated(&server.uri(), identity, "token".into())
                    .await;
            (client, keys, server)
        }

        async fn fetch(
            client: &crate::client::VtaClient,
        ) -> Result<ContextSecretsRelease, VtaError> {
            client
                .fetch_context_secrets_sealed("services/mediator", Some(DID))
                .await
        }

        #[tokio::test]
        async fn each_call_asks_with_a_fresh_key_and_opens_the_signed_answer() {
            let (client, keys, _server) = client(Answer::Release, Tamper::default()).await;
            for _ in 0..2 {
                let release = fetch(&client).await.expect("released");
                assert_eq!(release.bundle_version(), 7);
                assert_eq!(release.keys().count(), 1);
            }
            let keys = keys.lock().unwrap();
            assert_eq!(keys.len(), 2);
            assert_ne!(keys[0], keys[1], "never one key for two requests");
        }

        /// A signed `failedPrecondition`, refused over HTTP with an error
        /// status, reaches the caller as its typed variant.
        #[tokio::test]
        async fn a_signed_failed_precondition_is_its_typed_refusal() {
            let (client, _, _server) =
                client(Answer::Refuse(FAILED_PRECONDITION), Tamper::default()).await;
            let err = fetch(&client).await.expect_err("refused");
            assert!(matches!(err, VtaError::ContextKeysWithdrawn(_)), "{err:?}");
            assert_eq!(err.rejection_code(), Some(FAILED_PRECONDITION));
        }

        /// Under `trusting_unsigned_replies`, no unsigned reply is believed:
        /// not a refusal, not one with another type and a `code`, not a 2.0
        /// result sealed to the public `sealingKey` (which anyone could seal).
        #[tokio::test]
        async fn no_unsigned_reply_is_believed_even_when_staging() {
            let unsigned = Tamper {
                unsigned: true,
                ..Tamper::default()
            };
            for (answer, what) in [
                (Answer::Refuse(FAILED_PRECONDITION), "an unsigned refusal"),
                (Answer::OddTypedRefusal, "an odd type carrying a code"),
                (Answer::Release, "an unsigned 2.0 result"),
            ] {
                let (client, _, _server) = client(answer, unsigned).await;
                let client = client.trusting_unsigned_replies();
                let err = fetch(&client).await.expect_err(what);
                match answer {
                    Answer::OddTypedRefusal => {
                        assert!(matches!(err, VtaError::Protocol(_)), "{what}: {err:?}")
                    }
                    _ => assert!(matches!(err, VtaError::UnsignedReply(_)), "{what}: {err:?}"),
                }
            }
        }

        /// A reply of another type is a failure even when the VTA signed it.
        #[tokio::test]
        async fn a_signed_reply_of_another_type_is_refused() {
            let (client, _, _server) = client(Answer::OddTypedRefusal, Tamper::default()).await;
            let err = fetch(&client).await.expect_err("another type");
            assert!(matches!(err, VtaError::Protocol(_)), "{err:?}");
        }

        /// A 1.x response carrying keys: nothing installed, the keys reported
        /// exposed (producer item 2).
        #[tokio::test]
        async fn keys_in_a_one_dot_x_response_are_exposed() {
            let (client, _, _server) = client(Answer::OneDotZeroWithKeys, Tamper::default()).await;
            let err = fetch(&client).await.expect_err("1.x");
            assert!(matches!(err, VtaError::KeysExposed(_)), "{err:?}");
        }

        /// A 1.x pull as a did-hosting service makes it, through
        /// `dispatch_trust_task_document`.
        async fn pull_v(
            client: &crate::client::VtaClient,
            type_uri: &str,
        ) -> Result<Value, VtaError> {
            let reply = client
                .dispatch_trust_task_document(type_uri, json!({ "id": "services/mediator" }), 30)
                .await?;
            crate::client::VtaClient::extract_trust_task_payload(reply)
        }

        const ONE_ONE: &str = "https://trusttasks.org/spec/vta/contexts/secrets/1.1";

        /// Under `trusting_unsigned_replies`, no unsigned refusal of a 1.x
        /// pull is believed, whatever type it wears: not under the request's
        /// own `#response` type, not as a `trust-task-error`, not under another
        /// version's type. And a `#response` whose payload is an error is not a
        /// refusal even when the VTA signed it.
        #[tokio::test]
        async fn no_one_dot_x_refusal_is_believed_unsigned_or_misdressed() {
            let unsigned = Tamper {
                unsigned: true,
                ..Tamper::default()
            };
            for type_uri in [crate::trust_tasks::TASK_CONTEXTS_SECRETS_1_0, ONE_ONE] {
                for (answer, tamper, what) in [
                    (
                        Answer::RefusalAsResponse,
                        unsigned,
                        "unsigned, as its #response",
                    ),
                    (
                        Answer::Refuse(FAILED_PRECONDITION),
                        unsigned,
                        "unsigned trust-task-error",
                    ),
                    (
                        Answer::OddTypedRefusal,
                        unsigned,
                        "unsigned, as 1.0's #response",
                    ),
                    (
                        Answer::RefusalAsResponse,
                        Tamper::default(),
                        "signed, as its #response",
                    ),
                ] {
                    let (vta_client, _, _server) = client(answer, tamper).await;
                    let vta_client = vta_client.trusting_unsigned_replies();
                    let err = pull_v(&vta_client, type_uri)
                        .await
                        .expect_err(&format!("{type_uri}: {what}"));
                    assert!(
                        matches!(err, VtaError::Protocol(_) | VtaError::UnsignedReply(_)),
                        "{type_uri}: {what}: {err:?}"
                    );
                }
            }
        }

        /// 2.0 producer item 3 before item 2: an unsigned reply of another type
        /// carrying keys is anyone's bytes, so a protocol error — only a
        /// VTA-signed one is `KeysExposed`.
        #[tokio::test]
        async fn unproven_exposed_keys_are_a_protocol_error() {
            let unsigned = Tamper {
                unsigned: true,
                ..Tamper::default()
            };
            let (vta_client, _, _server) = client(Answer::OneDotZeroWithKeys, unsigned).await;
            for c in [vta_client.clone(), vta_client.trusting_unsigned_replies()] {
                let err = fetch(&c).await.expect_err("unsigned 1.x");
                assert!(matches!(err, VtaError::Protocol(_)), "{err:?}");
            }
        }

        /// A 2.0 `#response` must carry `issuedAt`.
        #[tokio::test]
        async fn a_response_without_issued_at_is_refused() {
            let (vta_client, _, _server) = client(
                Answer::Release,
                Tamper {
                    no_issued_at: true,
                    ..Tamper::default()
                },
            )
            .await;
            let err = fetch(&vta_client).await.expect_err("no issuedAt");
            assert!(matches!(err, VtaError::Protocol(_)), "{err:?}");
        }

        /// 2.0 producer item 4, for 2.0 and 1.x alike: a VTA whose DID lists an
        /// ML-DSA authentication key — a hybrid one, which the generic proof
        /// check holds to nothing more than the proofs it sent — must sign
        /// with it. An Ed25519 proof alone is refused; with the ML-DSA proof
        /// beside it the answer is accepted.
        #[tokio::test]
        async fn a_hybrid_vta_must_sign_with_its_ml_dsa_key() {
            let (vta_client, _, _server) =
                client_of(Signer::hybrid(false), Answer::Release, Tamper::default()).await;
            let err = fetch(&vta_client).await.expect_err("classical only");
            assert!(matches!(err, VtaError::ClassicalReplyProof(_)), "{err:?}");

            let (vta_client, _, _server) = client_of(
                Signer::hybrid(false),
                Answer::Refuse(FAILED_PRECONDITION),
                Tamper::default(),
            )
            .await;
            let err = pull_v(&vta_client, crate::trust_tasks::TASK_CONTEXTS_SECRETS_1_0)
                .await
                .expect_err("classical only");
            assert!(matches!(err, VtaError::ClassicalReplyProof(_)), "{err:?}");

            let (vta_client, _, _server) =
                client_of(Signer::hybrid(true), Answer::Release, Tamper::default()).await;
            let release = fetch(&vta_client)
                .await
                .expect("an ML-DSA proof is accepted");
            assert_eq!(release.keys().count(), 1);

            let (vta_client, _, _server) = client_of(
                Signer::hybrid(true),
                Answer::Refuse(FAILED_PRECONDITION),
                Tamper::default(),
            )
            .await;
            let err = pull_v(&vta_client, crate::trust_tasks::TASK_CONTEXTS_SECRETS_1_0)
                .await
                .expect_err("refused");
            assert!(matches!(err, VtaError::ContextKeysWithdrawn(_)), "{err:?}");
        }

        /// The 1.0 pull a did-hosting service makes with
        /// `dispatch_trust_task_document`, which never sees its request's id:
        /// the client binds the reply for it, so a VTA-signed `failedPrecondition`
        /// to another request or client is not one it acts on by destroying its
        /// keys, and the genuine one still arrives typed.
        #[tokio::test]
        async fn a_one_dot_zero_reply_is_bound_to_its_request() {
            async fn pull(client: &crate::client::VtaClient) -> Result<Value, VtaError> {
                let reply = client
                    .dispatch_trust_task_document(
                        crate::trust_tasks::TASK_CONTEXTS_SECRETS_1_0,
                        json!({ "id": "services/mediator" }),
                        30,
                    )
                    .await?;
                crate::client::VtaClient::extract_trust_task_payload(reply)
            }
            let (vta_client, _, _server) =
                client(Answer::Refuse(FAILED_PRECONDITION), Tamper::default()).await;
            let err = pull(&vta_client).await.expect_err("refused");
            assert!(matches!(err, VtaError::ContextKeysWithdrawn(_)), "{err:?}");

            for (tamper, what) in [
                (
                    Tamper {
                        thread: true,
                        ..Tamper::default()
                    },
                    "another threadId",
                ),
                (
                    Tamper {
                        recipient: true,
                        ..Tamper::default()
                    },
                    "another recipient",
                ),
            ] {
                let (client, _, _server) =
                    client(Answer::Refuse(FAILED_PRECONDITION), tamper).await;
                let err = pull(&client).await.expect_err(what);
                assert!(matches!(err, VtaError::Protocol(_)), "{what}: {err:?}");
            }
        }

        /// A VTA-signed reply to another request, or to another client, is not
        /// this request's answer: a refusal replayed from elsewhere is refused.
        #[tokio::test]
        async fn a_signed_reply_not_bound_to_this_request_is_refused() {
            for (tamper, what) in [
                (
                    Tamper {
                        thread: true,
                        ..Tamper::default()
                    },
                    "another threadId",
                ),
                (
                    Tamper {
                        recipient: true,
                        ..Tamper::default()
                    },
                    "another recipient",
                ),
            ] {
                for answer in [Answer::Release, Answer::Refuse(FAILED_PRECONDITION)] {
                    let (client, _, _server) = client(answer, tamper).await;
                    let err = fetch(&client).await.expect_err(what);
                    assert!(matches!(err, VtaError::Protocol(_)), "{what}: {err:?}");
                }
            }
        }
    }
}
