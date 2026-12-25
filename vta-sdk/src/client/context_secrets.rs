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
//! carried it (the assertion inside is `PinnedOnly`). Both callers verify that
//! proof as the VTA's before opening, and refuse an unsigned 2.0 result even
//! under `trusting_unsigned_replies` — as they refuse any unsigned
//! `vta/contexts/secrets:*` refusal, so a forged `failedPrecondition` never
//! becomes [`VtaError::ContextKeysWithdrawn`].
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
    /// carried this key. See [`open_context_secrets_response`].
    pub(crate) fn open(
        &self,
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
    /// The verification method the key backs (`{did}#…`). Check it is one of
    /// the DID's current document before installing the key: the SDK does not
    /// resolve the DID.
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

    /// The private key, multibase as sealed: copy it only into key storage.
    pub fn private_key_multibase(&self) -> &'a str {
        self.secret.private_key_multibase()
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
/// every check of the specification's producer rules already passed.
///
/// An empty release ([`Self::is_empty`]) is an answer, not a failure: the VTA
/// holds no releasable key for the DID — a context not provisioned yet. It is
/// distinct from [`VtaError::ContextKeysWithdrawn`]
/// (`failedPrecondition`), which tells the holder to stop operating as the DID
/// and destroy its keys.
///
/// **Before installing any key, check its `keyId` is a verification method of
/// the DID's current document** (2.0 producer rules). The SDK checks only that
/// each `keyId` is a DID URL under the DID; it does not resolve the DID.
#[derive(Debug)]
#[non_exhaustive]
pub struct ContextSecretsRelease {
    bundle_digest: String,
    states: Vec<ReleasedKeyState>,
    secrets: ContextSecretsSealed,
}

impl ContextSecretsRelease {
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

    /// The released keys, in the order sealed, each with its state.
    pub fn keys(&self) -> impl Iterator<Item = ReleasedKey<'_>> {
        self.secrets
            .entries()
            .zip(self.states.iter().copied())
            .map(|(secret, state)| ReleasedKey { secret, state })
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
        let release = key.open(response, Some(DID)).expect("opens");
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
        let err = key.open(response, None).expect_err("not to this key");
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
        let err = key.open(response, None).expect_err("v3 only");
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
        assert!(key.open(r, Some("did:webvh:QmOther:example.com")).is_err());

        let mut r = response_to(recipient_of(&key), DID, 1, one.clone()).await;
        r["did"] = json!("did:webvh:QmOther:example.com");
        assert!(key.open(r, None).is_err(), "did differs inside the seal");

        let mut r = response_to(recipient_of(&key), DID, 1, one.clone()).await;
        r["bundleVersion"] = json!(2);
        assert!(key.open(r, None).is_err(), "bundleVersion differs");

        let mut r = response_to(recipient_of(&key), DID, 1, one.clone()).await;
        r["bundleDigest"] = json!(digest_of(&json!([])));
        assert!(key.open(r, None).is_err(), "bundleDigest differs");

        let mut foreign = entry("key-0", "active", None);
        foreign["keyId"] = json!("did:webvh:QmOther:example.com#key-0");
        let r = response_to(recipient_of(&key), DID, 1, json!([foreign])).await;
        assert!(key.open(r, None).is_err(), "a key of another DID");

        let r = response_to(
            recipient_of(&key),
            DID,
            1,
            json!([entry("key-0", "retiring", None)]),
        )
        .await;
        assert!(key.open(r, None).is_err(), "retiring without holdUntil");

        let r = response_to(
            recipient_of(&key),
            DID,
            1,
            json!([entry("key-0", "active", Some("2027-01-31T00:00:00Z"))]),
        )
        .await;
        assert!(key.open(r, None).is_err(), "holdUntil on an active key");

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
        assert!(key.open(r, None).is_err(), "one keyId named twice");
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
        let release = key.open(response, Some(DID)).expect("opens");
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

    #[cfg(feature = "test-loopback")]
    mod through_the_client {
        use super::*;
        use crate::client::loopback::LoopbackSink;
        use std::sync::{Arc, Mutex};

        /// Seals a one-key release to whatever `sealingKey` each request names.
        struct Vta {
            keys: Mutex<Vec<String>>,
            refuse: Option<fn() -> VtaError>,
        }

        impl LoopbackSink for Vta {
            fn dispatch(&self, type_uri: &str, payload: &Value) -> Result<Value, VtaError> {
                assert_eq!(type_uri, crate::trust_tasks::TASK_CONTEXTS_SECRETS_2_0);
                assert_eq!(payload["id"], "services/mediator");
                let sealing_key = payload["sealingKey"].as_str().unwrap().to_string();
                self.keys.lock().unwrap().push(sealing_key.clone());
                if let Some(refuse) = self.refuse {
                    return Err(refuse());
                }
                let recipient =
                    Recipient::MlKem1024(MlKem1024PublicKey::from_multibase(&sealing_key).unwrap());
                // The sink is synchronous; seal on a thread of its own.
                std::thread::spawn(move || {
                    tokio::runtime::Builder::new_current_thread()
                        .build()
                        .unwrap()
                        .block_on(response_to(
                            recipient,
                            DID,
                            7,
                            json!([entry("key-0", "active", None)]),
                        ))
                })
                .join()
                .map_err(|_| VtaError::Other("sealing panicked".into()))
            }
        }

        fn client(refuse: Option<fn() -> VtaError>) -> (crate::client::VtaClient, Arc<Vta>) {
            let vta = Arc::new(Vta {
                keys: Mutex::new(Vec::new()),
                refuse,
            });
            (
                crate::client::VtaClient::loopback(vta.clone() as Arc<dyn LoopbackSink>),
                vta,
            )
        }

        #[tokio::test]
        async fn each_call_asks_with_a_fresh_key_and_opens_the_answer() {
            let (client, vta) = client(None);
            for _ in 0..2 {
                let release = client
                    .fetch_context_secrets_sealed("services/mediator", Some(DID))
                    .await
                    .expect("released");
                assert_eq!(release.bundle_version(), 7);
                assert_eq!(release.keys().count(), 1);
            }
            let keys = vta.keys.lock().unwrap();
            assert_eq!(keys.len(), 2);
            assert_ne!(keys[0], keys[1], "never one key for two requests");
        }

        /// `failedPrecondition` reaches the caller as its typed variant, not a
        /// release and not a flat string.
        #[tokio::test]
        async fn a_withdrawn_did_is_its_typed_refusal() {
            let (client, _) = client(Some(|| {
                VtaError::ContextKeysWithdrawn("every key is withdrawn".into())
            }));
            let err = client
                .fetch_context_secrets_sealed("services/mediator", None)
                .await
                .expect_err("refused");
            assert!(matches!(err, VtaError::ContextKeysWithdrawn(_)), "{err:?}");
            assert_eq!(
                err.rejection_code(),
                Some("vta/contexts/secrets:failedPrecondition")
            );
        }
    }
}
