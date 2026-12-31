//! Convenience methods for paginating + bundling key secrets via [`VtaClient`].

use super::VtaClient;
use crate::error::VtaError;

impl VtaClient {
    /// Fetch all secrets for a context, paginating through all keys.
    ///
    /// Returns TDK `Secret` objects ready for use with DIDComm or signing.
    pub async fn fetch_context_secrets(
        &self,
        context_id: &str,
    ) -> Result<Vec<affinidi_tdk::secrets_resolver::secrets::Secret>, VtaError> {
        let mut secrets = Vec::new();
        for key in self.list_all_keys(Some("active"), Some(context_id)).await? {
            // Named with its owner: a listed key may be another owner's
            // (VTI-B084), and a bare name means only the caller's own.
            let secret_resp = self
                .get_key_secret(crate::keys::KeyRef::with_owner(
                    &key.key_id,
                    key.owner.as_deref(),
                ))
                .await?;
            secrets.push(crate::did_key::secret_from_key_response(&secret_resp)?);
        }

        Ok(secrets)
    }

    /// Fetch all secrets for a context as a portable
    /// [`DidSecretsBundle`](crate::did_secrets::DidSecretsBundle).
    ///
    /// One `vta/contexts/secrets/1.0` call: the VTA resolves the context DID,
    /// walks its active keys and returns the bundle.
    ///
    /// # Why this used to be N+1, and why that mattered
    ///
    /// It used to do the walk here — `get_context`, then `list_keys`, then one
    /// `get_key_secret` per key. Three problems, and only the first is about
    /// speed:
    ///
    /// - `get_key_secret` was gated on **global Admin**, so a service that
    ///   wanted the keys of its own context had to hold authority over every
    ///   other context in the VTA to get them. The task is gated on
    ///   `key-export` (VTI-VTA-003) plus the caller's own context, so an admin
    ///   *scoped to that context* suffices. An `application` or `initiator`
    ///   entry is refused with [`VtaError::Forbidden`] naming the fix.
    /// - The kid-selection rule ([`select_secret_kid`]) had to be applied by
    ///   every caller, so a second implementation could quietly disagree about
    ///   which secrets belong to the DID. It now lives on one side.
    /// - A bundle assembled from N independent answers has no single point at
    ///   which the VTA decided to release it — nothing to audit, and nothing a
    ///   future "this key may not leave" rule could hook — which
    ///   `keys/set-exportability` now is.
    pub async fn fetch_did_secrets_bundle(
        &self,
        context_id: &str,
    ) -> Result<crate::did_secrets::DidSecretsBundle, VtaError> {
        let body: crate::protocols::context_management::secrets::ContextSecretsResultBody = self
            .rpc_tt(
                crate::trust_tasks::TASK_CONTEXTS_SECRETS_1_0,
                serde_json::json!({ "id": context_id }),
                30,
            )
            .await?;
        Ok(body.into())
    }

    /// The keys of `context_id`'s DID, released by `vta/contexts/secrets/2.0`
    /// sealed with sealed transfer v3 to a fresh ML-KEM-1024 key made for this
    /// call alone, and opened.
    ///
    /// **Before installing any key, call
    /// [`ContextSecretsRelease::check_against`](super::ContextSecretsRelease::check_against)
    /// with the DID's resolved document** (2.0 producer item 6): it checks each
    /// `keyId` is a verification method of the DID and that each key's public
    /// half, derived from the released private key, is that method's. This
    /// method does not resolve the DID; it checks only that each `keyId` is a
    /// DID URL under the DID, named once.
    ///
    /// The request goes over the client's Trust Task transport (TSP, DIDComm
    /// or HTTPS, whichever it holds), and the reply is bound to it before
    /// anything in it is read, on every transport: its `threadId` must be the
    /// request's `id`, it must name this client as `recipient`, its type must
    /// be the 2.0 `#response` or a `trust-task-error` (anything else is a
    /// failure even when signed, and one carrying keys whose proof verifies
    /// is [`VtaError::KeysExposed`]), and it must carry a proof that verifies
    /// as the VTA's — including an ML-DSA proof by one of its `authentication`
    /// methods when its DID document lists any
    /// ([`VtaError::ClassicalReplyProof`] otherwise, producer item 4) — even under
    /// [`trusting_unsigned_replies`](Self::trusting_unsigned_replies), because
    /// that proof is the sealed bundle's only anchor and the only thing that
    /// makes a `failedPrecondition` worth acting on. The answer opens only as a
    /// v3 bundle sealed to this call's key; its `did` and `bundleVersion` must
    /// agree inside and outside the seal, its `bundleDigest` must match the
    /// opened keys, and when `expected_did` is given the DID must be it.
    /// The key is kept in memory until the answer is opened and destroyed
    /// (zeroized) then; a transport's resend sends the same document, so the
    /// same key.
    ///
    /// Then the caller's own duties (producer items 7 and 8): on loading a
    /// release whose [`bundle_version`](super::ContextSecretsRelease::bundle_version)
    /// is higher than the one it holds, destroy every key of the DID that
    /// [`withdrawn`](super::ContextSecretsRelease::withdrawn) names — at once,
    /// whatever `holdUntil` an earlier bundle or notice gave, and none when it
    /// says that the release is incomplete; and install the keys in key
    /// storage, then drop the release, never keeping or writing its cleartext
    /// anywhere else.
    ///
    /// The result carries each key's state, so the holder can honour a
    /// `staged` key (decrypt only, no signing) and a `retiring` key's
    /// `holdUntil` (decrypt only, destroyed after). An empty release is an
    /// answer — the VTA holds no releasable key for the DID — never an error.
    ///
    /// The refusals a caller acts on are typed, whichever transport carried
    /// them:
    ///
    /// - [`VtaError::ContextKeysWithdrawn`] (`failedPrecondition`): the context
    ///   has no DID whose keys may be used — none recorded, deactivated, or
    ///   every key withdrawn. The holder stops operating as the DID and
    ///   destroys its keys rather than waiting for new ones.
    /// - [`VtaError::KeysNotReleasable`] (`notReleasable`): the VTA's policy
    ///   does not release this material, to any caller.
    /// - [`VtaError::NotFound`] (`notFound`): no such context within the
    ///   caller's entitlement.
    /// - [`VtaError::Forbidden`] (`permissionDenied`): not entitled, or a
    ///   condition of `context-secrets-release` failed.
    /// - [`VtaError::Rejected`] for `sealingKeyInvalid` and
    ///   `responseTooLarge`, with the code.
    /// - [`VtaError::KeysExposed`]: a reply of another type carried keys in
    ///   the clear; nothing was installed, and the keys are to be rotated out.
    #[cfg(feature = "sealed-transfer")]
    pub async fn fetch_context_secrets_sealed(
        &self,
        context_id: &str,
        expected_did: Option<&str>,
    ) -> Result<super::ContextSecretsRelease, VtaError> {
        self.fetch_context_secrets_sealed_within(
            context_id,
            expected_did,
            std::time::Duration::from_secs(super::context_secrets::CONTEXT_SECRETS_TIMEOUT),
        )
        .await
    }

    /// [`Self::fetch_context_secrets_sealed`], waiting up to `timeout` for the
    /// reply rather than the default 30 seconds, in whole seconds (at least
    /// one). Everything else is the same.
    #[cfg(feature = "sealed-transfer")]
    pub async fn fetch_context_secrets_sealed_within(
        &self,
        context_id: &str,
        expected_did: Option<&str>,
        timeout: std::time::Duration,
    ) -> Result<super::ContextSecretsRelease, VtaError> {
        use crate::trust_tasks::TASK_CONTEXTS_SECRETS_2_0;
        let key = super::context_secrets::ContextSecretsSealingKey::generate();
        let payload = key.payload(context_id)?;
        Self::check_payload_conforms(TASK_CONTEXTS_SECRETS_2_0, &payload)?;
        // Never through `dispatch_trust_task`: the reply is bound to this
        // document — its `threadId`, its `recipient`, a type that answers 2.0
        // and a proof by the VTA — before anything in it is read, on every
        // transport (producer items 2, 3 and 9). The binding is decided by
        // the request's type, never the reply's.
        let request = self
            .signed_task_document(TASK_CONTEXTS_SECRETS_2_0, payload, None)
            .await?;
        let reply = self
            .exchange_signed_document(TASK_CONTEXTS_SECRETS_2_0, request, timeout.as_secs().max(1))
            .await?;
        let answer = Self::extract_trust_task_payload(reply)?;
        key.open(answer, expected_did)
    }
}

#[cfg(all(test, feature = "test-loopback", feature = "client"))]
mod tests {
    use super::*;
    use crate::client::loopback::LoopbackSink;
    use serde_json::{Value, json};
    use std::sync::{Arc, Mutex};

    const DID: &str = "did:webvh:QmExample:example.com:rooms:host-1";

    /// Answers each task URI from a table, recording the order they arrive in.
    struct Scripted {
        seen: Mutex<Vec<String>>,
        answer: Box<dyn Fn(&str) -> Result<Value, VtaError> + Send + Sync>,
    }

    impl LoopbackSink for Scripted {
        fn dispatch(&self, type_uri: &str, _payload: &Value) -> Result<Value, VtaError> {
            self.seen
                .lock()
                .expect("not poisoned")
                .push(type_uri.to_string());
            (self.answer)(type_uri)
        }
    }

    fn client_of(
        answer: impl Fn(&str) -> Result<Value, VtaError> + Send + Sync + 'static,
    ) -> (crate::client::VtaClient, Arc<Scripted>) {
        let sink = Arc::new(Scripted {
            seen: Mutex::new(Vec::new()),
            answer: Box::new(answer),
        });
        (
            crate::client::VtaClient::loopback(sink.clone() as Arc<dyn LoopbackSink>),
            sink,
        )
    }

    /// The point of the change: one call, not one per key — and the response
    /// is read in the spec's lowerCamelCase, not the internal snake_case.
    #[tokio::test]
    async fn the_bundle_is_one_call() {
        let (client, sink) = client_of(|uri| {
            assert_eq!(uri, crate::trust_tasks::TASK_CONTEXTS_SECRETS_1_0);
            Ok(json!({
                "did": DID,
                "secrets": [
                    { "keyId": format!("{DID}#key-0"), "keyType": "ed25519",
                      "privateKeyMultibase": "zSigning" },
                    { "keyId": format!("{DID}#key-1"), "keyType": "x25519",
                      "privateKeyMultibase": "zAgreement" },
                ]
            }))
        });

        let bundle = client
            .fetch_did_secrets_bundle("rooms/host-1")
            .await
            .expect("the bundle comes back");

        assert_eq!(bundle.did, DID);
        assert_eq!(bundle.secrets.len(), 2);
        assert_eq!(bundle.secrets[0].key_id, format!("{DID}#key-0"));
        assert_eq!(bundle.secrets[0].private_key_multibase, "zSigning");
        assert_eq!(
            sink.seen.lock().expect("not poisoned").len(),
            1,
            "one task, not one per key"
        );
    }

    /// One route, and no second one to drift. The fallback that used to sit
    /// here existed so a service could be upgraded before the VTA it talked to
    /// was; that gap has been closed by deployment, and keeping a second path
    /// to the same bundle would keep `seeds/export-mnemonic` alive to serve it.
    #[tokio::test]
    async fn an_old_vta_is_a_clear_failure_not_a_silent_downgrade() {
        let (client, sink) = client_of(|uri| {
            Err(VtaError::UnsupportedTaskType {
                type_uri: uri.to_string(),
                served_versions: Vec::new(),
            })
        });

        let err = client
            .fetch_did_secrets_bundle("rooms/host-1")
            .await
            .expect_err("a VTA that does not serve the task cannot answer");
        assert!(
            matches!(err, VtaError::UnsupportedTaskType { .. }),
            "the refusal must say which task is missing, so the fix is 'upgrade the VTA' \
             rather than a puzzle; got {err:?}"
        );
        assert_eq!(
            sink.seen.lock().expect("not poisoned").len(),
            1,
            "one attempt: no per-key walk to fall back to"
        );
    }

    /// A refusal surfaces as itself. There is nothing to retry it against, and
    /// nothing that could turn a permission error into a different one.
    #[tokio::test]
    async fn a_refusal_surfaces_as_itself() {
        let (client, sink) = client_of(|_| Err(VtaError::Forbidden("no access".into())));

        let err = client
            .fetch_did_secrets_bundle("rooms/host-1")
            .await
            .expect_err("a refusal is a refusal");
        assert!(matches!(err, VtaError::Forbidden(_)), "got: {err:?}");
        assert_eq!(
            sink.seen.lock().expect("not poisoned").len(),
            1,
            "one attempt"
        );
    }
}
