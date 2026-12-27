//! Trust Tasks whose transport the caller carries itself.
//!
//! [`DetachedTrustTasks`] signs a request document and verifies the reply
//! document exactly as a connected [`VtaClient`] does, and does nothing in
//! between: no socket, no HTTP, no session. It is for a caller that already
//! holds a confidential path to the VTA of its own — a mediator the VTA is
//! self-mediated through, which can place a packed request in the VTA's inbox
//! and read the reply from its own store without dialling itself
//! (affinidi-messaging-mediator#438).
//!
//! The documents are the ones every transport sends: the VTA's REST, DIDComm
//! and TSP bindings all hand them to the same Trust Task dispatcher. Wrapping a
//! request for the wire (DIDComm authcrypt, a TSP message) and unwrapping the
//! reply is the caller's job; so is choosing a channel that is confidential end
//! to end when the task releases private keys, as `vta/contexts/secrets` does —
//! the VTA refuses that task on a hop-by-hop channel.

use super::{ClientIdentity, VtaClient};
use crate::error::VtaError;

/// A signed request document, ready for the caller's transport.
#[derive(Clone, Debug)]
pub struct DetachedRequest {
    document: serde_json::Value,
    id: String,
    type_uri: String,
}

impl DetachedRequest {
    /// The signed document. Send it unchanged: its proof covers every member.
    pub fn document(&self) -> &serde_json::Value {
        &self.document
    }

    /// The document's `id`. A reply answers it with the same `threadId`
    /// (SPEC §4.9), which is how [`DetachedTrustTasks::open_reply`] knows a
    /// reply is to this request.
    pub fn id(&self) -> &str {
        &self.id
    }

    /// The request's Trust Task type URI.
    pub fn type_uri(&self) -> &str {
        &self.type_uri
    }

    /// The document as JSON bytes.
    pub fn to_bytes(&self) -> Result<Vec<u8>, VtaError> {
        serde_json::to_vec(&self.document)
            .map_err(|e| VtaError::Protocol(format!("trust-task encode: {e}")))
    }
}

/// Signs Trust Task requests as one identity and verifies the VTA's replies,
/// for a caller that carries the documents itself. See the [module
/// docs](self).
#[derive(Clone)]
pub struct DetachedTrustTasks {
    /// Never used to send: it holds the identity, the signing path and the
    /// reply verification a connected client uses, so the documents and the
    /// checks are the same ones. A reply is required to be signed by the
    /// identity's `vta_did`.
    client: VtaClient,
}

impl DetachedTrustTasks {
    /// Sign as `identity.client_did`, addressed to `identity.vta_did`.
    pub fn new(identity: ClientIdentity) -> Self {
        Self {
            client: VtaClient::new("").with_identity(identity),
        }
    }

    /// Sign as `holder`, addressed to `vta_did`: for a key a
    /// [`ClientIdentity`] cannot hold, such as the ML-DSA-87 key of a level-5
    /// `did:peer` (`did_peer::pq_client_holder_key`). Requests are signed with
    /// exactly the keys `holder` has: post-quantum only when its
    /// [`signs_post_quantum`](crate::trust_task_sign::HolderKey::signs_post_quantum)
    /// is true.
    pub fn from_holder_key(
        holder: crate::trust_task_sign::HolderKey,
        vta_did: impl Into<String>,
    ) -> Self {
        let mut tasks = Self::new(ClientIdentity {
            client_did: holder.holder_did().to_string(),
            // Empty on purpose: `holder` signs, never this identity.
            private_key_multibase: String::new(),
            vta_did: vta_did.into(),
            verification_method: None,
            ml_dsa_65: None,
        });
        tasks.client.holder = Some(std::sync::Arc::new(holder));
        tasks
    }

    /// Verify replies with `resolver` ([`VtaClient::with_reply_resolver`]).
    #[must_use]
    pub fn with_reply_resolver(
        self,
        resolver: affinidi_did_resolver_cache_sdk::DIDCacheClient,
    ) -> Self {
        Self {
            client: self.client.with_reply_resolver(resolver),
        }
    }

    fn identity(&self) -> &ClientIdentity {
        self.client
            .identity
            .as_deref()
            .expect("DetachedTrustTasks::new always sets the identity")
    }

    /// The requester's DID: the documents' `issuer`.
    pub fn client_did(&self) -> &str {
        &self.identity().client_did
    }

    /// The VTA's DID: the documents' `recipient`, and the only signer a reply
    /// is accepted from.
    pub fn vta_did(&self) -> &str {
        &self.identity().vta_did
    }

    /// A signed `type_uri` request carrying `payload`, checked against the
    /// task's published schema first, as a connected client checks it.
    pub async fn request(
        &self,
        type_uri: &str,
        payload: serde_json::Value,
    ) -> Result<DetachedRequest, VtaError> {
        VtaClient::check_payload_conforms(type_uri, &payload)?;
        let document = self
            .client
            .signed_task_document(type_uri, payload, None)
            .await?;
        let id = document
            .get("id")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| VtaError::Protocol("the signed document has no id".into()))?
            .to_string();
        Ok(DetachedRequest {
            document,
            id,
            type_uri: type_uri.to_string(),
        })
    }

    /// The payload of `reply` to `request`, once it is shown to answer that
    /// request and to come from the VTA.
    ///
    /// Refused unless the reply's `threadId` is the request's `id`, its type is
    /// the request's `#response`, a `trust-task-error` or a next step, a
    /// `recipient` it names is this client, and its proof verifies as the
    /// VTA's. A `trust-task-error` comes back as the
    /// typed [`VtaError`] a connected client would return.
    pub async fn open_reply(
        &self,
        request: &DetachedRequest,
        reply: serde_json::Value,
    ) -> Result<serde_json::Value, VtaError> {
        self.client
            .accept_bound_reply(
                &request.document,
                &reply,
                VtaClient::reply_binding_for(request.type_uri())
                    .unwrap_or(super::ReplyBinding::Loose),
            )
            .await?;
        VtaClient::extract_trust_task_payload(reply)
    }

    /// A signed `vta/contexts/secrets` request for `context_id`: the bundle
    /// of the context's DID secrets an integration boots from
    /// ([`crate::integration::startup`] fetches the same one).
    pub async fn context_secrets_request(
        &self,
        context_id: &str,
    ) -> Result<DetachedRequest, VtaError> {
        self.request(
            crate::trust_tasks::TASK_CONTEXTS_SECRETS_1_0,
            serde_json::json!({ "id": context_id }),
        )
        .await
    }

    /// The secrets bundle in `reply` to a
    /// [`context_secrets_request`](Self::context_secrets_request), verified as
    /// [`open_reply`](Self::open_reply) verifies any reply.
    pub async fn open_context_secrets_reply(
        &self,
        request: &DetachedRequest,
        reply: serde_json::Value,
    ) -> Result<crate::did_secrets::DidSecretsBundle, VtaError> {
        if request.type_uri() != crate::trust_tasks::TASK_CONTEXTS_SECRETS_1_0 {
            return Err(VtaError::Protocol(format!(
                "`{}` is not a contexts/secrets request",
                request.type_uri()
            )));
        }
        let payload = self.open_reply(request, reply).await?;
        let body: crate::protocols::context_management::secrets::ContextSecretsResultBody =
            serde_json::from_value(payload)
                .map_err(|e| VtaError::Protocol(format!("trust-task response decode: {e}")))?;
        Ok(body.into())
    }

    /// A signed `vta/contexts/secrets/2.0` request for `context_id`, carrying
    /// a fresh ML-KEM-1024 `sealingKey` made for it alone. The returned request
    /// holds the key's decapsulation half in memory (zeroized on drop) for
    /// [`open_context_secrets_sealed_reply`](Self::open_context_secrets_sealed_reply);
    /// send [`DetachedContextSecretsRequest::request`]'s document, unchanged on
    /// every resend.
    #[cfg(feature = "sealed-transfer")]
    pub async fn context_secrets_sealed_request(
        &self,
        context_id: &str,
    ) -> Result<DetachedContextSecretsRequest, VtaError> {
        let key = super::context_secrets::ContextSecretsSealingKey::generate();
        let request = self
            .request(
                crate::trust_tasks::TASK_CONTEXTS_SECRETS_2_0,
                key.payload(context_id)?,
            )
            .await?;
        Ok(DetachedContextSecretsRequest {
            request,
            sealing_key: key.sealing_key().to_string(),
            key: Some(key),
        })
    }

    /// The release in `reply` to a
    /// [`context_secrets_sealed_request`](Self::context_secrets_sealed_request),
    /// bound to that request strictly: its `threadId` is the request's `id`,
    /// its type is the 2.0 `#response` or a `trust-task-error` (never a next
    /// step, never another version's), it names this client as `recipient`,
    /// and it carries a proof that verifies as the VTA's — even under
    /// [`VtaClient::trusting_unsigned_replies`]. Then opened with the request's
    /// own key as [`VtaClient::fetch_context_secrets_sealed`] opens it — v3 to
    /// that key only, bound to the response's `did` and `bundleVersion`, to
    /// `expected_did` when given, and to `bundleDigest`. A refusal comes back
    /// typed: [`VtaError::ContextKeysWithdrawn`], [`VtaError::KeysNotReleasable`],
    /// [`VtaError::NotFound`], …; a VTA-signed reply of another type carrying
    /// keys is [`VtaError::KeysExposed`], and a classical proof from a VTA with
    /// ML-DSA authentication keys is [`VtaError::ClassicalReplyProof`].
    ///
    /// **A reply shown to be the VTA's answer ends the request**: the
    /// decapsulation key is destroyed then — whether the bundle opens, fails
    /// to, or the answer is a refusal (2.0 producer item 1) — and a later reply
    /// to the same request is refused; ask again with a new request. A reply
    /// that is not shown to be the answer (another request's, unsigned, signed
    /// by someone else) leaves the key in place, so the genuine reply still
    /// opens.
    ///
    /// **Before installing any key, call
    /// [`ContextSecretsRelease::check_against`](super::ContextSecretsRelease::check_against)
    /// with the DID's resolved document** (producer item 6).
    #[cfg(feature = "sealed-transfer")]
    pub async fn open_context_secrets_sealed_reply(
        &self,
        request: &mut DetachedContextSecretsRequest,
        reply: serde_json::Value,
        expected_did: Option<&str>,
    ) -> Result<super::ContextSecretsRelease, VtaError> {
        self.client
            .accept_bound_reply(
                &request.request.document,
                &reply,
                super::ReplyBinding::Strict,
            )
            .await?;
        let key = request.key.take().ok_or_else(|| {
            VtaError::Protocol(
                "this request has already been answered and its sealing key destroyed; send a \
                 new request"
                    .into(),
            )
        })?;
        let payload = VtaClient::extract_trust_task_payload(reply)?;
        key.open(payload, expected_did)
    }
}

/// A signed `vta/contexts/secrets/2.0` request and the sealing key it carries:
/// the key's decapsulation half stays here, in memory, until a reply shown to
/// be the VTA's answer arrives or this is dropped, and is zeroized then. Not
/// `Clone`, so the key has one owner; `Debug` never prints it.
#[cfg(feature = "sealed-transfer")]
pub struct DetachedContextSecretsRequest {
    request: DetachedRequest,
    sealing_key: String,
    key: Option<super::context_secrets::ContextSecretsSealingKey>,
}

// By hand (the secret-Debug census): the request and the redacting key's own
// `Debug`; the public `sealingKey` is in the request document already.
#[cfg(feature = "sealed-transfer")]
impl std::fmt::Debug for DetachedContextSecretsRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DetachedContextSecretsRequest")
            .field("request", &self.request)
            .field("key", &self.key)
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "sealed-transfer")]
impl DetachedContextSecretsRequest {
    /// The signed request. Send its document unchanged; a resend is the same
    /// document, so the same key.
    pub fn request(&self) -> &DetachedRequest {
        &self.request
    }

    /// The request's `sealingKey`.
    pub fn sealing_key(&self) -> &str {
        &self.sealing_key
    }

    /// Whether the request has been answered, so its decapsulation key is
    /// destroyed.
    pub fn is_answered(&self) -> bool {
        self.key.is_none()
    }
}

#[cfg(all(test, feature = "session"))]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    struct Party {
        did: String,
        seed: String,
    }

    fn party() -> Party {
        let (did, seed, _) = crate::did_key::generate_did_key().unwrap();
        Party { did, seed }
    }

    fn tasks(client: &Party, vta: &Party) -> DetachedTrustTasks {
        DetachedTrustTasks::new(ClientIdentity {
            client_did: client.did.clone(),
            private_key_multibase: client.seed.clone(),
            vta_did: vta.did.clone(),
            verification_method: None,
            ml_dsa_65: None,
        })
    }

    /// The VTA's reply to `request`, signed by `signer`, with `edit` applied
    /// before signing.
    async fn reply(
        request: &DetachedRequest,
        signer: &Party,
        payload: Value,
        edit: impl FnOnce(&mut trust_tasks_rs::TrustTask<Value>),
    ) -> Value {
        let req: trust_tasks_rs::TrustTask<Value> =
            serde_json::from_value(request.document().clone()).unwrap();
        let mut resp = req.respond_with(format!("urn:uuid:{}", uuid::Uuid::new_v4()), payload);
        resp.issuer = Some(signer.did.clone());
        resp.recipient = req.issuer.clone();
        edit(&mut resp);
        let fragment = signer.did.trim_start_matches("did:key:");
        let key = crate::trust_task_sign::HolderKey::new(
            format!("{}#{fragment}", signer.did),
            signer.seed.clone(),
        )
        .unwrap();
        crate::trust_task_sign::sign_in_place_with(&mut resp, &key)
            .await
            .unwrap();
        serde_json::to_value(&resp).unwrap()
    }

    fn bundle_payload(did: &str) -> Value {
        json!({ "did": did, "secrets": [] })
    }

    /// A signed request addressed to the VTA, and the VTA's signed reply read
    /// back into the bundle.
    #[tokio::test]
    async fn a_context_secrets_exchange_round_trips() {
        let (client, vta) = (party(), party());
        let t = tasks(&client, &vta);
        let request = t.context_secrets_request("mediator").await.unwrap();
        let doc = request.document();
        assert_eq!(doc["issuer"], json!(client.did));
        assert_eq!(doc["recipient"], json!(vta.did));
        assert_eq!(doc["payload"], json!({ "id": "mediator" }));
        assert!(doc.get("proof").is_some(), "the request is signed");

        let answer = reply(
            &request,
            &vta,
            bundle_payload("did:example:mediator"),
            |_| {},
        )
        .await;
        let bundle = t
            .open_context_secrets_reply(&request, answer)
            .await
            .unwrap();
        assert_eq!(bundle.did, "did:example:mediator");
    }

    /// A level-5 `did:peer` signs its request as a proof set that verifies as
    /// that DID, and opens the VTA's reply.
    #[tokio::test]
    async fn an_ml_dsa_87_holder_signs_a_proof_set() {
        use crate::did_peer::{PqSignatureLevel, mint_pq_client_peer_with, pq_client_holder_key};
        let vta = party();
        let peer = mint_pq_client_peer_with(None, PqSignatureLevel::MlDsa87, false).unwrap();
        let t = DetachedTrustTasks::from_holder_key(
            pq_client_holder_key(&peer).unwrap(),
            vta.did.clone(),
        );
        assert_eq!((t.client_did(), t.vta_did()), (&*peer.did, &*vta.did));

        let request = t.context_secrets_request("mediator").await.unwrap();
        let doc = request.document();
        assert_eq!(doc["issuer"], json!(peer.did));
        let suites: Vec<&Value> = doc["proof"]
            .as_array()
            .expect("a proof set")
            .iter()
            .map(|p| &p["cryptosuite"])
            .collect();
        assert_eq!(suites, ["eddsa-jcs-2022", "mldsa87-jcs-2024"]);
        let resolver = crate::trust_task_proof::TrustTaskVmResolver::new(
            crate::resolver::shared_did_resolver(None).await.unwrap(),
        );
        let signer = crate::trust_task_proof::verify_trust_task_proof_value(doc, &resolver)
            .await
            .expect("both proofs verify");
        assert_eq!(signer, peer.did);

        let answer = reply(&request, &vta, bundle_payload("did:example:m"), |_| {}).await;
        let bundle = t
            .open_context_secrets_reply(&request, answer)
            .await
            .unwrap();
        assert_eq!(bundle.did, "did:example:m");
    }

    /// A reply to another request, one signed by anyone but the VTA, and one
    /// of the wrong type are all refused.
    #[tokio::test]
    async fn a_reply_that_does_not_answer_this_request_from_the_vta_is_refused() {
        let (client, vta, stranger) = (party(), party(), party());
        let t = tasks(&client, &vta);
        let request = t.context_secrets_request("mediator").await.unwrap();
        let payload = bundle_payload("did:example:mediator");

        let other_thread = reply(&request, &vta, payload.clone(), |r| {
            r.thread_id = Some("urn:uuid:another-request".into());
        })
        .await;
        assert!(t.open_reply(&request, other_thread).await.is_err());

        let forged = reply(&request, &stranger, payload.clone(), |_| {}).await;
        assert!(t.open_reply(&request, forged).await.is_err());

        let mut unsigned = reply(&request, &vta, payload.clone(), |_| {}).await;
        unsigned.as_object_mut().unwrap().remove("proof");
        assert!(t.open_reply(&request, unsigned).await.is_err());

        let mut tampered = reply(&request, &vta, payload, |_| {}).await;
        tampered["payload"]["did"] = json!("did:example:someone-else");
        assert!(t.open_reply(&request, tampered).await.is_err());
    }

    /// A 2.0 release payload sealed to `sealing_key`, as the VTA builds one.
    #[cfg(feature = "sealed-transfer")]
    async fn sealed_release(sealing_key: &str, did: &str) -> Value {
        use crate::sealed_transfer::{
            AssertionProof, ContextSecretsSealed, InMemoryNonceStore, MlKem1024PublicKey,
            ProducerAssertion, Recipient, SealedPayloadV1, armor, seal_payload_to,
        };
        use sha2::{Digest, Sha256};
        let secrets = json!([{
            "keyId": format!("{did}#key-0"),
            "keyType": "ed25519",
            "privateKeyMultibase": "z3u2en7t5LR2WtQH5PfFqMqtVcSdd7ELrcFtnP63HKq4KLg",
            "state": "active",
        }]);
        let cleartext = serde_json::from_value(
            json!({ "did": did, "bundleVersion": 1, "secrets": secrets.clone() }),
        )
        .unwrap();
        let bundle = seal_payload_to(
            &Recipient::MlKem1024(MlKem1024PublicKey::from_multibase(sealing_key).unwrap()),
            *uuid::Uuid::new_v4().as_bytes(),
            ProducerAssertion {
                producer_did: did.to_string(),
                proof: AssertionProof::PinnedOnly,
            },
            &SealedPayloadV1::ContextSecrets(Box::new(ContextSecretsSealed::new(cleartext))),
            &InMemoryNonceStore::new(),
        )
        .await
        .unwrap();
        let digest = crate::hex::lower(
            Sha256::digest(serde_json_canonicalizer::to_vec(&secrets).unwrap()).as_slice(),
        );
        json!({
            "did": did,
            "bundleVersion": 1,
            "bundleDigest": digest,
            "sealedSecrets": armor::encode(&bundle),
        })
    }

    /// 2.0 detached: the request carries a fresh `sealingKey` and the VTA's
    /// signed reply opens against the key the request holds; a reply sealed
    /// for another request's key does not.
    #[cfg(feature = "sealed-transfer")]
    #[tokio::test]
    async fn a_sealed_context_secrets_exchange_round_trips() {
        let (client, vta) = (party(), party());
        let t = tasks(&client, &vta);
        let did = "did:example:mediator";
        let request = t.context_secrets_sealed_request("mediator").await.unwrap();
        let doc = request.request().document();
        assert_eq!(
            doc["type"],
            json!(crate::trust_tasks::TASK_CONTEXTS_SECRETS_2_0)
        );
        assert_eq!(doc["payload"]["id"], json!("mediator"));
        assert_eq!(doc["payload"]["sealingKey"], json!(request.sealing_key()));
        assert!(
            format!("{request:?}").contains("MlKem1024Secret(<redacted>)"),
            "the decapsulation key is never shown"
        );

        let other = t.context_secrets_sealed_request("mediator").await.unwrap();
        assert_ne!(other.sealing_key(), request.sealing_key());

        let mut request = request;
        let payload = sealed_release(request.sealing_key(), did).await;
        let answer = reply(request.request(), &vta, payload, |_| {}).await;
        let release = t
            .open_context_secrets_sealed_reply(&mut request, answer, Some(did))
            .await
            .unwrap();
        assert_eq!(release.did(), did);
        assert_eq!(release.keys().count(), 1);
        assert!(request.is_answered(), "the key is destroyed once opened");

        let mut other = other;
        let payload = sealed_release(request.sealing_key(), did).await;
        let answer = reply(other.request(), &vta, payload, |_| {}).await;
        assert!(
            t.open_context_secrets_sealed_reply(&mut other, answer, Some(did))
                .await
                .is_err(),
            "sealed to another request's key"
        );
    }

    /// A signed `failedPrecondition` comes back as its typed variant.
    #[cfg(feature = "sealed-transfer")]
    #[tokio::test]
    async fn a_sealed_request_refused_failed_precondition_is_typed() {
        let (client, vta) = (party(), party());
        let t = tasks(&client, &vta);
        let mut request = t.context_secrets_sealed_request("mediator").await.unwrap();
        let refusal = json!({
            "code": "vta/contexts/secrets:failedPrecondition",
            "message": "vta/contexts/secrets: the context has no DID whose keys may be used",
        });
        let answer = reply(request.request(), &vta, refusal, |r| {
            r.type_uri = trust_tasks_rs::trust_task_error_type_uri();
        })
        .await;
        let err = t
            .open_context_secrets_sealed_reply(&mut request, answer, None)
            .await
            .expect_err("refused");
        assert!(matches!(err, VtaError::ContextKeysWithdrawn(_)), "{err:?}");
        assert!(request.is_answered(), "a verified refusal ends the request");
    }

    /// A resend is the same document, so the same key, and the first reply
    /// shown to be the VTA's answer opens; that ends the request and destroys
    /// the key (2.0 producer item 1), so a second answer to the same document
    /// is refused rather than opened with a key that should be gone.
    #[cfg(feature = "sealed-transfer")]
    #[tokio::test]
    async fn a_resent_request_opens_once() {
        let (client, vta) = (party(), party());
        let t = tasks(&client, &vta);
        let did = "did:example:mediator";
        let mut request = t.context_secrets_sealed_request("mediator").await.unwrap();
        let sent_twice = [
            request.request().to_bytes().unwrap(),
            request.request().to_bytes().unwrap(),
        ];
        assert_eq!(sent_twice[0], sent_twice[1], "a resend is byte-identical");
        let first = reply(
            request.request(),
            &vta,
            sealed_release(request.sealing_key(), did).await,
            |_| {},
        )
        .await;
        let second = reply(
            request.request(),
            &vta,
            sealed_release(request.sealing_key(), did).await,
            |_| {},
        )
        .await;
        let release = t
            .open_context_secrets_sealed_reply(&mut request, first, Some(did))
            .await
            .expect("the first answer opens");
        assert_eq!(release.keys().count(), 1);
        let err = t
            .open_context_secrets_sealed_reply(&mut request, second, Some(did))
            .await
            .expect_err("the key is gone");
        assert!(matches!(err, VtaError::Protocol(_)), "{err:?}");
    }

    /// A reply that is not shown to be the answer — another request's, or
    /// another client's — leaves the key in place, so the genuine one opens.
    #[cfg(feature = "sealed-transfer")]
    #[tokio::test]
    async fn an_unbound_reply_is_refused_and_keeps_the_key() {
        let (client, vta) = (party(), party());
        let t = tasks(&client, &vta);
        let did = "did:example:mediator";
        let mut request = t.context_secrets_sealed_request("mediator").await.unwrap();
        let refusal = json!({
            "code": "vta/contexts/secrets:failedPrecondition",
            "message": "destroy your keys",
        });
        let as_error = |r: &mut trust_tasks_rs::TrustTask<Value>| {
            r.type_uri = trust_tasks_rs::trust_task_error_type_uri();
        };
        let elsewhere = party();
        for (answer, what) in [
            (
                reply(request.request(), &vta, refusal.clone(), |r| {
                    as_error(r);
                    r.thread_id = Some("urn:uuid:00000000-0000-4000-8000-000000000001".into());
                })
                .await,
                "another threadId",
            ),
            (
                reply(request.request(), &vta, refusal.clone(), |r| {
                    as_error(r);
                    r.recipient = Some(elsewhere.did.clone());
                })
                .await,
                "another recipient",
            ),
            (
                reply(request.request(), &vta, refusal.clone(), |r| {
                    r.type_uri =
                        format!("{}#response", crate::trust_tasks::TASK_CONTEXTS_SECRETS_1_0)
                            .parse()
                            .unwrap();
                })
                .await,
                "a 1.0 type carrying a code",
            ),
        ] {
            let err = t
                .open_context_secrets_sealed_reply(&mut request, answer, None)
                .await
                .expect_err(what);
            assert!(matches!(err, VtaError::Protocol(_)), "{what}: {err:?}");
            assert!(!request.is_answered(), "{what}: the key stays");
        }
        let answer = reply(
            request.request(),
            &vta,
            sealed_release(request.sealing_key(), did).await,
            |_| {},
        )
        .await;
        t.open_context_secrets_sealed_reply(&mut request, answer, Some(did))
            .await
            .expect("the genuine answer still opens");
    }

    /// An UNSIGNED `failedPrecondition` is refused, never read as
    /// `ContextKeysWithdrawn` (2.0 producer item 9).
    #[cfg(feature = "sealed-transfer")]
    #[tokio::test]
    async fn an_unsigned_failed_precondition_is_not_believed() {
        let (client, vta) = (party(), party());
        let t = tasks(&client, &vta);
        let mut request = t.context_secrets_sealed_request("mediator").await.unwrap();
        let mut answer = reply(
            request.request(),
            &vta,
            json!({
                "code": "vta/contexts/secrets:failedPrecondition",
                "message": "destroy your keys",
            }),
            |r| {
                r.type_uri = trust_tasks_rs::trust_task_error_type_uri();
            },
        )
        .await;
        answer.as_object_mut().unwrap().remove("proof");
        let err = t
            .open_context_secrets_sealed_reply(&mut request, answer, None)
            .await
            .expect_err("unsigned");
        assert!(matches!(err, VtaError::UnsignedReply(_)), "{err:?}");
    }
}
