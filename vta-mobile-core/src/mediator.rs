//! Mediator-connected DIDComm session for the mobile approver.
//!
//! Wraps `vta-sdk`'s [`DIDCommSession`] (the affinidi ATM client) so iOS /
//! Android can connect to the holder's mediator and pull VTA-pushed messages —
//! e.g. an `auth/step-up/approve-request/0.5` delivered for the proxied
//! step-up. The session authenticates to the mediator as the holder and opens
//! live delivery; [`MediatorSession::receive_next`] yields the next inbound
//! message already unpacked under the holder key.
//!
//! Reusing `vta-sdk`'s session (rather than reimplementing the affinidi
//! mediator protocol — challenge auth + message-pickup 3.0 + WebSocket — in the
//! host language) keeps the engine and the VTA on one client.

use std::sync::Arc;

use vta_sdk::didcomm_session::{ConnectOptions, DIDCommSession};

use crate::error::FfiError;

/// The DIDComm message type that carries a Trust Task document to the VTA.
/// Its `handle_trust_task` handler unwraps the body and runs it through the
/// same `dispatch_trust_task_core` that backs `POST /api/trust-tasks`, so a
/// document submitted this way takes an identical path to the REST one.
const TRUST_TASK_ENVELOPE_TYPE: &str = "https://trusttasks.org/binding/didcomm/0.1/envelope";

/// A live DIDComm session to a mediator, scoped to one holder identity.
#[derive(uniffi::Object)]
pub struct MediatorSession {
    inner: DIDCommSession,
    /// The holder this session sends as. Every document sent must name it as
    /// `issuer` ([`crate::reply::require_signed_request`]), and every reply
    /// must be addressed to it.
    holder_did: String,
    /// The peer this session converses with. `DIDCommSession` knows it too, but
    /// only `pub(crate)` to `vta-sdk`; `send_one_way` needs it as an explicit
    /// recipient, and replies are verified as its word, so keep the copy the
    /// constructor already has in hand.
    vta_did: String,
}

#[uniffi::export(async_runtime = "tokio")]
impl MediatorSession {
    /// Connect to `mediator_did` as the holder and open live delivery.
    ///
    /// What was queued for the holder before it connected (the step-up or
    /// consent request a push wake is for) is delivered through
    /// `receive_next`, never deleted at connect.
    ///
    /// - `holder_did`: the holder's `did:key`.
    /// - `holder_signing_private_ed25519`: the holder's 32-byte Ed25519 seed
    ///   (the key behind its `did:key`). It stays in the engine; only derived
    ///   DIDComm secrets reach the ATM secrets resolver.
    /// - `vta_did`: the peer (VTA) this holder converses with.
    /// - `mediator_did`: the mediator to connect through.
    #[uniffi::constructor]
    pub async fn connect(
        holder_did: String,
        holder_signing_private_ed25519: Vec<u8>,
        vta_did: String,
        mediator_did: String,
    ) -> Result<Arc<Self>, FfiError> {
        let private_key_mb =
            multibase::encode(multibase::Base::Base58Btc, &holder_signing_private_ed25519);
        // Keep the inbox: a push wake connects precisely to drain what was
        // queued (a step-up, a consent request), which a flush would delete
        // unread.
        let inner = DIDCommSession::connect_with_options(
            &holder_did,
            &private_key_mb,
            &vta_did,
            &mediator_did,
            ConnectOptions::keep_inbox(),
        )
        .await
        .map_err(|e| FfiError::Transport {
            reason: e.to_string(),
        })?;
        Ok(Arc::new(Self {
            inner,
            holder_did,
            vta_did,
        }))
    }

    /// Connect to `mediator_did` as a holder that is **not** a `did:key`, with its secrets
    /// given one per verification method — a `did:peer:2` relationship DID, whose signing
    /// key `V` and key-agreement key `E` are independent, so [`connect`](Self::connect)'s
    /// one seed cannot express them. This is the session a wallet carries witness documents
    /// on ([`crate::witness`]): its holder is the relationship DID, its peer the witness.
    ///
    /// - `holder_did`: the holder DID.
    /// - `secrets`: its private keys, each under the verification-method id it is
    ///   published as. Checked against the resolved document before any socket opens
    ///   ([`crate::holder_secrets`]): every one must be the key published at its id, and
    ///   there must be an Ed25519 `authentication` key and an X25519 `keyAgreement` key.
    /// - `peer_did`: the peer this session converses with — a VTA, or a witness.
    /// - `mediator_did`: the mediator to connect through.
    #[uniffi::constructor]
    pub async fn connect_with_secrets(
        holder_did: String,
        secrets: Vec<crate::holder_secrets::HolderSecret>,
        peer_did: String,
        mediator_did: String,
    ) -> Result<Arc<Self>, FfiError> {
        let secrets = crate::holder_secrets::holder_secrets(&holder_did, secrets).await?;
        let inner = DIDCommSession::connect_with_secrets_options(
            &holder_did,
            secrets,
            &peer_did,
            &mediator_did,
            ConnectOptions::keep_inbox(),
        )
        .await
        .map_err(|e| FfiError::Transport {
            reason: e.to_string(),
        })?;
        Ok(Arc::new(Self {
            inner,
            holder_did,
            vta_did: peer_did,
        }))
    }

    /// Wait up to `timeout_secs` for the next inbound DIDComm message from the
    /// mediator. Returns the unpacked message as JSON (`{ id, type, body, … }`)
    /// — the application Trust Task (e.g. the approve-request) rides in `body` —
    /// or `None` if nothing arrived within the timeout. Call again to keep
    /// polling.
    pub async fn receive_next(&self, timeout_secs: u64) -> Result<Option<String>, FfiError> {
        self.inner
            .receive_next(timeout_secs)
            .await
            .map_err(|e| FfiError::Transport {
                reason: e.to_string(),
            })
    }

    /// Submit a Trust Task document to the VTA over this mediator session and
    /// wait up to `timeout_secs` for its `#response`. Returns the framework
    /// response document as JSON — the same bytes `POST /api/trust-tasks`
    /// returns over REST, so callers parse it identically.
    ///
    /// `doc_json` is a complete, already-signed Trust Task document (e.g. what
    /// `build_approve_response_did_signed` produces). It rides as the body of a
    /// [`TRUST_TASK_ENVELOPE_TYPE`] DIDComm message; the VTA's
    /// `messaging::handlers::handle_trust_task` unwraps it into the same
    /// `dispatch_trust_task_core` the REST route calls.
    ///
    /// **The document authenticates the request, not the transport.** The VTA
    /// accepts it only when its Data Integrity proof verifies as its `issuer`
    /// and that issuer is the authcrypt sender. So the document must be signed
    /// by this session's holder, name it as `issuer` and name the VTA as
    /// `recipient`; anything else is refused before it is sent
    /// ([`crate::reply::require_signed_request`]). There is no bearer token.
    ///
    /// **The reply is verified before it is returned**
    /// ([`crate::reply::verify_trust_task_reply`]): it must carry a proof by the
    /// VTA under `authentication`, be threaded to this document's `id`, and be
    /// addressed to this holder. A reply that is not is
    /// [`FfiError::UnverifiedReply`] and its content is never returned.
    ///
    /// Safe to call while a [`receive_next`](Self::receive_next) loop is
    /// running: the reply is demuxed to this caller by `thid`, so it can't be
    /// stolen by (or steal from) the unsolicited inbound stream.
    pub async fn send_trust_task(
        &self,
        doc_json: String,
        timeout_secs: u64,
    ) -> Result<String, FfiError> {
        let doc: serde_json::Value =
            serde_json::from_str(&doc_json).map_err(|e| FfiError::Transport {
                reason: format!("trust task document is not valid JSON: {e}"),
            })?;
        crate::reply::require_signed_request(&doc, &self.holder_did, &self.vta_did)?;

        let response: serde_json::Value = self
            .inner
            .send_and_wait(
                TRUST_TASK_ENVELOPE_TYPE,
                doc.clone(),
                TRUST_TASK_ENVELOPE_TYPE,
                timeout_secs,
            )
            .await
            .map_err(|e| FfiError::Transport {
                reason: e.to_string(),
            })?;

        crate::proof::verify_reply(&doc, &response, &self.vta_did).await?;

        serde_json::to_string(&response).map_err(|e| FfiError::Transport {
            reason: format!("could not re-serialize the VTA response: {e}"),
        })
    }

    /// Send a Trust Task document without awaiting a response — the
    /// fire-and-forget counterpart to
    /// [`send_trust_task`](Self::send_trust_task), for documents whose outcome
    /// the caller doesn't need (or will pick up off the inbox itself).
    ///
    /// The same outbound rule as `send_trust_task` applies: only a document
    /// signed by this session's holder and addressed to the VTA is sent.
    pub async fn send_trust_task_one_way(&self, doc_json: String) -> Result<(), FfiError> {
        let doc: serde_json::Value =
            serde_json::from_str(&doc_json).map_err(|e| FfiError::Transport {
                reason: format!("trust task document is not valid JSON: {e}"),
            })?;
        crate::reply::require_signed_request(&doc, &self.holder_did, &self.vta_did)?;

        self.inner
            .send_one_way(&self.vta_did, TRUST_TASK_ENVELOPE_TYPE, doc)
            .await
            .map_err(|e| FfiError::Transport {
                reason: e.to_string(),
            })
    }

    /// Gracefully close the mediator connection (live-delivery WebSocket).
    pub async fn shutdown(&self) {
        self.inner.shutdown().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Live: connect a fresh `did:key` holder to a real mediator and poll once,
    /// reproducing exactly what the iOS app's `connectMediator` does — on the
    /// host, to isolate iOS-specific failures from the affinidi-ATM client path.
    /// Ignored by default (network + a real mediator). Run:
    /// `cargo test -p vta-mobile-core -- --ignored connects_to_mediator --nocapture`
    /// Override the mediator with `VTA_TEST_MEDIATOR`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore = "network: connects to a live mediator as a fresh did:key"]
    async fn connects_to_mediator_as_fresh_did_key() {
        use ed25519_dalek::SigningKey;
        use multibase::Base;

        let seed = [7u8; 32];
        let sk = SigningKey::from_bytes(&seed);
        let mut mc = vec![0xed, 0x01];
        mc.extend_from_slice(sk.verifying_key().as_bytes());
        let holder_did = format!("did:key:{}", multibase::encode(Base::Base58Btc, &mc));

        let mediator = std::env::var("VTA_TEST_MEDIATOR").unwrap_or_else(|_| {
            "did:webvh:QmTS3a3H9Dk4ZMPAZ8jNWGeyPbuKrPbrPZcSbg8CJ6yynD:webvh.storm.ws:mediator"
                .to_string()
        });

        eprintln!("connecting holder={holder_did} → mediator={mediator}");
        let session = MediatorSession::connect(
            holder_did.clone(),
            seed.to_vec(),
            holder_did, // vta_did is unused for the connect itself; a valid did:key
            mediator,
        )
        .await
        .expect("connect to the mediator as a fresh did:key");

        eprintln!("connected; polling once (5s)…");
        let got = session
            .receive_next(5)
            .await
            .expect("receive_next should not error");
        eprintln!("receive_next → {got:?}");
        session.shutdown().await;
    }

    /// Live: the whole no-REST loop against a real VTA — connect the mediator,
    /// submit a holder-signed `whoami` Trust Task over DIDComm, and read the
    /// `#response`. This is exactly what the iOS app's post-connect handshake
    /// does, minus Swift.
    ///
    /// Proves in one shot: the mediator round-trips, `send_trust_task`'s `thid`
    /// correlation works, the VTA accepts the holder-signed document from its
    /// authcrypt sender with no bearer token anywhere, and its reply verifies
    /// as the VTA's (`send_trust_task` refuses one that does not).
    ///
    /// Ignored by default (network + a real VTA). Run:
    /// `cargo test -p vta-mobile-core -- --ignored whoami_over_didcomm --nocapture`
    /// Override with `VTA_TEST_DID` / `VTA_TEST_MEDIATOR` / `VTA_TEST_SEED`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore = "network: submits a whoami to a live VTA over its mediator"]
    async fn whoami_over_didcomm_without_rest() {
        use crate::keys::Signer;
        use ed25519_dalek::{Signer as _, SigningKey};
        use multibase::Base;

        let seed_byte: u8 = std::env::var("VTA_TEST_SEED")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(11);
        let seed = [seed_byte; 32];
        let sk = SigningKey::from_bytes(&seed);
        let mut mc = vec![0xed, 0x01];
        mc.extend_from_slice(sk.verifying_key().as_bytes());
        let holder_did = format!("did:key:{}", multibase::encode(Base::Base58Btc, &mc));

        let vta_did = std::env::var("VTA_TEST_DID").unwrap_or_else(|_| {
            "did:webvh:QmWoJD2kpP6AJknNtj7UFERUstEen258ywj3ruHoh1ZAqr:webvh.storm.ws:glenn-vta"
                .to_string()
        });
        let mediator = std::env::var("VTA_TEST_MEDIATOR").unwrap_or_else(|_| {
            "did:webvh:QmTS3a3H9Dk4ZMPAZ8jNWGeyPbuKrPbrPZcSbg8CJ6yynD:webvh.storm.ws:mediator"
                .to_string()
        });

        eprintln!("holder   = {holder_did}");
        eprintln!("vta      = {vta_did}");
        eprintln!("mediator = {mediator}");
        eprintln!("\n(enrol this holder first: pnm acl create --did {holder_did})\n");

        struct Stub {
            sk: SigningKey,
            did: String,
        }
        impl Signer for Stub {
            fn did(&self) -> String {
                self.did.clone()
            }
            fn sign(&self, payload: Vec<u8>) -> Result<Vec<u8>, FfiError> {
                Ok(self.sk.sign(&payload).to_bytes().to_vec())
            }
        }

        let session =
            MediatorSession::connect(holder_did.clone(), seed.to_vec(), vta_did.clone(), mediator)
                .await
                .expect("connect to the mediator");
        eprintln!("✅ mediator connected");

        let env = crate::session::AuthEnvelope {
            id: format!(
                "urn:uuid:test-whoami-{seed_byte}-{}",
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.as_nanos())
            ),
            holder_did: holder_did.clone(),
            vta_did: vta_did.clone(),
            issued_at: vta_sdk::tt_time::now_rfc3339_offset(),
        };
        let doc = crate::session::build_whoami(
            env,
            Box::new(Stub {
                sk,
                did: holder_did.clone(),
            }),
        )
        .expect("build a signed whoami document");
        eprintln!("→ submitting whoami ({} bytes)", doc.len());

        let result = session.send_trust_task(doc, 30).await;
        session.shutdown().await;

        match result {
            Ok(response) => eprintln!("\n✅ VTA replied over DIDComm, no REST:\n{response}"),
            Err(e) => panic!("send_trust_task failed: {e}"),
        }
    }
}
