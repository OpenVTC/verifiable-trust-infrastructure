//! A host identity for the tests and the `data_room` example: a `did:key` that signs every
//! answer the host gives, so a `vtc_client::VtcClient` pointed at it believes them.
//!
//! A client checks the proof on every HTTPS answer against the DID it was told the host has
//! , and a host with no answer signer answers unsigned, so a test that
//! drives the host through the real client gives the host one of these and the client its
//! DID.

use std::sync::Arc;

use vta_sdk::trust_task_sign::{HolderKey, sign_in_place_with};

/// Signs as one fixed `did:key`.
pub struct DidKeySigner {
    key: HolderKey,
    did: String,
}

impl DidKeySigner {
    /// The signer for `seed`, and so the DID a client expects the host to answer as.
    pub fn from_seed(seed: u8) -> Self {
        let signing = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
        let did = format!(
            "did:key:{}",
            vta_sdk::did_key::ed25519_multibase_pubkey(&signing.verifying_key().to_bytes())
        );
        let private = multibase::encode(multibase::Base::Base58Btc, signing.to_bytes());
        let key = HolderKey::from_did_key(&did, private).expect("a did:key holder");
        Self { key, did }
    }

    /// The DID this signs as.
    pub fn did(&self) -> &str {
        &self.did
    }

    /// This signer, in the form `HostState::set_answer_signer` takes.
    pub fn shared(self) -> Arc<dyn vti_trust_task_server::ResponseSigner> {
        Arc::new(self)
    }
}

#[async_trait::async_trait]
impl vti_trust_task_server::ResponseSigner for DidKeySigner {
    async fn sign_response_document(
        &self,
        doc: &mut serde_json::Value,
    ) -> Result<(), vti_common::error::AppError> {
        use vti_common::error::AppError;
        let mut typed: trust_tasks_rs::TrustTask<serde_json::Value> =
            serde_json::from_value(doc.clone())
                .map_err(|e| AppError::Internal(format!("not a Trust Task document: {e}")))?;
        sign_in_place_with(&mut typed, &self.key)
            .await
            .map_err(|e| AppError::Internal(format!("sign the answer: {e}")))?;
        *doc = serde_json::to_value(typed)
            .map_err(|e| AppError::Internal(format!("serialise the signed answer: {e}")))?;
        Ok(())
    }
}
