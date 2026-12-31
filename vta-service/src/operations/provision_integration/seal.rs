//! Shared sealing primitive for provision-integration payloads.
//!
//! `provision_integration` mints two distinct payload shapes —
//! [`TemplateBootstrap`](vta_sdk::sealed_transfer::TemplateBootstrapPayload)
//! for the integration-bootstrap case and
//! [`AdminRotation`](vta_sdk::sealed_transfer::AdminRotationPayload)
//! for the standalone admin-rotation case. Both go through the exact
//! same end-of-flow steps: pick a producer assertion, seal the payload,
//! armor, compute the digest. The two call sites used to copy-paste
//! that block; this module collapses them so any future change to the
//! sealing contract lands in one place.
//!
//! Public surface is `pub(super)` only — both callers live inside
//! `crate::operations::provision_integration`.
//!
//! Tested indirectly via the `provision_integration_*` integration
//! tests in `vta-service/tests/api_integration.rs`, which exercise the
//! full `TemplateBootstrap` → seal → armor → open round-trip end-to-end.

use std::future::Future;
use std::pin::Pin;

use crate::error::AppError;
use crate::sealed_nonce_store::PersistentNonceStore;
use vta_sdk::sealed_transfer::{
    AssertionProof, NonceStore, ProducerAssertion, Recipient, SealedPayloadV1, SealedTransferError,
    armor, bundle_digest, minimum_version, seal_payload_to,
};

use super::{AssertionMode, ProvisionIntegrationDeps, vta_keys};

/// Result of sealing a provision-integration payload.
pub(super) struct SealedProvisionBundle {
    /// ASCII-armored sealed bytes ready to return to the consumer.
    pub armored: String,
    /// Lowercase-hex SHA-256 of the bundle, communicated out-of-band so
    /// the consumer can pin integrity before opening.
    ///
    /// Kept in hex for the operator-facing surfaces (`pnm bootstrap open
    /// --expect-digest`, the CLI printouts). The *wire* form is
    /// [`digest_multibase`](Self::digest_multibase).
    pub digest: String,
    /// The same digest as a multibase multihash — the form
    /// `provision/integration/0.3` puts on the wire, where it replaced the
    /// bare-hex `digest` so the algorithm travels with the value.
    pub digest_multibase: String,
}

/// Refuse a holder whose key is below the suite this VTA seals to (`[crypto]
/// min_sealed_transfer_version`). The seal refuses it too, but only after an
/// identity was minted for it.
pub(super) fn require_suite(recipient: &Recipient) -> Result<(), AppError> {
    recipient
        .require_at_least(floor())
        .map_err(|e| AppError::Validation(format!("no bundle can be sealed to this request: {e}")))
}

/// The lowest suite this VTA seals to.
fn floor() -> u8 {
    #[cfg(test)]
    if let Ok(floor) = FLOOR.try_with(|floor| *floor) {
        return floor;
    }
    minimum_version()
}

#[cfg(test)]
tokio::task_local! {
    /// The floor for one test: the real one is the whole process's.
    pub(super) static FLOOR: u8;
}

/// What a seal needs, asked for before the credential is signed: the request's
/// nonce is read and not spent yet, and the producer assertion `assertion_mode`
/// asks for is made. The seal itself records the nonce.
pub(super) async fn prepare_seal(
    state: &ProvisionIntegrationDeps,
    vta_did: &str,
    assertion_mode: AssertionMode,
    bundle_id: [u8; 16],
    client_x25519_pub: &[u8; 32],
    recipient: &Recipient,
) -> Result<ProducerAssertion, AppError> {
    let nonces = PersistentNonceStore::new(state.sealed_nonces_ks.clone());
    if nonces.is_spent(&bundle_id).await? {
        return Err(AppError::Conflict(
            "this provisioning request was already answered with a sealed bundle. Sign a new \
             request to provision again"
                .into(),
        ));
    }
    Ok(match assertion_mode {
        AssertionMode::DidSigned => {
            let signer = vta_keys::load_vta_sealed_transfer_signer(state, vta_did).await?;
            vta_keys::build_did_signed_assertion(&signer, client_x25519_pub, recipient, bundle_id)
                .await?
        }
        AssertionMode::PinnedOnly => ProducerAssertion {
            producer_did: vta_did.to_string(),
            proof: AssertionProof::PinnedOnly,
        },
    })
}

/// Seal a `SealedPayloadV1` to `recipient` — v2 to the holder's `kemKey`
/// when its VP carried one, v1 to its X25519 key otherwise — under the
/// `producer_assertion` that [`prepare_seal`] made.
///
/// Centralises the pattern previously duplicated between
/// `provision_integration` (TemplateBootstrap) and
/// `provision_admin_rotation` (AdminRotation). New payload variants
/// added to `SealedPayloadV1` automatically get the same sealing
/// contract by routing through here.
pub(super) async fn seal_provision_payload(
    state: &ProvisionIntegrationDeps,
    producer_assertion: ProducerAssertion,
    bundle_id: [u8; 16],
    recipient: &Recipient,
    payload: SealedPayloadV1,
) -> Result<SealedProvisionBundle, AppError> {
    seal_with(
        producer_assertion,
        bundle_id,
        recipient,
        payload,
        &PersistentNonceStore::new(state.sealed_nonces_ks.clone()),
    )
    .await
}

/// When a sealed bundle's nonce is spent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SpendNonce {
    /// In the seal, as [`seal_provision_payload`] does.
    AtSeal,
    /// Later, by the caller, once the bundle is recorded as the request's
    /// answer ([`spend_nonce`]); the seal refuses a nonce already spent and
    /// records nothing (#3378 re-review, L-A).
    AfterRecording,
}

/// [`seal_provision_payload`], spending the nonce as `spend` says. A key-role
/// provisioning seals with [`SpendNonce::AfterRecording`]: its bundle is
/// recorded as the request's answer before the nonce is spent, so a process
/// dying between the seal and the record leaves a request whose nonce is not
/// spent — resubmitted, it is answered — and one dying after the record
/// leaves the recorded bundle to return. Never a spent nonce with no bundle.
pub(super) async fn seal_provision_payload_spending(
    state: &ProvisionIntegrationDeps,
    producer_assertion: ProducerAssertion,
    bundle_id: [u8; 16],
    recipient: &Recipient,
    payload: SealedPayloadV1,
    spend: SpendNonce,
) -> Result<SealedProvisionBundle, AppError> {
    match spend {
        SpendNonce::AtSeal => {
            seal_provision_payload(state, producer_assertion, bundle_id, recipient, payload).await
        }
        SpendNonce::AfterRecording => {
            seal_with(
                producer_assertion,
                bundle_id,
                recipient,
                payload,
                &RefuseSpent(PersistentNonceStore::new(state.sealed_nonces_ks.clone())),
            )
            .await
        }
    }
}

/// Spend `bundle_id`'s nonce once the bundle sealed under it is recorded as
/// the request's answer ([`SpendNonce::AfterRecording`]). `Ok(false)` when it
/// was spent already — by an earlier submission of the same request, whose
/// answer is the recorded one.
pub(super) async fn spend_nonce(
    state: &ProvisionIntegrationDeps,
    bundle_id: &[u8; 16],
) -> Result<bool, AppError> {
    match PersistentNonceStore::new(state.sealed_nonces_ks.clone())
        .check_and_record(bundle_id)
        .await
    {
        Ok(()) => Ok(true),
        Err(SealedTransferError::NonceReplay) => Ok(false),
        Err(e) => Err(AppError::Internal(format!(
            "the sealed bundle's nonce could not be recorded: {e}"
        ))),
    }
}

/// A nonce store that refuses a spent nonce and records nothing: the seal of
/// [`SpendNonce::AfterRecording`].
struct RefuseSpent(PersistentNonceStore);

impl NonceStore for RefuseSpent {
    fn check_and_record<'a>(
        &'a self,
        bundle_id: &'a [u8; 16],
    ) -> Pin<Box<dyn Future<Output = Result<(), SealedTransferError>> + Send + 'a>> {
        Box::pin(async move {
            match self.0.is_spent(bundle_id).await {
                Ok(false) => Ok(()),
                Ok(true) => Err(SealedTransferError::NonceReplay),
                Err(e) => Err(SealedTransferError::NonceStore(e.to_string())),
            }
        })
    }
}

async fn seal_with(
    producer_assertion: ProducerAssertion,
    bundle_id: [u8; 16],
    recipient: &Recipient,
    payload: SealedPayloadV1,
    nonce_store: &dyn NonceStore,
) -> Result<SealedProvisionBundle, AppError> {
    let bundle = seal_payload_to(
        recipient,
        bundle_id,
        producer_assertion,
        &payload,
        nonce_store,
    )
    .await
    .map_err(|e| AppError::Internal(format!("sealed-transfer seal failed: {e}")))?;

    Ok(SealedProvisionBundle {
        armored: armor::encode(&bundle),
        digest: bundle_digest(&bundle),
        digest_multibase: vta_sdk::sealed_transfer::bundle_digest_multibase(&bundle),
    })
}
