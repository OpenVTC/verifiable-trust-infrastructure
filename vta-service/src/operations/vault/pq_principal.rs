//! A `pq` identity and the vault's signature.
//!
//! `vault/sign-trust-task` attaches one `eddsa-jcs-2022` proof, as every
//! version this VTA serves requires. Every verifier refuses a single classical
//! proof by a signer whose document declares `pq`
//! (`vta_sdk::trust_task_proof`, CONVENTIONS §21.5). So an identity that signs
//! through the vault is not moved to `pq` ([`signing_entries`], read by
//! `vta/dids/posture/set`), and the vault signs nothing as one that is
//! ([`declares_pq`]), whichever came first.

use affinidi_did_common::posture::{CryptoPosture, crypto_posture};
#[cfg(feature = "webvh")]
use vti_common::vault::{VaultListFilter, list_vault_entries};

use crate::error::AppError;
use crate::operations::persona::{PersonaStores, own_document};
#[cfg(feature = "webvh")]
use crate::store::KeyspaceHandle;

/// The ids of the active vault entries that sign as the identity whose log is
/// `log_did`, under its `did:webvh` or its `did:scid`.
///
/// An archived or deleted entry signs nothing; if it is brought back after the
/// identity became `pq`, [`declares_pq`] refuses its signatures.
#[cfg(feature = "webvh")]
pub(crate) async fn signing_entries(
    vault_ks: &KeyspaceHandle,
    webvh_ks: &KeyspaceHandle,
    log_did: &str,
) -> Result<Vec<String>, AppError> {
    let mut ids = Vec::new();
    for entry in list_vault_entries(vault_ks, &VaultListFilter::default()).await? {
        let Some(principal) = entry.principal_did else {
            continue;
        };
        if principal == log_did
            || crate::webvh_store::log_did_for(webvh_ks, &principal)
                .await?
                .as_deref()
                == Some(log_did)
        {
            ids.push(entry.id);
        }
    }
    Ok(ids)
}

/// Whether the document this VTA holds of `did` has the effective posture
/// `pq`. `false` for a DID it holds no document of: it cannot be read here
/// without the network, and its posture is not this VTA's to set.
pub(crate) async fn declares_pq(persona: PersonaStores<'_>, did: &str) -> Result<bool, AppError> {
    let Some(document) = own_document(persona, did).await? else {
        return Ok(false);
    };
    let document: affinidi_did_common::Document = serde_json::from_value(document)
        .map_err(|e| AppError::Internal(format!("read the document of {did}: {e}")))?;
    Ok(crypto_posture(&document).effective == CryptoPosture::Pq)
}
