//! When a document carries one classical proof and when a proof set, by its
//! signer and its recipient.
//!
//! A recipient from before proof sets refuses one outright, and a single
//! classical proof is accepted by every recipient whose own posture asks for
//! no more. So a set goes out only where one proof would be refused
//! ([`needs_proof_set`]): to a recipient whose document declares `hybrid` or
//! `pq`, which must read sets (`vta/dids/_shared/0.5` CONVENTIONS §21.5,
//! framework §4.7.4), and from a signer that is `pq` itself.
//!
//! A reply is not decided here: a client of a DID publishing an ML-DSA
//! authentication key requires both proofs on it, so a reply always carries
//! both (`trust_tasks::own_reply_keys`).

use std::time::Duration;

use affinidi_did_common::posture::{CryptoPosture, crypto_posture};
use affinidi_did_resolver_cache_sdk::DIDCacheClient;

/// The longest a signature waits for a document the resolver does not hold in
/// its cache. A resolution cut short here goes on in the resolver and answers
/// the next request.
const READ_TIMEOUT: Duration = Duration::from_secs(2);

/// Whether a document `signer` sends to `recipient` needs a proof set: the
/// recipient's effective posture is `hybrid` or `pq`, or the signer's is `pq`.
///
/// Both documents are read through `resolver`'s cache. One that cannot be read
/// does not ask for a set: a set might be refused by the recipient, and one
/// proof is what it is sent today. It is logged with its DID, so that a refusal
/// can be explained.
pub(crate) async fn needs_proof_set(
    resolver: Option<&DIDCacheClient>,
    signer: &str,
    recipient: Option<&str>,
) -> bool {
    if let Some(recipient) = recipient
        && matches!(
            posture_of(resolver, recipient, "recipient").await,
            Some(CryptoPosture::Hybrid | CryptoPosture::Pq)
        )
    {
        return true;
    }
    posture_of(resolver, signer, "signer").await == Some(CryptoPosture::Pq)
}

/// The effective posture `did`'s document declares; `None`, logged, when the
/// document cannot be read.
async fn posture_of(
    resolver: Option<&DIDCacheClient>,
    did: &str,
    party: &'static str,
) -> Option<CryptoPosture> {
    // Its document declares nothing.
    if did.starts_with("did:key:") {
        return Some(CryptoPosture::Classical);
    }
    let read = match resolver {
        None => Err("no DID resolver is configured".to_string()),
        Some(resolver) => {
            // Boxed: a resolution's future is large, and signing sits deep in
            // the stack of a request.
            match tokio::time::timeout(READ_TIMEOUT, Box::pin(resolver.resolve(did))).await {
                Ok(Ok(resolved)) => Ok(crypto_posture(&resolved.doc).effective),
                Ok(Err(e)) => Err(e.to_string()),
                Err(_) => Err(format!("no answer in {READ_TIMEOUT:?}")),
            }
        }
    };
    read.inspect_err(|error| {
        tracing::debug!(
            %did,
            party,
            %error,
            "the DID document could not be read, so its cryptographic posture does not ask for \
             a proof set; a party that is hybrid or post-quantum refuses one classical proof"
        );
    })
    .ok()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use affinidi_did_resolver_cache_sdk::config::DIDCacheConfigBuilder;
    use affinidi_secrets_resolver::secrets::Secret;
    use serde_json::json;

    /// A resolver holding, in its cache, a document per `(did, posture)`: the
    /// key roles and the ML-DSA-65 key a `hybrid` or `pq` identity publishes,
    /// or one classical key for `None`.
    pub(crate) async fn resolver_with(documents: &[(&str, Option<&str>)]) -> DIDCacheClient {
        let mut resolver = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
            .await
            .expect("resolver");
        for (did, posture) in documents {
            let mut keys = vec![Secret::generate_ed25519(
                Some(&format!("{did}#a")),
                Some(&[1; 32]),
            )];
            if posture.is_some() {
                keys.push(Secret::generate_ml_dsa_65(
                    Some(&format!("{did}#b")),
                    Some(&[2; 32]),
                ));
            }
            let ids: Vec<&str> = keys.iter().map(|k| k.id.as_str()).collect();
            let methods: Vec<_> = keys
                .iter()
                .map(|k| {
                    json!({
                        "id": k.id,
                        "type": "Multikey",
                        "controller": did,
                        "publicKeyMultibase": k.get_public_keymultibase().expect("multikey"),
                    })
                })
                .collect();
            let mut document = json!({
                "@context": ["https://www.w3.org/ns/did/v1"],
                "id": did,
                "verificationMethod": methods,
                "authentication": ids,
            });
            if let Some(posture) = posture {
                document["keyRoles"] = json!({ "operational": ids });
                document["cryptoPosture"] = json!(posture);
            }
            resolver
                .add_did_document(did, serde_json::from_value(document).expect("document"))
                .await;
        }
        resolver
    }

    #[tokio::test]
    async fn a_set_goes_only_where_one_proof_would_be_refused() {
        const CLASSICAL: &str = "did:web:classical.example";
        const HYBRID: &str = "did:web:hybrid.example";
        const PQ: &str = "did:web:pq.example";
        const KEY: &str = "did:key:z6MkiToqovww7vYtxm1xNM15u9JzqzUFZ1k7s7MazYJUyAxv";
        // `.invalid` never resolves.
        const UNREADABLE: &str = "did:web:nowhere.invalid";
        let resolver = resolver_with(&[
            (CLASSICAL, None),
            (HYBRID, Some("hybrid")),
            (PQ, Some("pq")),
        ])
        .await;
        for (signer, recipient, set) in [
            (HYBRID, Some(CLASSICAL), false),
            (HYBRID, Some(KEY), false),
            (HYBRID, Some(HYBRID), true),
            (HYBRID, Some(PQ), true),
            (HYBRID, Some(UNREADABLE), false),
            (HYBRID, None, false),
            (PQ, Some(CLASSICAL), true),
            (PQ, Some(UNREADABLE), true),
            (PQ, None, true),
            (UNREADABLE, Some(CLASSICAL), false),
            (UNREADABLE, Some(HYBRID), true),
        ] {
            assert_eq!(
                needs_proof_set(Some(&resolver), signer, recipient).await,
                set,
                "{signer} to {recipient:?}"
            );
        }
        assert!(!needs_proof_set(None, PQ, Some(HYBRID)).await);
    }
}
