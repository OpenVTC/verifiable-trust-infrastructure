//! When a document carries one classical proof and when a proof set, by its
//! signer and its recipient.
//!
//! A recipient from before proof sets refuses one outright, and a single
//! classical proof is accepted by every recipient whose own posture asks for
//! no more. So a set goes out only where one proof would be refused and a set
//! is read ([`need_proof_sets`]; framework §4.7.4): to a recipient whose
//! document declares `pq`, to a `hybrid` one known to accept a set
//! ([`proof_set_peers`]), and from a signer that is `pq` itself.
//!
//! A reply is not decided here: a client of a DID publishing an ML-DSA
//! authentication key requires both proofs on it, so a reply always carries
//! both (`trust_tasks::own_reply_keys`).
//!
//! Only recipients are read here. What this VTA's own document asks for comes
//! from its own store, with the ids it signs under
//! (`own_identity::ReplyPqKey`).

use std::collections::HashSet;
use std::sync::{LazyLock, Mutex};
use std::time::Duration;

use affinidi_did_common::posture::{CryptoPosture, crypto_posture};
use affinidi_did_resolver_cache_sdk::DIDCacheClient;

use super::proof_set_peers;
use crate::store::KeyspaceHandle;

/// The longest a request waits for the documents of all its recipients, which
/// are read at the same time. A lookup that takes longer goes on without the
/// request ([`finish_in_background`]) and answers the next one from the
/// resolver's cache.
const READ_TIMEOUT: Duration = Duration::from_secs(2);

/// The longest a lookup goes on after the request that started it.
const BACKGROUND_TIMEOUT: Duration = Duration::from_secs(60);

/// Whether a document to each of `recipients` goes with a proof set. One
/// answer per recipient, in their order, all within [`READ_TIMEOUT`].
///
/// - `pq`: always. It cannot accept anything less.
/// - `hybrid`: once `peers` has it as one that accepts a set
///   ([`proof_set_peers`]). Until then it is sent one proof, because its
///   software may be from before proof sets and would refuse the array.
/// - `classical`: never, and what `peers` had of it is removed.
/// - Unreadable: if `peers` has it. Otherwise one proof, logged at warn with
///   the DID, because a hybrid recipient may refuse that.
pub(crate) async fn need_proof_sets(
    resolver: Option<&DIDCacheClient>,
    peers: Option<&KeyspaceHandle>,
    recipients: &[&str],
) -> Vec<bool> {
    futures_util::future::join_all(
        recipients
            .iter()
            .map(|did| needs_proof_set(resolver, peers, did)),
    )
    .await
}

async fn needs_proof_set(
    resolver: Option<&DIDCacheClient>,
    peers: Option<&KeyspaceHandle>,
    recipient: &str,
) -> bool {
    let posture = posture_of(resolver, recipient).await;
    if matches!(posture, Ok(CryptoPosture::Pq)) {
        return true;
    }
    let known = match peers {
        Some(peers) => proof_set_peers::is_known(peers, recipient).await,
        None => false,
    };
    match posture {
        Ok(CryptoPosture::Classical) => {
            if known && let Some(peers) = peers {
                proof_set_peers::drop_classical(peers, recipient).await;
            }
            false
        }
        Ok(_) => known,
        Err(_) if known => true,
        Err(error) => {
            tracing::warn!(
                did = %recipient,
                %error,
                "the recipient's DID document could not be read, so it is sent one classical \
                 proof; a hybrid recipient may refuse it"
            );
            false
        }
    }
}

/// The effective posture `did`'s document declares, or why it could not be
/// read within [`READ_TIMEOUT`].
pub(super) async fn posture_of(
    resolver: Option<&DIDCacheClient>,
    did: &str,
) -> Result<CryptoPosture, String> {
    // Its document declares nothing.
    if did.starts_with("did:key:") {
        return Ok(CryptoPosture::Classical);
    }
    let resolver = resolver.ok_or("no DID resolver is configured")?.clone();
    let owned = did.to_string();
    // Boxed: a resolution's future is large, and signing sits deep in the
    // stack of a request.
    let mut lookup = Box::pin(async move { resolver.resolve(&owned).await });
    match tokio::time::timeout(READ_TIMEOUT, &mut lookup).await {
        Ok(Ok(resolved)) => Ok(crypto_posture(&resolved.doc).effective),
        Ok(Err(e)) => Err(e.to_string()),
        Err(_) => {
            finish_in_background(did, lookup);
            Err(format!("no answer in {READ_TIMEOUT:?}"))
        }
    }
}

/// The DIDs whose lookup goes on in the background.
static IN_BACKGROUND: LazyLock<Mutex<HashSet<String>>> = LazyLock::new(Mutex::default);

/// Run `lookup`, a resolution of `did` a request stopped waiting for, to its
/// end, so that its document reaches the resolver's cache. The resolver drops
/// a lookup nobody waits for and caches nothing, so without this a host slower
/// than [`READ_TIMEOUT`] would never be read. One per DID: while one runs,
/// another is dropped.
fn finish_in_background<T: Send + 'static, E: std::fmt::Display + Send + 'static>(
    did: &str,
    lookup: impl Future<Output = Result<T, E>> + Send + 'static,
) {
    /// Frees the DID's place however its task ends.
    struct Place(String);
    impl Drop for Place {
        fn drop(&mut self) {
            in_background().remove(&self.0);
        }
    }
    if !in_background().insert(did.to_string()) {
        return;
    }
    let place = Place(did.to_string());
    tokio::spawn(async move {
        let did = &place.0;
        match tokio::time::timeout(BACKGROUND_TIMEOUT, lookup).await {
            Ok(Ok(_)) => tracing::debug!(%did, "a slow DID document was read"),
            Ok(Err(error)) => tracing::debug!(%did, %error, "a slow DID document was not read"),
            Err(_) => tracing::debug!(%did, "a slow DID document was given up on"),
        }
    });
}

fn in_background() -> std::sync::MutexGuard<'static, HashSet<String>> {
    IN_BACKGROUND.lock().unwrap_or_else(|p| p.into_inner())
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

    /// Answers `did:web` after `delay`, counting its lookups that began and
    /// that ended.
    struct Slow {
        delay: Duration,
        document: serde_json::Value,
        began: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        ended: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    }

    impl affinidi_did_resolver_cache_sdk::AsyncResolver for Slow {
        fn name(&self) -> &str {
            "slow"
        }
        fn resolve<'a>(
            &'a self,
            did: &'a affinidi_did_common::DID,
        ) -> std::pin::Pin<
            Box<dyn Future<Output = affinidi_did_resolver_cache_sdk::Resolution> + Send + 'a>,
        > {
            use std::sync::atomic::Ordering::SeqCst;
            Box::pin(async move {
                self.began.fetch_add(1, SeqCst);
                tokio::time::sleep(self.delay).await;
                self.ended.fetch_add(1, SeqCst);
                let mut document = self.document.clone();
                document["id"] = json!(did.to_string());
                Some(Ok(serde_json::from_value(document).expect("document")))
            })
        }
    }

    /// A resolver whose `did:web` host answers after `delay` with an empty
    /// document, and its counts of lookups begun and ended.
    async fn slow_host(
        delay: Duration,
    ) -> (
        DIDCacheClient,
        std::sync::Arc<std::sync::atomic::AtomicUsize>,
        std::sync::Arc<std::sync::atomic::AtomicUsize>,
    ) {
        let (began, ended) = (std::sync::Arc::default(), std::sync::Arc::default());
        let mut resolver = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
            .await
            .expect("resolver");
        resolver.set_resolver(
            affinidi_did_resolver_cache_sdk::MethodName::Web,
            Box::new(Slow {
                delay,
                document: json!({ "@context": ["https://www.w3.org/ns/did/v1"] }),
                began: std::sync::Arc::clone(&began),
                ended: std::sync::Arc::clone(&ended),
            }),
        );
        (resolver, began, ended)
    }

    /// A host slower than a request waits for is still read: its lookup goes
    /// on, once however many requests gave up on it, and answers the next.
    #[tokio::test(start_paused = true)]
    async fn a_slow_document_is_read_for_the_next_request() {
        use std::sync::atomic::Ordering::SeqCst;
        const SLOW: &str = "did:web:slow-host.example";
        let (resolver, began, ended) = slow_host(Duration::from_secs(5)).await;
        let at = tokio::time::Instant::now();
        let reads =
            futures_util::future::join_all((0..3).map(|_| posture_of(Some(&resolver), SLOW))).await;
        assert!(reads.iter().all(Result::is_err), "{reads:?}");
        assert_eq!(at.elapsed(), READ_TIMEOUT);
        assert!(in_background().contains(SLOW));

        tokio::time::sleep(Duration::from_secs(10)).await;
        assert_eq!(ended.load(SeqCst), 1);
        assert!(!in_background().contains(SLOW));
        let before = began.load(SeqCst);
        assert_eq!(
            posture_of(Some(&resolver), SLOW).await,
            Ok(CryptoPosture::Classical)
        );
        assert_eq!(began.load(SeqCst), before, "answered from the cache");
    }

    /// However many recipients a request has, their documents share one limit.
    #[tokio::test(start_paused = true)]
    async fn the_recipients_of_one_request_are_read_together() {
        let (resolver, ..) = slow_host(Duration::from_secs(30)).await;
        let dids: Vec<String> = (0..5)
            .map(|i| format!("did:web:slow-{i}.example"))
            .collect();
        let dids: Vec<&str> = dids.iter().map(String::as_str).collect();
        let at = tokio::time::Instant::now();
        assert_eq!(
            need_proof_sets(Some(&resolver), None, &dids).await,
            [false; 5]
        );
        assert_eq!(at.elapsed(), READ_TIMEOUT);
    }

    /// A `hybrid` recipient gets a set once it is known to accept one, a `pq`
    /// one always, a `classical` one never.
    #[tokio::test]
    async fn a_set_goes_only_where_one_proof_would_be_refused_and_a_set_is_read() {
        const CLASSICAL: &str = "did:web:classical.example";
        const HYBRID: &str = "did:web:hybrid.example";
        const PQ: &str = "did:web:pq.example";
        const KEY: &str = "did:key:z6MkiToqovww7vYtxm1xNM15u9JzqzUFZ1k7s7MazYJUyAxv";
        // `.invalid` never resolves.
        const UNREADABLE: &str = "did:web:nowhere.invalid";
        const ALL: [&str; 5] = [CLASSICAL, HYBRID, KEY, PQ, UNREADABLE];
        let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
        let peers = Some(&state.service_state_ks);
        let resolver = resolver_with(&[
            (CLASSICAL, None),
            (HYBRID, Some("hybrid")),
            (PQ, Some("pq")),
        ])
        .await;
        let resolver = Some(&resolver);
        let unknown = [false, false, false, true, false];
        assert_eq!(need_proof_sets(resolver, None, &ALL).await, unknown);
        assert_eq!(need_proof_sets(resolver, peers, &ALL).await, unknown);
        assert_eq!(need_proof_sets(None, peers, &[HYBRID]).await, [false]);

        // Each was `hybrid` when it was learned.
        for did in [CLASSICAL, HYBRID, UNREADABLE] {
            let then = resolver_with(&[(did, Some("hybrid"))]).await;
            let set = json!({ "proof": [
                { "cryptosuite": "eddsa-jcs-2022" },
                { "cryptosuite": "mldsa65-jcs-2024" },
            ]});
            assert!(proof_set_peers::learn(&state.service_state_ks, Some(&then), did, &set).await);
        }
        assert_eq!(
            need_proof_sets(resolver, peers, &ALL).await,
            [false, true, false, true, true]
        );
        // The one that became classical is no longer known, so it is asked
        // again if it is raised again.
        assert!(!proof_set_peers::is_known(&state.service_state_ks, CLASSICAL).await);
        assert!(proof_set_peers::is_known(&state.service_state_ks, HYBRID).await);
    }
}
