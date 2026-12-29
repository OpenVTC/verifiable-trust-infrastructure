//! Passkey login — DID-VM-resolved WebAuthn assertion verification.
//!
//! Wires the `vti-webauthn` crate into vta-service. Drives the
//! `vta/auth/passkey-login-{start,finish}/1.0` trust-task surface
//! (per `docs/05-design-notes/trust-task-uri-registry.md`).
//!
//! Distinct from [`crate::operations::passkey_vms`], which handles the
//! *enrolment* ceremony (adding a passkey VM to a DID document). This
//! module handles the *assertion* path — verifying that an inbound
//! WebAuthn assertion was produced by the key in a DID-resolved VM.

#![allow(dead_code)] // wired up incrementally; remove once handlers consume the operation.

use affinidi_did_common::Document;
use affinidi_did_resolver_cache_sdk::DIDCacheClient;
use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::auth::session::{Session, SessionState, delete_session};
use crate::error::AppError;
use crate::store::{KeyspaceHandle, ScanOpts};
use vta_sdk::did_scid::strip_src;
use vta_sdk::key_assurance::persona::persona_key_use;
use vta_sdk::trust_task_proof::{ProofPurpose, purpose::authorised_method};
use vti_webauthn::{
    ResolvedVm, ResolverError, VerifierConfig, VerifyError, VmResolver, multikey,
    payload::AssertionPayload, payload::VerifiedAssertion, verify_assertion,
};

/// Adapter that implements [`VmResolver`] over vta-service's existing
/// [`DIDCacheClient`].
///
/// Resolution path:
/// 1. Split `vm_url` into `did` + `#fragment`.
/// 2. Resolve the DID via the cache client.
/// 3. Take the VM listed under `authentication` whose `id` matches the
///    requested URL (absolute or `#fragment` form), unless it is marked as
///    revoked or expired.
/// 4. Decode `publicKeyMultibase` via
///    [`vti_webauthn::multikey::decode_multikey`].
/// 5. Return [`ResolvedVm`].
///
/// Only `publicKeyMultibase`-encoded VMs are supported in v0.1.
/// `publicKeyJwk`-only VMs are rejected as malformed — operators can
/// add JWK support in a v0.2 follow-up if a real-world DID method
/// emits them.
pub struct VtaVmResolver {
    did_resolver: DIDCacheClient,
}

impl VtaVmResolver {
    /// Construct a resolver over the supplied DID cache client.
    ///
    /// Typically the caller is `AppState::did_resolver` (Option-stripped
    /// at the call site — passkey login requires DID resolution to work
    /// and should be refused early if the resolver isn't configured).
    pub fn new(did_resolver: DIDCacheClient) -> Self {
        Self { did_resolver }
    }

    /// Refuse a method that the DID's document does not name as a passkey.
    ///
    /// A signature shows only that a P-256 key made it, and a DID may list one
    /// held in software. A passkey's method carries the name every enrolment
    /// derives from its credential, or the document binds it to the
    /// `authenticator` role.
    ///
    /// Both are what the document says of the key. `[webauthn.require]` asks
    /// for more.
    pub async fn require_passkey_method(
        &self,
        vm_url: &str,
        credential_id: &[u8],
    ) -> Result<(), ResolverError> {
        let (did, fragment) = vm_url.split_once('#').ok_or(ResolverError::NotFound)?;
        if fragment == fragment_for_credential(credential_id) {
            return Ok(());
        }
        let resolved = self
            .did_resolver
            .resolve(did)
            .await
            .map_err(|e| ResolverError::UnresolvableDid(format!("{e}")))?;
        // The document names its methods without a `did:scid` locator.
        if is_authenticator(&resolved.doc, &strip_src(vm_url)) {
            return Ok(());
        }
        Err(ResolverError::MalformedVm(
            "the method is not named after its credential and is not bound to the authenticator \
             role"
                .into(),
        ))
    }
}

/// The fragment an enrolment gives the verification method of `credential_id`:
/// `passkey-<base64url(sha256(credential_id))>`.
pub(crate) fn fragment_for_credential(credential_id: &[u8]) -> String {
    let hash = Sha256::digest(credential_id);
    format!("passkey-{}", URL_SAFE_NO_PAD.encode(hash))
}

/// Whether `document` binds `vm_url` to the `authenticator` role and no key to
/// any other, as a persona's document does for its passkeys (VTI-KEY-191).
fn is_authenticator(document: &Document, vm_url: &str) -> bool {
    serde_json::to_value(document)
        .ok()
        .and_then(|document| persona_key_use(&document, vm_url).ok())
        .is_some_and(|key_use| key_use.accepts_webauthn())
}

#[async_trait]
impl VmResolver for VtaVmResolver {
    async fn resolve_vm(&self, vm_url: &str) -> Result<ResolvedVm, ResolverError> {
        // 1. Split DID + fragment.
        let (did, _fragment) = vm_url.split_once('#').ok_or_else(|| {
            ResolverError::MalformedVm("verification_method URL must contain '#fragment'".into())
        })?;

        // 2. Resolve the DID.
        let resolved = self
            .did_resolver
            .resolve(did)
            .await
            .map_err(|e| ResolverError::UnresolvableDid(format!("{e}")))?;

        // 3. The VM must be one the DID lists under `authentication`, and not
        //    be marked as revoked or expired.
        let vm = authorised_method(&resolved.doc, did, vm_url, ProofPurpose::Authentication)
            .map_err(|_| ResolverError::NotFound)?;
        let expired = vm.expires.as_deref().is_some_and(|at| {
            affinidi_time::parse_rfc3339(at).map_or(true, |at| at <= affinidi_time::now())
        });
        if vm.revoked.is_some() || expired {
            return Err(ResolverError::NotFound);
        }

        // 4. Extract publicKeyMultibase and decode.
        let multibase_str = vm
            .property_set
            .get("publicKeyMultibase")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                ResolverError::MalformedVm(
                    "verification method has no publicKeyMultibase \
                     (only Multikey-encoded VMs are supported in v0.1)"
                        .into(),
                )
            })?;

        let (algorithm, public_key_bytes) = multikey::decode_multikey(multibase_str)?;

        Ok(ResolvedVm {
            algorithm,
            public_key_bytes,
            controller: vm.controller.to_string(),
        })
    }
}

/// Verify a passkey-login assertion against a DID-resolved VM and
/// return the authentication outcome.
///
/// The caller (the route handler for
/// `POST /auth/passkey-login/finish`) supplies the assertion bytes
/// (already base64url-decoded), the server-issued challenge nonce,
/// the resolver, and the verifier config. On success, the caller
/// issues a JWT against the verified DID via the existing session
/// machinery.
///
/// Thin pass-through to [`verify_assertion`]. Hosted in vta-service
/// so future policy hooks (audit log, telemetry, scope checks) have
/// a natural home that doesn't pollute the standalone crate.
pub async fn verify_passkey_login(
    payload: &AssertionPayload,
    expected_challenge: &[u8],
    resolver: &VtaVmResolver,
    config: &VerifierConfig,
) -> Result<VerifiedAssertion, VerifyError> {
    verify_assertion(payload, expected_challenge, resolver, config).await
}

/// Enumerate the passkey-eligible verification methods on a DID
/// document. A VM is considered passkey-eligible if its
/// `publicKeyMultibase` decodes via
/// [`vti_webauthn::multikey::decode_multikey`] as a supported
/// algorithm (P-256 in v0.1).
///
/// Returns a list of `(vm_url, credential_id)` pairs suitable for
/// `allow_credentials` in
/// [`vta_sdk::protocols::passkey_login::PasskeyLoginStartResponse`].
/// The `credential_id` is the VM fragment (everything after `#`) —
/// callers responsible for re-encoding as base64url for transmission.
///
/// **v0.1 limitation:** if a DID document stores credential_id bytes
/// separately from the VM, this enumeration misses them and
/// `allow_credentials` ends up empty. Browsers fall back to
/// discoverable credentials in that case, which works. Phase 3
/// hardening: extend the VM schema (or a sibling fjall keyspace) to
/// carry the credential_id bytes alongside the VM URL.
pub async fn enumerate_passkey_vms(
    resolver: &VtaVmResolver,
    did: &str,
) -> Result<Vec<PasskeyVmRef>, ResolverError> {
    // For now, return an empty list — the resolver doesn't expose a
    // "list all VMs on a DID" API. The Phase 3 hardening item will:
    // (a) add `list_vms(did)` to the VmResolver trait, returning
    //     all VMs with `publicKeyMultibase` set; OR
    // (b) thread the DID document through directly (the resolver
    //     already fetches it; pass a richer struct to the caller).
    //
    // For v0.1, returning empty means the browser uses
    // discoverable-credentials mode which works on every modern
    // platform.
    let _ = resolver;
    let _ = did;
    Ok(Vec::new())
}

/// One entry in the passkey-VM enumeration. Matches the shape of
/// `PasskeyLoginStartResponse.allow_credentials` after encoding.
pub struct PasskeyVmRef {
    pub vm_url: String,
    pub credential_id: Vec<u8>,
}

/// Set in the sessions keyspace once [`end_earlier_passkey_sessions`] has run.
const EARLIER_PASSKEY_SESSIONS_ENDED: &str = "earlier_passkey_sessions_ended";

/// End, once, every session raised by a passkey before this version.
///
/// Earlier versions took any P-256 key the DID lists under `authentication` for
/// a passkey at sign-in. Such a session is `aal2` for as long as it is
/// refreshed, and its row names neither the key nor, in every version, whether
/// the passkey signed in or stepped up. So all of them end, and their holders
/// sign in again. Sessions no passkey had a part in stay.
///
/// Call it before anything is served: a later sign-in must not be ended. The
/// marker is written last, so a run cut short is taken up again at the next
/// start. It also stays when an earlier version runs in between: sessions opened
/// there are not ended by a later start. Returns the number of sessions ended.
pub async fn end_earlier_passkey_sessions(sessions_ks: &KeyspaceHandle) -> Result<usize, AppError> {
    if sessions_ks
        .get_raw(EARLIER_PASSKEY_SESSIONS_ENDED)
        .await?
        .is_some()
    {
        return Ok(0);
    }
    let mut ended = 0;
    // In pages: one read of every session may exceed what a remote store
    // returns at once.
    let mut pages = sessions_ks.scan_pager(ScanOpts::new("session:", 512));
    loop {
        let page = pages.next_page().await?;
        if page.is_empty() {
            break;
        }
        for (_, row) in &page {
            // A row that does not read as a session authenticates nobody.
            let Ok(session) = serde_json::from_slice::<Session>(row) else {
                continue;
            };
            if session.state == SessionState::Authenticated
                && session.amr.iter().any(|method| method == "passkey")
            {
                delete_session(sessions_ks, &session.session_id).await?;
                ended += 1;
            }
        }
    }
    sessions_ks
        .insert_raw(EARLIER_PASSKEY_SESSIONS_ENDED, b"1".to_vec())
        .await?;
    Ok(ended)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::session::{
        get_session_by_refresh, list_sessions, store_refresh_index, store_session,
    };
    use crate::config::StoreConfig;
    use crate::store::Store;
    use affinidi_did_resolver_cache_sdk::config::DIDCacheConfigBuilder;
    use vti_webauthn::VerificationAlgorithm;

    async fn make_resolver() -> VtaVmResolver {
        // Use the in-process cache resolver with default config — handles
        // did:key locally without any network calls.
        let client = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
            .await
            .expect("did cache client");
        VtaVmResolver::new(client)
    }

    #[tokio::test]
    async fn rejects_vm_url_without_fragment() {
        let resolver = make_resolver().await;
        let err = resolver.resolve_vm("did:example:alice").await.unwrap_err();
        assert!(
            matches!(err, ResolverError::MalformedVm(ref s) if s.contains("fragment")),
            "got {err:?}"
        );
    }

    #[tokio::test]
    async fn surfaces_unresolvable_did() {
        let resolver = make_resolver().await;
        // did:web:nonexistent.invalid — fails DNS or HTTP at resolve time.
        let err = resolver
            .resolve_vm("did:web:nonexistent.invalid#passkey-abc")
            .await
            .unwrap_err();
        // Either UnresolvableDid (network/DID-method failure) or
        // MalformedVm (some resolvers reject before the network call) —
        // both indicate the DID couldn't yield a doc.
        assert!(
            matches!(
                err,
                ResolverError::UnresolvableDid(_) | ResolverError::MalformedVm(_)
            ),
            "got {err:?}"
        );
    }

    #[tokio::test]
    async fn rejects_did_key_without_a_passkey_vm() {
        let resolver = make_resolver().await;
        // did:key DIDs publish a single Ed25519 VM under fragment
        // matching the key. A passkey fragment won't be present.
        let err = resolver
            .resolve_vm(
                "did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH#nonexistent-passkey",
            )
            .await
            .unwrap_err();
        assert!(matches!(err, ResolverError::NotFound), "got {err:?}");
    }

    #[tokio::test]
    async fn resolves_did_key_default_vm() {
        // did:key publishes its single VM under the URL `<did>#<key>`.
        let resolver = make_resolver().await;

        // A known did:key for an Ed25519 key (not P-256 — so we expect
        // this to fail at the multikey decode step with "unsupported
        // multicodec" since v0.1 only supports P-256). The point of
        // this test is to confirm we DO reach the multikey decoder
        // (VM found, publicKeyMultibase extracted).
        let did = "did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH";
        let vm_url = format!("{did}#{}", &did[8..]);

        let err = resolver.resolve_vm(&vm_url).await.unwrap_err();
        assert!(
            matches!(err, ResolverError::MalformedVm(ref s) if s.contains("unsupported multicodec")),
            "got {err:?}"
        );
    }

    /// Trait-impl smoke: an explicit upcast confirms the type bound
    /// is satisfied. If the trait or method signature drifts in
    /// either crate, this test stops compiling.
    #[allow(clippy::needless_borrow)]
    #[tokio::test]
    async fn implements_vti_webauthn_resolver_trait() {
        let resolver = make_resolver().await;
        let _: &dyn VmResolver = &resolver;
        // Force algorithm enum into scope — guards against the enum
        // being renamed or its P256 variant being moved.
        let _ = VerificationAlgorithm::P256;
    }

    fn session(id: &str, amr: &[&str], acr: &str, deadline: Option<u64>) -> Session {
        Session {
            session_id: id.into(),
            did: "did:key:zHolder".into(),
            challenge: String::new(),
            state: SessionState::Authenticated,
            created_at: 1,
            last_seen: 1,
            refresh_token: Some(format!("refresh-{id}")),
            refresh_expires_at: Some(u64::MAX),
            tee_attested: false,
            amr: amr.iter().map(|m| m.to_string()).collect(),
            acr: acr.into(),
            acr_expires_at: deadline,
            token_id: None,
            session_pubkey_b58btc: None,
            not_after: None,
        }
    }

    async fn stored(ks: &KeyspaceHandle) -> Vec<String> {
        let mut ids: Vec<_> = list_sessions(ks)
            .await
            .unwrap()
            .into_iter()
            .map(|s| s.session_id)
            .collect();
        ids.sort();
        ids
    }

    /// The sessions a passkey raised end once: a run cut short is
    /// finished by the next, no other session ends, and nor does one opened
    /// afterwards.
    #[tokio::test]
    async fn earlier_passkey_sessions_end_once() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&StoreConfig {
            data_dir: dir.path().to_path_buf(),
        })
        .unwrap();
        let ks = store.keyspace(crate::keyspaces::SESSIONS).unwrap();
        let mut waiting = session("waiting", &["passkey"], "aal2", None);
        waiting.state = SessionState::ChallengeSent;
        for s in [
            session("end-1", &["passkey"], "aal2", None),
            session("end-2", &["passkey"], "aal2", None),
            session(
                "end-3-stepped-up-by-did",
                &["passkey", "did"],
                "aal2",
                Some(9),
            ),
            session("end-4-older-version", &["did", "passkey"], "aal2", None),
            session("keep-did", &["did"], "aal1", None),
            session(
                "end-5-stepped-up-by-passkey",
                &["did", "passkey"],
                "aal2",
                Some(9),
            ),
            session("keep-stepped-up-by-did", &["did"], "aal2", Some(9)),
            session("keep-no-methods", &[], "", None),
            waiting,
        ] {
            store_session(&ks, &s).await.unwrap();
            store_refresh_index(&ks, &format!("refresh-{}", s.session_id), &s.session_id)
                .await
                .unwrap();
        }
        // More than one page of them.
        for n in 0..600 {
            store_session(
                &ks,
                &session(&format!("many-{n}"), &["passkey"], "aal2", None),
            )
            .await
            .unwrap();
        }
        let kept = [
            "keep-did",
            "keep-no-methods",
            "keep-stepped-up-by-did",
            "waiting",
        ];

        // A run that stopped after its first session: no marker yet.
        delete_session(&ks, "end-1").await.unwrap();
        assert_eq!(end_earlier_passkey_sessions(&ks).await.unwrap(), 4 + 600);
        assert_eq!(stored(&ks).await, kept);
        for (id, refreshes) in [("end-2", false), ("keep-stepped-up-by-did", true)] {
            let found = get_session_by_refresh(&ks, &format!("refresh-{id}")).await;
            assert_eq!(found.unwrap().is_some(), refreshes, "{id}");
        }

        store_session(&ks, &session("later", &["passkey"], "aal2", None))
            .await
            .unwrap();
        assert_eq!(end_earlier_passkey_sessions(&ks).await.unwrap(), 0);
        assert!(stored(&ks).await.contains(&"later".to_string()));
    }
}
