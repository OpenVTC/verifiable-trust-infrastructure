//! Helpers for loading the VTA's own signing material and building
//! the sealed-transfer producer assertion.
//!
//! The provision-integration flow needs two of the VTA's Ed25519 keys:
//!   - `{vta_did}#key-0` — for the VC's Data-Integrity proof
//!   - `{vta_did}#sealed-transfer-0` — for the sealed-bundle producer
//!     assertion (distinct from `#key-0` so VC issuance and producer
//!     assertion can rotate independently)
//!
//! A key-role identity signs the VC with its `attestation` key and the
//! producer assertion with its `operational` key: the assertion is
//! operational material (VTI-KEY-082), and an `attestation` key signs nothing
//! but attestation artefacts (VTI-VTA-009). The producer-assertion signer is
//! gated on that before its key is loaded
//! ([`crate::operations::key_custody::require_own_operational_key`]).
//!
//! These are server-internal step, not actions attributable to the
//! user caller (who has already been authorised upstream). The
//! sealed-authority pattern in
//! [`crate::operations::internal_authority::InternalAuthority`] makes
//! the elevation explicit at the call site and unforgeable from outside
//! the operations layer. Both keys stay in custody: each signs through an
//! [`crate::operations::keys::InternalKeySigner`] and is never read out.

use crate::auth::AuthClaims;
use crate::error::AppError;
use crate::operations::internal_authority::InternalAuthority;
use vta_sdk::sealed_transfer::{
    AssertionProof, DidSignedAssertion, ProducerAssertion, template_bootstrap::VtaTrustBundle,
};

use super::ProvisionIntegrationDeps;

/// This VTA's keys by role, from its own `did:webvh` log or `did:webs` key
/// event log.
async fn provision_self_keys(
    state: &ProvisionIntegrationDeps,
    vta_did: &str,
) -> crate::self_keys::SelfKeys {
    crate::self_keys::self_keys(vta_did, Some(&state.webvh_ks), Some(&state.webs_ks)).await
}

/// The VTA's signing key (`{vta_did}#key-0` on a did:webvh), held in custody,
/// for the VtaAuthorization VC's Data-Integrity proof: it signs and is never
/// read out.
async fn load_vta_vc_issuance_signer<'a>(
    state: &'a ProvisionIntegrationDeps,
    vta_did: &str,
) -> Result<crate::operations::keys::InternalKeySigner<'a>, AppError> {
    // The key this VTA's own document lists for signing, stored under its
    // record id; the proof names the method the document gives it (VTI-KEY-150).
    let keys = provision_self_keys(state, vta_did).await;
    let signer = crate::operations::keys::get_key_signer_internal(
        &state.keys_ks,
        &state.imported_ks,
        &state.contexts_ks,
        &state.key_engine,
        &state.audit,
        InternalAuthority::new("provision-integration"),
        &keys.signing.record_id,
        "provision-integration-internal",
    )
    .await?;
    Ok(signer.with_verification_method(keys.signing.vm_id))
}

/// The task a provisioning answers, recorded with the authorization
/// credential when the attestation door signs it.
#[derive(Debug, Clone, Copy)]
pub(super) struct ProvisionOrigin<'a> {
    pub task: Option<&'a str>,
    pub id: Option<&'a str>,
}

impl<'a> ProvisionOrigin<'a> {
    fn originating(self) -> crate::operations::did_attest::Originating<'a> {
        crate::operations::did_attest::Originating {
            // Offline (`vta bootstrap provision-integration`) no document
            // carries the request; it is still provisioning.
            task: self
                .task
                .unwrap_or(vta_sdk::trust_tasks::TASK_PROVISION_INTEGRATION_0_5),
            id: self.id,
        }
    }
}

/// The attestation door's view of provisioning's stores.
async fn attest_deps<'a>(
    state: &'a ProvisionIntegrationDeps,
    vta_did: &str,
) -> crate::operations::did_attest::AttestDeps<'a> {
    crate::operations::did_attest::AttestDeps {
        keys_ks: &state.keys_ks,
        imported_ks: &state.imported_ks,
        internal_ks: &state.internal_ks,
        contexts_ks: &state.contexts_ks,
        acl_ks: &state.acl_ks,
        webvh_ks: &state.webvh_ks,
        webs_ks: &state.webs_ks,
        issued_credentials_ks: &state.issued_credentials_ks,
        engine: &state.key_engine,
        audit: &state.audit,
        own_dids: crate::operations::did_attest::own_dids_with(
            Some(vta_did),
            Some(&state.webvh_ks),
        )
        .await,
    }
}

/// `vta_sdk::provision_client::grant::SUPER_ADMIN_GRANT_RISK`, which this
/// crate's library cannot name (the SDK's `provision-client` feature is a
/// dev-dependency here); the test below holds the two equal.
const SUPER_ADMIN_GRANT_RISK: &str = "Until it is claimed or its claim deadline passes, \
    this setup key is a super-admin of the whole VTA: run the setup promptly, on a trusted host.";

/// The operator's way past a level-2 provisioning refusal: provisioning
/// signs the authorization credential as this VTA's own identity, which needs
/// `sign-attestation` for it, so only a super-admin provisions.
fn provisioning_refusal(
    refusal: crate::operations::did_attest::AttestRefusal,
    auth: &crate::auth::AuthClaims,
    vta_did: &str,
) -> AppError {
    use crate::operations::did_attest::AttestRefusal;
    match refusal {
        AttestRefusal::NotFound | AttestRefusal::PermissionDenied(_) => {
            AppError::Forbidden(format!(
                "provisioning an integration issues its authorization credential as this VTA's own \
                 identity ({vta_did}), which is at key assurance level 2 or 3, so the caller must \
                 hold sign-attestation for it (vta/dids/attest/0.1, VTI-VTA-009): an administrator \
                 with unrestricted act scope whose capabilities include sign-attestation. {} does \
                 not. Run the provisioning from a super-admin's session; for a setup DID \
                 scoped to one context, remove its grant (`pnm acl delete {did}`), start the \
                 setup again with a new setup key, since a DID whose grant was removed cannot be \
                 granted again, and give the new DID the super-admin form (no --contexts): `pnm \
                 acl create --did <new setup DID> --role admin --claim-by 1h`; or have a super-admin restore the capability \
                 to an entry it narrowed: `pnm acl update {did} --capabilities-all`. \
                 {SUPER_ADMIN_GRANT_RISK}",
                auth.did,
                did = auth.did
            ))
        }
        other => other.into_app_error(),
    }
}

/// Refuse, before anything is minted (R2.1), a provisioning whose caller the
/// attestation door would refuse: at level 2 or 3 the authorization
/// credential is an attestation artefact of this VTA's own identity, and the
/// caller must hold `sign-attestation` for it itself (vta/dids/attest/0.1,
/// *The VTA's own identity*). At level 1 the task does not apply
/// (VTI-KEY-195) and nothing changes.
pub(super) async fn require_attestation_authority(
    state: &ProvisionIntegrationDeps,
    auth: &crate::auth::AuthClaims,
    vta_did: &str,
    origin: ProvisionOrigin<'_>,
) -> Result<(), AppError> {
    let deps = attest_deps(state, vta_did).await;
    if !crate::operations::did_attest::is_key_role_identity(&deps, vta_did).await {
        return Ok(());
    }
    crate::operations::did_attest::preflight(
        &deps,
        auth,
        vta_did,
        origin.originating(),
        "provision-integration",
    )
    .await
    .map_err(|r| provisioning_refusal(r, auth, vta_did))
}

/// The `VtaAuthorizationCredential`, signed as this VTA. At level 2 or 3
/// through the attestation door, from `auth` (VTI-VTA-009); at level 1 with
/// the signing key, as before.
pub(super) async fn issue_authorization_credential(
    state: &ProvisionIntegrationDeps,
    auth: &crate::auth::AuthClaims,
    vta_did: &str,
    params: vta_sdk::provision_integration::credential::VtaAuthorizationParams,
    origin: ProvisionOrigin<'_>,
) -> Result<serde_json::Value, AppError> {
    let deps = attest_deps(state, vta_did).await;
    if crate::operations::did_attest::is_key_role_identity(&deps, vta_did).await {
        let vc = vta_sdk::provision_integration::credential::unsigned_vta_authorization_credential(
            vta_did,
            params,
            affinidi_time::now(),
        )
        .map_err(|e| AppError::Internal(format!("build VTA authorization VC: {e}")))?;
        let mut document = match serde_json::to_value(&vc) {
            Ok(serde_json::Value::Object(m)) => m,
            Ok(_) => return Err(AppError::Internal("the VC is not a JSON object".into())),
            Err(e) => return Err(AppError::Internal(format!("serialize VC: {e}"))),
        };
        // The unsigned credential states no proof; a serialiser that writes
        // the absent member as `null` would read as one.
        if document
            .get("proof")
            .is_some_and(serde_json::Value::is_null)
        {
            document.remove("proof");
        }
        let attested = crate::operations::did_attest::attest(
            &deps,
            auth,
            vta_did,
            vti_specs::vta::dids::attest::v0_1::ArtefactKind::Credential,
            document,
            Some(origin.originating()),
            "provision-integration",
        )
        .await
        .map_err(|r| provisioning_refusal(r, auth, vta_did))?;
        return Ok(attested.document);
    }
    let vc_issuer = load_vta_vc_issuance_signer(state, vta_did).await?;
    let vc =
        vta_sdk::provision_integration::credential::issue_vta_authorization_credential_with_signer(
            &vc_issuer, params,
        )
        .await
        .map_err(|e| AppError::Internal(format!("issue VTA authorization VC: {e}")))?;
    serde_json::to_value(&vc).map_err(|e| AppError::Internal(format!("serialize VC: {e}")))
}

/// Load `{vta_did}#sealed-transfer-0` for signing the sealed-transfer
/// producer assertion. The key is minted at VTA DID creation
/// (see `operations::did_webvh::create_did_webvh` + `is_vta_identity`).
/// A VTA missing this key is mis-provisioned — surface the error rather
/// than silently falling back to `#key-0`, which would hide the defect
/// and re-introduce the key-reuse we split out.
/// Held in custody: it signs the assertion and is never read out.
///
/// A key-role identity's is its `operational` key (VTI-KEY-082); never one of
/// its `attestation` keys (VTI-VTA-009).
pub(super) async fn load_vta_sealed_transfer_signer<'a>(
    state: &'a ProvisionIntegrationDeps,
    vta_did: &str,
) -> Result<crate::operations::keys::InternalKeySigner<'a>, AppError> {
    let keys = provision_self_keys(state, vta_did).await;
    let key = keys.sealed_transfer.clone().ok_or_else(|| {
        AppError::Internal(format!(
            "VTA '{vta_did}' lists no sealed-transfer key — re-bootstrap required"
        ))
    })?;
    sealed_transfer_signer(state, vta_did, &keys, &key.record_id).await
}

/// The signer of the producer assertion, from the record `record_id`, once
/// [`crate::operations::key_custody::require_own_operational_key`] has
/// admitted it: never one of `keys`' `attestation` keys, and, bound, only the
/// identity's own `operational` key.
async fn sealed_transfer_signer<'a>(
    state: &'a ProvisionIntegrationDeps,
    vta_did: &str,
    keys: &crate::self_keys::SelfKeys,
    record_id: &str,
) -> Result<crate::operations::keys::InternalKeySigner<'a>, AppError> {
    let authority = InternalAuthority::new("provision-integration");
    // The identity the records are named for: the VTA DID, or a did:scid
    // VTA's did:webvh log (VTI-KEY-161).
    let identity = record_id.split_once('#').map_or(vta_did, |(did, _)| did);
    crate::operations::key_custody::require_own_operational_key(
        &state.keys_ks,
        &state.audit,
        &authority.audit_actor(),
        record_id,
        identity,
        &keys.attestation,
        "provision-integration-internal",
    )
    .await?;
    let record_id = record_id.to_string();
    let signer = crate::operations::keys::get_key_signer_internal(
        &state.keys_ks,
        &state.imported_ks,
        &state.contexts_ks,
        &state.key_engine,
        &state.audit,
        authority,
        &record_id,
        "provision-integration-internal",
    )
    .await
    .map_err(|e| match e {
        AppError::NotFound(_) => AppError::Internal(format!(
            "this VTA holds no key record '{record_id}' for the key its own DID document \
             gives sealed-transfer assertions (its operational key, or a did:webvh VTA's \
             #sealed-transfer-0); the identity's keys are incomplete in this store, so nothing \
             is sealed"
        )),
        other => other,
    })?;
    // The assertion names the key's record id as its verification method,
    // as it always has.
    Ok(signer.with_verification_method(record_id))
}

/// Assemble the trust bundle shipped alongside every provisioning
/// payload: VTA DID, rendered DID document, and webvh log if we have
/// one on disk.
///
/// For `did:webvh:` VTAs the document is rendered from the locally-stored
/// `did.jsonl` — going to the network would fail any time the public
/// endpoint isn't reachable (offline bootstrap, pre-publication, or a
/// transient 5xx from the hosting webvh server) even though the VTA
/// already holds the authoritative log on disk. The public endpoint only
/// serves what the VTA itself produced; resolving locally keeps
/// provisioning self-contained.
///
/// For other methods (e.g. `did:key:` in dev mode) there is no log to
/// replay, so we fall back to the cache resolver — `did:key` is purely
/// local anyway, so this stays offline-safe.
pub(super) async fn load_vta_trust_bundle(
    state: &ProvisionIntegrationDeps,
    auth: &AuthClaims,
    vta_did: &str,
) -> Result<VtaTrustBundle, AppError> {
    #[cfg(feature = "webvh")]
    let vta_did_log = crate::webvh_store::get_did_log(&state.webvh_ks, vta_did).await?;
    #[cfg(not(feature = "webvh"))]
    let vta_did_log: Option<String> = None;

    // A did:webs VTA's document is derived from the key event log it holds,
    // as its host serves it: offline-safe, and right before its first-boot
    // publication too.
    let own_webs = if vta_did.starts_with("did:webs:") {
        crate::self_keys::own_document(vta_did, None, Some(&state.webs_ks)).await
    } else {
        None
    };
    let vta_did_document = match (&vta_did_log, own_webs) {
        (_, Some(document)) => document,
        #[cfg(feature = "webvh")]
        (Some(log), None) => {
            let mut webvh_state = didwebvh_rs::DIDWebVHState::default();
            let (log_entry, _meta) =
                webvh_state
                    .resolve_log(vta_did, log, None)
                    .await
                    .map_err(|e| {
                        AppError::Internal(format!(
                            "resolve VTA DID '{vta_did}' from local webvh log: {e}"
                        ))
                    })?;
            use didwebvh_rs::log_entry::LogEntryMethods;
            log_entry.get_did_document().map_err(|e| {
                AppError::Internal(format!(
                    "render VTA DID doc from local webvh log for '{vta_did}': {e}"
                ))
            })?
        }
        _ => {
            let resolver = state
                .did_resolver
                .as_ref()
                .ok_or_else(|| AppError::Internal("DID resolver not initialized".into()))?;
            let resolved = resolver
                .resolve(vta_did)
                .await
                .map_err(|e| AppError::Internal(format!("resolve VTA DID '{vta_did}': {e}")))?;
            // Asked before the caller's entry may be replaced; what is sealed
            // afterwards is given to it.
            crate::auth::standing::recheck(auth).await?;
            serde_json::to_value(&resolved.doc)
                .map_err(|e| AppError::Internal(format!("serialize VTA DID doc: {e}")))?
        }
    };

    Ok(VtaTrustBundle {
        vta_did: vta_did.to_string(),
        vta_did_document,
        vta_did_log,
    })
}

/// Sign the sealed-transfer producer assertion with the VTA's
/// purpose-specific Ed25519 key (`{vta_did}#sealed-transfer-0`).
///
/// Signed target: domain-tagged `client_x25519_pub || bundle_id` (v2: with
/// the SHA-256 of the holder's `kemKey` between them). The
/// domain tag (`"vta-sealed-transfer/v1\0"`) alone already prevents
/// signature replay into other signing contexts; separating this key
/// from `#key-0` adds defence-in-depth:
///   - a leak of one key doesn't void the other (VC issuance vs
///     producer assertion), and
///   - each can rotate independently (e.g. VC issuance eventually
///     moves to an HSM while sealed-transfer stays local for
///     throughput).
pub(super) async fn build_did_signed_assertion(
    signer: &crate::operations::keys::InternalKeySigner<'_>,
    client_x25519_pub: &[u8; 32],
    recipient: &vta_sdk::sealed_transfer::Recipient,
    bundle_id: [u8; 16],
) -> Result<ProducerAssertion, AppError> {
    use affinidi_data_integrity::signer::Signer as _;
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;

    let verification_method = signer.verification_method().to_string();
    let (vta_did, _) = verification_method
        .split_once('#')
        .ok_or_else(|| AppError::Internal("VTA signing key id missing fragment".into()))?;
    let vta_did = vta_did.to_string();

    // A v2 or v3 assertion binds the KEM key the bundle is sealed to as well,
    // under its own domain tag, so it cannot be lifted onto another suite.
    let to_sign = vta_sdk::sealed_transfer::verify::did_signed_message_for(
        recipient,
        client_x25519_pub,
        &bundle_id,
    );

    let signature = signer
        .sign(&to_sign)
        .await
        .map_err(|e| AppError::Internal(format!("sign the producer assertion: {e}")))?;

    Ok(ProducerAssertion {
        producer_did: vta_did.clone(),
        proof: AssertionProof::DidSigned(DidSignedAssertion {
            did: vta_did,
            signature_b64: B64URL.encode(signature),
            verification_method,
        }),
    })
}

#[cfg(all(test, feature = "webs"))]
mod tests {
    use super::*;

    /// #3382 review, L2: the SDK's runners recognise this refusal by its
    /// wording (`grant::is_attestation_refusal`) to print the super-admin
    /// grant; a reworded refusal would silently turn that off. Both refusals
    /// that reach the operator are pinned to the recogniser here.
    #[test]
    fn the_provisioning_refusal_is_recognised_by_the_sdk() {
        use crate::operations::did_attest::AttestRefusal;
        use vta_sdk::provision_client::grant;

        assert_eq!(SUPER_ADMIN_GRANT_RISK, grant::SUPER_ADMIN_GRANT_RISK);
        let auth = crate::test_support::super_admin_claims();
        for refusal in [
            AttestRefusal::NotFound,
            AttestRefusal::PermissionDenied("narrowed".into()),
        ] {
            let AppError::Forbidden(detail) =
                provisioning_refusal(refusal, &auth, "did:webvh:QmVta:vta.example")
            else {
                panic!("a provisioning refusal is Forbidden");
            };
            assert!(
                grant::is_attestation_refusal(&vta_sdk::error::VtaError::Forbidden(detail.clone())),
                "{detail}"
            );
            assert!(detail.contains(grant::SUPER_ADMIN_GRANT_RISK), "{detail}");
            assert!(
                detail.contains("for a setup DID scoped to one context"),
                "{detail}"
            );
        }
    }

    /// S6: a did:webs VTA provisions from its own key event log — its trust
    /// bundle is the document its log derives (offline, and before its
    /// first-boot publication), and the VC is signed by its attestation key
    /// and the sealed transfer by its operational key, by role, not by a webvh
    /// `#key-0` it does not have.
    #[tokio::test]
    async fn a_did_webs_vta_provisions_from_its_own_key_event_log() {
        let ts = crate::test_support::open_test_store().await;
        let (_, mut deps) = crate::test_support::bootstrap_test_vta(&ts).await;
        let (did, record) = crate::self_keys::tests::key_role_webs_record();
        crate::webs_store::put(&ts.webs_ks, &record).await.unwrap();
        deps.config.write().await.vta_did = Some(did.clone());
        // No network: the resolver must not be what answers.
        deps.did_resolver = None;

        let bundle = load_vta_trust_bundle(
            &deps,
            &crate::operations::internal_authority::claims_everywhere("internal:test"),
            &did,
        )
        .await
        .expect("bundle");
        assert_eq!(bundle.vta_did, did);
        assert!(bundle.vta_did_log.is_none());
        assert!(
            bundle.vta_did_document.get("keyRoles").is_some(),
            "{}",
            bundle.vta_did_document
        );

        let keys = provision_self_keys(&deps, &did).await;
        let ids =
            vta_sdk::node_keys::NodeKeyIds::from_document(&did, &bundle.vta_did_document).unwrap();
        assert_eq!(keys.signing.record_id, ids.signing);
        assert_eq!(
            keys.sealed_transfer.map(|k| k.record_id),
            Some(ids.authentication),
            "a key-role identity's sealed transfer is its operational key (VTI-KEY-082)"
        );
    }

    /// A VTA whose own identity is a key-role did:webs, minted as setup and a
    /// TEE first boot mint it (`create_own_identity`), its keys in custody.
    async fn own_key_role_webs_vta() -> (
        crate::test_support::TestStore,
        ProvisionIntegrationDeps,
        String,
        serde_json::Value,
    ) {
        let ts = crate::test_support::open_test_store().await;
        let (_, deps) = crate::test_support::bootstrap_test_vta(&ts).await;
        let (did, document) = give_own_key_role_webs(&deps).await;
        (ts, deps, did, document)
    }

    /// Replaces the identity of the VTA behind `deps` with a key-role did:webs.
    async fn give_own_key_role_webs(
        deps: &ProvisionIntegrationDeps,
    ) -> (String, serde_json::Value) {
        use crate::operations::did_webs::{OwnWebsIdentity, WebsDeps, create_own_identity};
        use affinidi_did_resolver_cache_sdk::{DIDCacheClient, config::DIDCacheConfigBuilder};

        let mut config = deps.config.read().await.clone();
        config.dids.webs_enabled = true;
        config.vta_did = None;
        let resolver = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
            .await
            .expect("resolver");
        let webs = WebsDeps {
            keys_ks: &deps.keys_ks,
            contexts_ks: &deps.contexts_ks,
            webvh_ks: &deps.webvh_ks,
            webs_ks: &deps.webs_ks,
            did_templates_ks: None,
            acl_ks: None,
            approvers: None,
            audit: &deps.audit,
            key_engine: &deps.key_engine,
            config: &config,
            did_resolver: &resolver,
            identity_secrets: None,
        };
        let created = create_own_identity(
            &webs,
            OwnWebsIdentity::new(
                "did:webvh:QmHost:host.example",
                "did.example.com",
                "cli:setup",
            ),
            "setup",
        )
        .await
        .expect("the VTA's own did:webs");
        let did = created.did.clone();
        deps.config.write().await.vta_did = Some(did.clone());
        let document = crate::self_keys::own_document(&did, None, Some(&deps.webs_ks))
            .await
            .expect("its own document");
        assert!(document.get("keyRoles").is_some(), "{document}");
        (did, document)
    }

    /// VTI-VTA-009, VTI-KEY-082: a key-role did:webs VTA signs its
    /// sealed-transfer producer assertion with its `operational` key, under
    /// the method its document gives that key, and never with its
    /// `attestation` key: the assertion verifies under the operational key the
    /// document publishes, and not under the attestation key.
    #[tokio::test]
    async fn vti_vta_009_a_key_role_vtas_sealed_transfer_assertion_is_signed_by_its_operational_key()
     {
        use vta_sdk::sealed_transfer::verify::verify_producer_assertion_with_pubkey;

        let (_ts, deps, did, document) = own_key_role_webs_vta().await;
        let ids = vta_sdk::node_keys::NodeKeyIds::from_document(&did, &document).unwrap();
        assert!(!ids.attestation.is_empty());
        assert!(!ids.attestation.contains(&ids.authentication));

        let signer = load_vta_sealed_transfer_signer(&deps, &did)
            .await
            .expect("the operational key, in custody");
        let client = [7u8; 32];
        let bundle_id = [3u8; 16];
        let assertion = build_did_signed_assertion(
            &signer,
            &client,
            &vta_sdk::sealed_transfer::Recipient::X25519(client),
            bundle_id,
        )
        .await
        .expect("assertion");
        let AssertionProof::DidSigned(proof) = &assertion.proof else {
            panic!("a DidSigned assertion: {assertion:?}");
        };
        assert_eq!(assertion.producer_did, did);
        assert_eq!(proof.verification_method, ids.authentication);
        assert!(!ids.attestation.contains(&proof.verification_method));

        let operational =
            vta_sdk::node_keys::ed25519_public_key(&did, &document, &ids.authentication)
                .expect("the operational key the document publishes");
        verify_producer_assertion_with_pubkey(&assertion, &client, &bundle_id, Some(&operational))
            .expect("verifies under the operational key");
        let attestation =
            vta_sdk::node_keys::ed25519_public_key(&did, &document, &ids.attestation[0])
                .expect("the attestation key the document publishes");
        assert!(
            verify_producer_assertion_with_pubkey(
                &assertion,
                &client,
                &bundle_id,
                Some(&attestation)
            )
            .is_err(),
            "the attestation key signed nothing here"
        );
    }

    /// VTI-VTA-009, VTI-KEY-082: the producer-assertion signer refuses an
    /// `attestation` key, audited: one the VTA's own document binds to
    /// `attestation` (a did:webs own identity's keys have no custodian
    /// record), and one a custodian record binds there.
    #[tokio::test]
    async fn vti_vta_009_the_sealed_transfer_signer_refuses_an_attestation_key() {
        use crate::operations::key_custody::{KEY_ROLE_USE_REFUSED_ACTION, is_key_role_refusal};
        use vta_key_roles::role_keys::{ExportPolicy, KeySlot, RoleBinding};

        let (ts, deps, did, _) = own_key_role_webs_vta().await;
        let keys = provision_self_keys(&deps, &did).await;
        let attestation = keys.signing.record_id.clone();
        assert!(keys.is_attestation(&attestation));
        let refusals = || async {
            ts.audit_ks
                .prefix_iter_raw("log:")
                .await
                .unwrap()
                .iter()
                .filter_map(|(_, v)| {
                    serde_json::from_slice::<
                        vta_sdk::protocols::audit_management::list::AuditLogEntry,
                    >(v)
                    .ok()
                })
                .filter(|e| e.action == KEY_ROLE_USE_REFUSED_ACTION && e.outcome == "denied")
                .count()
        };

        // By the document.
        let Err(err) = sealed_transfer_signer(&deps, &did, &keys, &attestation).await else {
            panic!("an attestation key is refused");
        };
        assert!(is_key_role_refusal(&err), "{err:?}");
        assert_eq!(refusals().await, 1);

        // By the custodian record, where the document is not what says so.
        let binding = RoleBinding {
            key_id: attestation.clone(),
            did: did.clone(),
            role: "attestation".into(),
            slot: KeySlot::Current,
            assurance_level: 2,
            export: ExportPolicy {
                never_exportable: true,
                in_backups: true,
            },
            preview_id: "p".into(),
            bound_at: 0,
        };
        deps.keys_ks
            .insert_raw(
                format!(
                    "{}{attestation}",
                    crate::operations::dids::role_keys::BINDING_PREFIX
                ),
                serde_json::to_vec(&binding).unwrap(),
            )
            .await
            .unwrap();
        let mut unlisted = keys.clone();
        unlisted.attestation.clear();
        let Err(err) = sealed_transfer_signer(&deps, &did, &unlisted, &attestation).await else {
            panic!("a bound attestation key is refused");
        };
        assert!(is_key_role_refusal(&err), "{err:?}");
        assert_eq!(refusals().await, 2);

        // The operational key it should use still signs.
        let operational = keys
            .sealed_transfer
            .clone()
            .expect("sealed-transfer key")
            .record_id;
        assert_eq!(operational, keys.authentication.record_id);
        sealed_transfer_signer(&deps, &did, &keys, &operational)
            .await
            .expect("the operational key signs it");
    }

    fn authorization_params() -> vta_sdk::provision_integration::credential::VtaAuthorizationParams
    {
        use vta_sdk::provision_integration::credential::{
            AdminOfClaim, VtaAuthorizationClaim, VtaAuthorizationParams,
        };
        VtaAuthorizationParams::new(VtaAuthorizationClaim {
            id: "did:key:z6MkAdmin".into(),
            admin_of: AdminOfClaim {
                vta: String::new(),
                context: "ctx".into(),
                role: "admin".into(),
            },
            operator_of: None,
        })
    }

    const NO_ORIGIN: ProvisionOrigin<'static> = ProvisionOrigin {
        task: None,
        id: None,
    };

    async fn audit_rows(
        ts: &crate::test_support::TestStore,
        action: &str,
    ) -> Vec<(String, Option<String>)> {
        ts.audit_ks
            .prefix_iter_raw("log:")
            .await
            .unwrap()
            .iter()
            .filter_map(|(_, v)| {
                serde_json::from_slice::<vta_sdk::protocols::audit_management::list::AuditLogEntry>(
                    v,
                )
                .ok()
            })
            .filter(|e| e.action == action)
            .map(|e| (e.outcome, e.detail))
            .collect()
    }

    /// VTI-VTA-009, VTI-KEY-103: at level 2 a key-role VTA signs the
    /// provisioning authorization credential through the attestation door,
    /// from its caller — a super-admin, which holds `sign-attestation` for the
    /// VTA's own identity by unrestricted act scope: every active attestation
    /// key signs (one proof object for one key, an array for more), the
    /// credential verifies against the VTA's own document, the signing is
    /// recorded without the document, and a `did.attest` row is written.
    #[tokio::test]
    async fn vti_vta_009_a_key_role_vta_signs_its_authorization_credential_through_the_door() {
        let (ts, deps, did, document) = own_key_role_webs_vta().await;
        let auth = crate::test_support::super_admin_claims();
        let origin = ProvisionOrigin {
            task: Some(vta_sdk::trust_tasks::TASK_PROVISION_INTEGRATION_0_5),
            id: Some("urn:uuid:provision-1"),
        };
        require_attestation_authority(&deps, &auth, &did, origin)
            .await
            .expect("a super-admin holds sign-attestation for the VTA's own identity");
        let vc = issue_authorization_credential(&deps, &auth, &did, authorization_params(), origin)
            .await
            .expect("signed through the door");

        let ids = vta_sdk::node_keys::NodeKeyIds::from_document(&did, &document).unwrap();
        let proofs: Vec<serde_json::Value> = match &vc["proof"] {
            serde_json::Value::Array(a) => {
                assert!(ids.attestation.len() > 1, "an array only for more keys");
                a.clone()
            }
            one @ serde_json::Value::Object(_) => {
                assert_eq!(ids.attestation.len(), 1, "one key, one proof object");
                vec![one.clone()]
            }
            other => panic!("no proof: {other}"),
        };
        for (proof, vm) in proofs.iter().zip(&ids.attestation) {
            assert_eq!(proof["verificationMethod"], serde_json::json!(vm));
            assert_eq!(proof["proofPurpose"], "assertionMethod");
        }
        let parsed: affinidi_vc::VerifiableCredential = serde_json::from_value(vc.clone()).unwrap();
        vta_sdk::provision_integration::credential::verify_vta_authorization_credential_against(
            &parsed,
            &did,
            &document,
            std::time::Duration::from_secs(60),
        )
        .expect("verifies against the VTA's own document");

        let records = ts
            .issued_credentials_ks
            .prefix_iter_raw("attest:")
            .await
            .unwrap();
        assert_eq!(records.len(), 1, "one record");
        let record: crate::operations::did_attest::AttestationRecord =
            serde_json::from_slice(&records[0].1).unwrap();
        assert_eq!(record.did, did);
        assert_eq!(record.caller, auth.did);
        assert_eq!(record.held_by, crate::operations::did_attest::HeldBy::Role);
        assert_eq!(
            record.originating_task.as_deref(),
            Some(vta_sdk::trust_tasks::TASK_PROVISION_INTEGRATION_0_5)
        );
        assert_eq!(
            record.originating_id.as_deref(),
            Some("urn:uuid:provision-1")
        );
        assert_eq!(record.proofs.len(), proofs.len());
        assert!(
            !String::from_utf8_lossy(&records[0].1).contains("credentialSubject"),
            "the record never holds the document"
        );
        let rows = audit_rows(&ts, "did.attest").await;
        assert_eq!(rows.len(), 1, "{rows:?}");
        assert_eq!(rows[0].0, "success");
    }

    /// The specification's *The VTA's own identity*, provisioning at level 2
    /// (VTI-VTA-009, Appendix C.2): a context administrator does not hold
    /// `sign-attestation` for the VTA's own identity, so it cannot provision an
    /// integration; it is refused before anything is minted, the refusal
    /// audited as `did.attest`, and the error names the way past it.
    #[tokio::test]
    async fn vti_vta_009_a_context_admin_cannot_provision_at_level_2() {
        let (ts, deps, did, _) = own_key_role_webs_vta().await;
        let admin = "did:key:z6MkContextAdmin";
        let entry = crate::acl::AclEntry::new(admin, crate::acl::Role::Admin, "did:key:zRoot")
            .with_contexts(vec!["ctx".into()]);
        crate::acl::store_acl_entry(&deps.acl_ks, &entry)
            .await
            .unwrap();
        let auth = crate::auth::AuthClaims {
            did: admin.into(),
            role: crate::acl::Role::Admin,
            allowed_contexts: vec!["ctx".into()],
            ..Default::default()
        };
        let err = require_attestation_authority(&deps, &auth, &did, NO_ORIGIN)
            .await
            .expect_err("refused at level 2");
        let AppError::Forbidden(message) = &err else {
            panic!("a refusal of authority: {err:?}");
        };
        assert!(message.contains("pnm acl update"), "{message}");
        assert!(message.contains("sign-attestation"), "{message}");
        let rows = audit_rows(&ts, "did.attest").await;
        assert_eq!(rows.len(), 1, "{rows:?}");
        assert_eq!(rows[0].0, "denied");
        // And the issuance itself refuses alike.
        assert!(matches!(
            issue_authorization_credential(&deps, &auth, &did, authorization_params(), NO_ORIGIN)
                .await,
            Err(AppError::Forbidden(_))
        ));
        assert!(
            ts.issued_credentials_ks
                .prefix_iter_raw("attest:")
                .await
                .unwrap()
                .is_empty(),
            "nothing signed, nothing recorded"
        );
    }

    /// VTI-VTA-009: the holder of a setup key hands its entry on as part of its
    /// own provisioning, and the authorization credential is signed on its
    /// authority: at level 2 it is given its bundle, for a rotation and for an
    /// integration alike. VTI-CLT-014: only an entry with a claim window can be
    /// handed on; any other is refused before anything is made.
    #[tokio::test]
    async fn vti_vta_009_a_holder_that_hands_its_entry_on_is_given_the_bundle_at_level_2() {
        use crate::acl::{AclEntry, Role, get_acl_entry, list_acl_entries, store_acl_entry};
        use crate::auth::standing::{ClaimsSource, with_dispatch};
        use vta_sdk::provision_integration::{
            AdminRotationAsk, BootstrapAsk, BootstrapRequest, DidTemplateRef, TemplateBootstrapAsk,
        };
        const CONTEXT: &str = "ctx1";
        let seed = [7u8; 32];
        let key = ed25519_dalek::SigningKey::from_bytes(&seed);
        let holder =
            affinidi_crypto::did_key::ed25519_pub_to_did_key(key.verifying_key().as_bytes());
        let admin_template = DidTemplateRef {
            name: "vta-admin".into(),
            vars: Default::default(),
        };
        let rotation = BootstrapAsk::AdminRotation(AdminRotationAsk {
            context_hint: Some(CONTEXT.into()),
            admin_template: admin_template.clone(),
            note: None,
        });
        let integration = BootstrapAsk::TemplateBootstrap(TemplateBootstrapAsk {
            context_hint: Some(CONTEXT.into()),
            template: DidTemplateRef {
                name: "didcomm-mediator".into(),
                vars: super::super::tests::mediator_template_vars(),
            },
            admin_template: Some(admin_template),
            note: None,
        });
        for claim_window in [false, true] {
            for ask in [&rotation, &integration] {
                let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
                let deps = ProvisionIntegrationDeps::from(&state);
                give_own_key_role_webs(&deps).await;
                crate::contexts::create_context(&deps.contexts_ks, CONTEXT, CONTEXT)
                    .await
                    .unwrap();
                let mut entry = AclEntry::new(&holder, Role::Admin, "test");
                if claim_window {
                    entry =
                        entry.with_claim_by(Some(vti_common::auth::session::now_epoch() + 3600));
                }
                store_acl_entry(&deps.acl_ks, &entry).await.unwrap();
                let ttl = std::time::Duration::from_secs(600);
                let request =
                    BootstrapRequest::sign(&seed, &holder, [3u8; 16], ttl, None, ask.clone())
                        .await
                        .unwrap()
                        .verify()
                        .unwrap();
                let auth = crate::messaging::auth::auth_from_did(
                    &holder,
                    &state.acl_ks,
                    &state.sessions_ks,
                )
                .await
                .unwrap();
                let asked = super::super::provision_integration(
                    &deps,
                    &auth,
                    super::super::ProvisionIntegrationParams {
                        origin_id: None,
                        origin_task: None,
                        request,
                        context: CONTEXT.into(),
                        admin_scope: vta_sdk::provision_integration::http::AdminScope::Context,
                        assertion_mode: super::super::AssertionMode::DidSigned,
                        vc_validity: None,
                    },
                );
                let entries = list_acl_entries(&deps.acl_ks).await.unwrap().len();
                let given =
                    with_dispatch(&state, ClaimsSource::Sender, &auth, Vec::new(), asked).await;
                let signed = deps
                    .issued_credentials_ks
                    .prefix_keys("attest:")
                    .await
                    .unwrap();
                // Without a claim window the entry cannot be handed on: refused
                // before anything is made, and the holder keeps it.
                if !claim_window {
                    let refused = given.err().expect("refused");
                    assert!(
                        matches!(&refused, AppError::Forbidden(m) if m.contains("--claim-by")),
                        "{refused:?}"
                    );
                    assert!(signed.is_empty());
                    let kept = get_acl_entry(&deps.acl_ks, &holder).await.unwrap();
                    assert!(kept.is_some());
                    let now = list_acl_entries(&deps.acl_ks).await.unwrap().len();
                    assert_eq!(now, entries, "no administrator was added");
                    continue;
                }
                let given = given.expect("the holder is given its bundle");
                assert!(!given.armored.is_empty());
                let mine = get_acl_entry(&deps.acl_ks, &holder).await.unwrap();
                assert!(mine.is_none(), "its entry went to the new administrator");
                let admin = get_acl_entry(&deps.acl_ks, &given.summary.admin_did).await;
                let admin = admin.unwrap().expect("the new administrator has an entry");
                assert!(!admin.is_suspended(), "and it confers authority");
                assert_eq!(signed.len(), 1, "one credential, signed once");
            }
        }
    }

    /// VTI-VTA-009, R2.1: provisioning's preflight selects the attestation
    /// keys too, so a VTA with none it can sign with (`noAttestationKey`) or
    /// one it lists but cannot use (`keyUnavailable`) refuses before the
    /// integration's keys and DID are minted, not after.
    #[tokio::test]
    async fn vti_vta_009_provisioning_preflight_refuses_without_a_usable_attestation_key() {
        let (ts, deps, did, document) = own_key_role_webs_vta().await;
        let auth = crate::test_support::super_admin_claims();
        require_attestation_authority(&deps, &auth, &did, NO_ORIGIN)
            .await
            .expect("a super-admin with a usable key passes");
        let ids = vta_sdk::node_keys::NodeKeyIds::from_document(&did, &document).unwrap();
        let attestation = ids.attestation[0].clone();

        // Retired: no active attestation key left (`noAttestationKey`).
        let mut record: crate::keys::KeyRecord = deps
            .keys_ks
            .get(crate::keys::store_key(&attestation))
            .await
            .unwrap()
            .unwrap();
        let held = record.clone();
        record.status = crate::keys::KeyStatus::Revoked;
        deps.keys_ks
            .insert(crate::keys::store_key(&attestation), &record)
            .await
            .unwrap();
        assert!(
            require_attestation_authority(&deps, &auth, &did, NO_ORIGIN)
                .await
                .is_err(),
            "no active attestation key"
        );

        // Listed but its record gone (`keyUnavailable`).
        deps.keys_ks
            .remove(crate::keys::store_key(&attestation))
            .await
            .unwrap();
        assert!(
            require_attestation_authority(&deps, &auth, &did, NO_ORIGIN)
                .await
                .is_err(),
            "an attestation key without its record"
        );
        let rows = audit_rows(&ts, "did.attest").await;
        assert_eq!(rows.len(), 2, "{rows:?}");
        assert!(rows.iter().all(|r| r.0 == "denied"), "{rows:?}");

        // Restored, it passes again.
        deps.keys_ks
            .insert(crate::keys::store_key(&attestation), &held)
            .await
            .unwrap();
        require_attestation_authority(&deps, &auth, &did, NO_ORIGIN)
            .await
            .expect("usable again");
    }

    /// VTI-VTA-009: an administrator whose own entry narrows its capabilities
    /// to leave out `sign-attestation` is refused, even with unrestricted act
    /// scope.
    #[tokio::test]
    async fn vti_vta_009_an_admin_narrowed_past_sign_attestation_is_refused() {
        let (_ts, deps, did, _) = own_key_role_webs_vta().await;
        let admin = "did:key:z6MkNarrowedAdmin";
        let entry = crate::acl::AclEntry::new(admin, crate::acl::Role::Admin, "did:key:zRoot")
            .with_capabilities(vec![crate::acl::Capability::Sign]);
        crate::acl::store_acl_entry(&deps.acl_ks, &entry)
            .await
            .unwrap();
        let auth = crate::auth::AuthClaims {
            did: admin.into(),
            role: crate::acl::Role::Admin,
            ..Default::default()
        };
        let err =
            issue_authorization_credential(&deps, &auth, &did, authorization_params(), NO_ORIGIN)
                .await
                .expect_err("refused");
        assert!(matches!(err, AppError::Forbidden(_)), "{err:?}");
    }

    /// Appendix C.2, *The VTA's own identity*: an `application` entry that
    /// reaches the VTA's own identity (act scope over its context: a grant
    /// does not make an identity reachable) and holds a grant for it, written
    /// by a super-admin, signs through the door; and the writer is checked again at each use: once
    /// the writer's entry is narrowed to a context, the same grant is refused
    /// (`permissionDenied`), and a context-scoped administrator's own token
    /// is refused for the own identity even with `sign-attestation` in its
    /// role.
    #[tokio::test]
    async fn c2_an_own_identity_grant_counts_only_while_its_writer_is_unrestricted() {
        use crate::operations::did_attest::{AttestRefusal, HeldBy, attest};
        let (_ts, deps, did, _) = own_key_role_webs_vta().await;
        let writer = "did:key:z6MkGrantWriter";
        crate::test_support::seed_acl_entry(&deps.acl_ks, writer, crate::acl::Role::Admin, vec![])
            .await;
        let app = "did:key:z6MkIssuingApp";
        let writer_entry = crate::acl::get_acl_entry(&deps.acl_ks, writer)
            .await
            .unwrap()
            .unwrap();
        let mut entry = crate::acl::AclEntry::new(app, crate::acl::Role::Application, writer)
            .with_contexts(vec!["vta".into()]);
        entry.attestation_grants = vec![crate::acl::AttestationGrant::written_by_entry(
            did.clone(),
            &writer_entry,
        )];
        crate::acl::store_acl_entry(&deps.acl_ks, &entry)
            .await
            .unwrap();
        let auth = crate::auth::AuthClaims {
            did: app.into(),
            role: crate::acl::Role::Application,
            allowed_contexts: vec!["vta".into()],
            ..Default::default()
        };
        let document = |did: &str| {
            serde_json::json!({
                "@context": ["https://www.w3.org/ns/credentials/v2"],
                "type": ["VerifiableCredential"],
                "issuer": did,
                "credentialSubject": { "id": "did:key:z6MkHolder" },
            })
            .as_object()
            .unwrap()
            .clone()
        };
        let attest_deps = attest_deps(&deps, &did).await;
        let kind = vta_sdk::specs::vta::dids::attest::v0_1::ArtefactKind::Credential;
        let attested = attest(
            &attest_deps,
            &auth,
            &did,
            kind,
            document(&did),
            None,
            "test",
        )
        .await
        .expect("a grant a super-admin wrote");
        assert!(attested.document.get("proof").is_some());
        let records = _ts
            .issued_credentials_ks
            .prefix_iter_raw("attest:")
            .await
            .unwrap();
        let record: crate::operations::did_attest::AttestationRecord =
            serde_json::from_slice(&records[0].1).unwrap();
        assert_eq!(
            record.held_by,
            HeldBy::Grant {
                granted_by: writer.into()
            }
        );

        // The writer narrowed to the VTA's own context, which it still reaches
        // but no longer holds unrestricted: the grant no longer counts.
        crate::acl::store_acl_entry(
            &deps.acl_ks,
            &writer_entry.clone().with_contexts(vec!["vta".into()]),
        )
        .await
        .unwrap();
        assert!(matches!(
            attest(
                &attest_deps,
                &auth,
                &did,
                kind,
                document(&did),
                None,
                "test"
            )
            .await,
            Err(AttestRefusal::PermissionDenied(_))
        ));
        // Nor does the writer itself, its role's sign-attestation reaching the
        // own identity only with unrestricted act scope.
        let narrowed = crate::auth::AuthClaims {
            did: writer.into(),
            role: crate::acl::Role::Admin,
            allowed_contexts: vec!["vta".into()],
            ..Default::default()
        };
        assert!(matches!(
            attest(
                &attest_deps,
                &narrowed,
                &did,
                kind,
                document(&did),
                None,
                "test"
            )
            .await,
            Err(AttestRefusal::PermissionDenied(_))
        ));
        // VTI-ACL-037 at use: unrestricted again, but narrowed past
        // sign-attestation, the writer confers nothing, so its grant does not
        // count.
        let narrowed_past = writer_entry
            .clone()
            .with_capabilities(vec![crate::acl::Capability::Sign]);
        crate::acl::store_acl_entry(&deps.acl_ks, &narrowed_past)
            .await
            .unwrap();
        assert!(matches!(
            attest(
                &attest_deps,
                &auth,
                &did,
                kind,
                document(&did),
                None,
                "test"
            )
            .await,
            Err(AttestRefusal::PermissionDenied(_))
        ));
    }

    /// The attestation door asked as `auth` to sign as `did`, answering how the
    /// caller held `sign-attestation` (from the record the door wrote).
    async fn attest_as(
        deps: &crate::operations::did_attest::AttestDeps<'_>,
        ts: &crate::test_support::TestStore,
        auth: &crate::auth::AuthClaims,
        did: &str,
    ) -> Result<crate::operations::did_attest::HeldBy, crate::operations::did_attest::AttestRefusal>
    {
        let document = serde_json::json!({
            "@context": ["https://www.w3.org/ns/credentials/v2"],
            "type": ["VerifiableCredential"],
            "issuer": did,
            "credentialSubject": { "id": "did:key:z6MkHolder" },
        })
        .as_object()
        .unwrap()
        .clone();
        let attested = crate::operations::did_attest::attest(
            deps,
            auth,
            did,
            vta_sdk::specs::vta::dids::attest::v0_1::ArtefactKind::Credential,
            document,
            None,
            "test",
        )
        .await?;
        let raw = ts
            .issued_credentials_ks
            .get_raw(format!("attest:{}", attested.record_id))
            .await
            .unwrap()
            .expect("the attestation record");
        let record: crate::operations::did_attest::AttestationRecord =
            serde_json::from_slice(&raw).unwrap();
        Ok(record.held_by)
    }

    /// VTI-ACL-111, VTI-ACL-112 at use, for the VTA's own identity and for an
    /// identity that is not its own (the same key-role identity, judged with no
    /// own DIDs, as a VTC's would be): an `initiator` entry's grant is honoured
    /// while the entry that wrote it is live and holds `sign-attestation` for
    /// the identity; it follows the writer through a rotation; it lapses when
    /// the writer is narrowed, expires or is removed, and stays dead when the
    /// writer's subject is enrolled again; and a grant with no writing entry
    /// is never honoured.
    #[tokio::test]
    async fn vti_acl_112_a_grant_is_judged_by_its_writing_entry_at_each_use() {
        use crate::acl::{AclEntry, AttestationGrant, Role};
        use crate::operations::did_attest::{AttestRefusal, HeldBy};
        let (ts, deps, did, _) = own_key_role_webs_vta().await;
        let summary = crate::operations::dids::get(
            crate::operations::dids::DidStores {
                keys_ks: &deps.keys_ks,
                contexts_ks: &deps.contexts_ks,
                webvh_ks: &deps.webvh_ks,
                webs_ks: &deps.webs_ks,
            },
            &crate::auth::AuthClaims {
                did: "did:key:zRoot".into(),
                role: Role::Admin,
                ..Default::default()
            },
            &did,
        )
        .await
        .unwrap()
        .expect("the identity");
        let context = summary.context_id.clone().expect("the identity's context");

        for own in [true, false] {
            let mut door = attest_deps(&deps, &did).await;
            if !own {
                door.own_dids.clear();
            }
            // The writer: unrestricted for the own identity, an administrator
            // of the identity's context otherwise.
            let writer_did = format!("did:key:z6MkWriter{own}");
            let writer_contexts = if own { vec![] } else { vec![context.clone()] };
            let writer = AclEntry::new(&writer_did, Role::Admin, "did:key:zRoot")
                .with_contexts(writer_contexts.clone());
            crate::acl::store_acl_entry(&deps.acl_ks, &writer)
                .await
                .unwrap();
            let grantee_did = format!("did:key:z6MkInitiator{own}");
            let mut grantee = AclEntry::new(&grantee_did, Role::Initiator, &writer_did)
                .with_contexts(vec![context.clone()]);
            grantee.attestation_grants =
                vec![AttestationGrant::written_by_entry(did.clone(), &writer)];
            crate::acl::store_acl_entry(&deps.acl_ks, &grantee)
                .await
                .unwrap();
            let auth = crate::auth::AuthClaims {
                did: grantee_did.clone(),
                role: Role::Initiator,
                allowed_contexts: vec![context.clone()],
                ..Default::default()
            };

            // VTI-ACL-111: an initiator entry's grant is honoured.
            assert_eq!(
                attest_as(&door, &ts, &auth, &did).await.unwrap(),
                HeldBy::Grant {
                    granted_by: writer_did.clone()
                },
                "own={own}"
            );

            // The writer rotates (VTI-ACL-052 item 1): the entry moves with its
            // id, and the grant follows it to the new subject.
            let rotated_did = format!("did:key:z6MkRotated{own}");
            let mut rotated = writer.clone();
            rotated.did = rotated_did.clone();
            crate::acl::store_acl_entry(&deps.acl_ks, &rotated)
                .await
                .unwrap();
            crate::acl::delete_acl_entry(&deps.acl_ks, &writer_did)
                .await
                .unwrap();
            assert_eq!(
                attest_as(&door, &ts, &auth, &did).await.unwrap(),
                HeldBy::Grant {
                    granted_by: rotated_did.clone()
                },
                "own={own}"
            );

            // Narrowed: for the own identity, to a context; otherwise, to a
            // context the identity is not in. Restored, it counts again: the
            // same entry, re-checked at each use.
            let narrowed = rotated.clone().with_contexts(vec![if own {
                context.clone()
            } else {
                "elsewhere".into()
            }]);
            crate::acl::store_acl_entry(&deps.acl_ks, &narrowed)
                .await
                .unwrap();
            assert!(
                matches!(
                    attest_as(&door, &ts, &auth, &did).await,
                    Err(AttestRefusal::PermissionDenied(_))
                ),
                "narrowed, own={own}"
            );
            crate::acl::store_acl_entry(&deps.acl_ks, &rotated)
                .await
                .unwrap();
            attest_as(&door, &ts, &auth, &did).await.expect("restored");

            // Expired.
            crate::acl::store_acl_entry(&deps.acl_ks, &rotated.clone().with_expires_at(Some(1)))
                .await
                .unwrap();
            assert!(
                matches!(
                    attest_as(&door, &ts, &auth, &did).await,
                    Err(AttestRefusal::PermissionDenied(_))
                ),
                "expired, own={own}"
            );

            // Removed, then its subject enrolled again with the same authority:
            // a new entry, so the grant never revives (VTI-ACL-087, 088).
            crate::acl::delete_acl_entry(&deps.acl_ks, &rotated_did)
                .await
                .unwrap();
            assert!(
                matches!(
                    attest_as(&door, &ts, &auth, &did).await,
                    Err(AttestRefusal::PermissionDenied(_))
                ),
                "removed, own={own}"
            );
            let reenrolled = AclEntry::new(&rotated_did, Role::Admin, "did:key:zRoot")
                .with_contexts(writer_contexts.clone());
            crate::acl::store_acl_entry(&deps.acl_ks, &reenrolled)
                .await
                .unwrap();
            assert!(
                matches!(
                    attest_as(&door, &ts, &auth, &did).await,
                    Err(AttestRefusal::PermissionDenied(_))
                ),
                "re-enrolled, own={own}"
            );

            // A grant with no writing entry (an offline writer) never counts,
            // even naming a live writer that holds the capability.
            let mut offline = grantee.clone();
            offline.attestation_grants =
                vec![AttestationGrant::new(did.clone(), rotated_did.clone())];
            crate::acl::store_acl_entry(&deps.acl_ks, &offline)
                .await
                .unwrap();
            assert!(
                matches!(
                    attest_as(&door, &ts, &auth, &did).await,
                    Err(AttestRefusal::PermissionDenied(_))
                ),
                "offline writer, own={own}"
            );
            // Restored through the write path (acl/update), by the re-enrolled
            // administrator: restating the grant the entry carries keeps it
            // unchanged, so that write is refused naming the two that work —
            // remove it, then state it anew — and after those it counts.
            let writer_auth = crate::auth::AuthClaims {
                did: rotated_did.clone(),
                role: Role::Admin,
                allowed_contexts: writer_contexts.clone(),
                ..Default::default()
            };
            let grant_writer = crate::operations::acl_v0_3::AttestationGrantWriter {
                stores: crate::operations::dids::DidStores {
                    keys_ks: &deps.keys_ks,
                    contexts_ks: &deps.contexts_ks,
                    webvh_ks: &deps.webvh_ks,
                    webs_ks: &deps.webs_ks,
                },
                own_dids: door.own_dids.clone(),
            };
            let write = |grants: Vec<AttestationGrant>| {
                crate::operations::acl::update_from_params(
                    &deps.acl_ks,
                    &deps.audit,
                    &deps.contexts_ks,
                    &writer_auth,
                    &grantee_did,
                    crate::operations::acl::UpdateAclParams {
                        attestation_grants: Some(grants),
                        ..crate::operations::acl::UpdateAclParams::unchanged()
                    },
                    Some(&grant_writer),
                    "test",
                )
            };
            let stated = || vec![AttestationGrant::written_by_entry(did.clone(), &reenrolled)];
            let refused = write(stated())
                .await
                .expect_err("restating a grant that is not honoured restores nothing");
            let message = refused.to_string();
            assert!(
                message.contains("VTI-ACL-112")
                    && message.contains(&format!(
                        "pnm acl update {grantee_did} --remove-attestation-grant {did}"
                    ))
                    && message.contains(&format!(
                        "pnm acl update {grantee_did} --attestation-grant {did}"
                    )),
                "own={own}: {message}"
            );
            write(Vec::new()).await.expect("removed");
            write(stated()).await.expect("stated anew");
            let held = crate::acl::get_acl_entry(&deps.acl_ks, &grantee_did)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                held.attestation_grants[0].writer_entry, reenrolled.entry_id,
                "own={own}"
            );
            assert_eq!(
                attest_as(&door, &ts, &auth, &did)
                    .await
                    .expect("stated anew"),
                HeldBy::Grant {
                    granted_by: rotated_did.clone()
                },
                "own={own}"
            );
        }
    }

    /// VTI-ACL-112, VTI-CLT-029: a grant follows its writer through a claim
    /// rotation to the successor (the same entry, `entryId` kept), and lapses
    /// when the successor does not hold `sign-attestation` for the identity.
    #[tokio::test]
    async fn vti_acl_112_a_grant_follows_its_writer_through_a_claim_rotation() {
        use crate::acl::{AclEntry, AttestationGrant, Role};
        use crate::operations::acl::{ClaimSuccessor, rotate_claim_onto};
        use crate::operations::did_attest::{AttestRefusal, HeldBy};
        let (ts, deps, did, _) = own_key_role_webs_vta().await;
        let door = attest_deps(&deps, &did).await;
        let far = crate::auth::session::now_epoch() + 3_600;

        for (n, successor_caps) in [(1, vec![]), (2, vec![crate::acl::Capability::Sign])] {
            let marked_did = format!("did:key:z6MkMarked{n}");
            let marked = AclEntry::new(&marked_did, Role::Admin, "did:key:zRoot")
                .with_expires_at(Some(far))
                .with_claim_by(Some(far - 60));
            crate::acl::store_acl_entry(&deps.acl_ks, &marked)
                .await
                .unwrap();
            let grantee_did = format!("did:key:z6MkGrantee{n}");
            let mut grantee = AclEntry::new(&grantee_did, Role::Application, &marked_did)
                .with_contexts(vec!["vta".into()]);
            grantee.attestation_grants =
                vec![AttestationGrant::written_by_entry(did.clone(), &marked)];
            crate::acl::store_acl_entry(&deps.acl_ks, &grantee)
                .await
                .unwrap();
            let auth = crate::auth::AuthClaims {
                did: grantee_did.clone(),
                role: Role::Application,
                allowed_contexts: vec!["vta".into()],
                ..Default::default()
            };
            attest_as(&door, &ts, &auth, &did)
                .await
                .expect("before the rollover");

            let successor_did = format!("did:key:z6MkSuccessor{n}");
            let marked_auth = crate::auth::AuthClaims {
                did: marked_did.clone(),
                role: Role::Admin,
                ..Default::default()
            };
            let written = rotate_claim_onto(
                &deps.acl_ks,
                &deps.audit,
                &deps.keys_ks,
                &deps.contexts_ks,
                &marked_auth,
                ClaimSuccessor {
                    did: successor_did.clone(),
                    role: Role::Admin,
                    label: None,
                    allowed_contexts: vec![],
                    capabilities: successor_caps.clone(),
                },
                "test",
                None,
            )
            .await
            .expect("the rollover");
            let successor = crate::acl::get_acl_entry(&deps.acl_ks, &written.did)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(successor.entry_id, marked.entry_id);
            assert_eq!(successor.claim_by, None);

            let held = attest_as(&door, &ts, &auth, &did).await;
            if successor_caps.is_empty() {
                assert_eq!(
                    held.unwrap(),
                    HeldBy::Grant {
                        granted_by: successor_did
                    }
                );
            } else {
                // Narrowed past sign-attestation, the successor confers nothing.
                assert!(
                    matches!(held, Err(AttestRefusal::PermissionDenied(_))),
                    "{held:?}"
                );
            }
        }
    }

    /// VTI-VTA-009 at the loaders: the internal signer refuses the VTA's own
    /// attestation key once a custodian record binds it, so no path but the
    /// door signs with it; the door still does.
    #[tokio::test]
    async fn vti_vta_009_the_issuer_loader_refuses_a_bound_attestation_key() {
        use vta_key_roles::role_keys::{ExportPolicy, KeySlot, RoleBinding};
        let (_ts, deps, did, _) = own_key_role_webs_vta().await;
        let keys = provision_self_keys(&deps, &did).await;
        let attestation = keys.signing.record_id.clone();
        let binding = RoleBinding {
            key_id: attestation.clone(),
            did: did.clone(),
            role: "attestation".into(),
            slot: KeySlot::Current,
            assurance_level: 2,
            export: ExportPolicy {
                never_exportable: true,
                in_backups: true,
            },
            preview_id: "p".into(),
            bound_at: 0,
        };
        deps.keys_ks
            .insert_raw(
                format!(
                    "{}{attestation}",
                    crate::operations::dids::role_keys::BINDING_PREFIX
                ),
                serde_json::to_vec(&binding).unwrap(),
            )
            .await
            .unwrap();
        let Err(err) = load_vta_vc_issuance_signer(&deps, &did).await else {
            panic!("an attestation key does not load");
        };
        assert!(
            crate::operations::key_custody::is_key_role_refusal(&err),
            "{err:?}"
        );
        issue_authorization_credential(
            &deps,
            &crate::test_support::super_admin_claims(),
            &did,
            authorization_params(),
            NO_ORIGIN,
        )
        .await
        .expect("the door admits a key bound to attestation of this identity");
    }
}

#[cfg(test)]
mod assertion_tests {
    use super::*;
    use vta_sdk::sealed_transfer::verify::{
        VerifiedAssertion, verify_producer_assertion_with_pubkey,
    };

    /// The producer assertion signed in custody verifies under the key's
    /// published public half, and binds the bundle it was made for.
    #[tokio::test]
    async fn a_custody_signed_producer_assertion_verifies_and_binds_its_bundle() {
        let ts = crate::test_support::open_test_store().await;
        let (vta_did, deps) = crate::test_support::bootstrap_test_vta(&ts).await;
        let signer = load_vta_sealed_transfer_signer(&deps, &vta_did)
            .await
            .expect("the sealed-transfer key, in custody");
        let client = [7u8; 32];
        let bundle_id = [3u8; 16];
        let assertion = build_did_signed_assertion(
            &signer,
            &client,
            &vta_sdk::sealed_transfer::Recipient::X25519(client),
            bundle_id,
        )
        .await
        .expect("assertion");
        assert_eq!(assertion.producer_did, vta_did);

        let AssertionProof::DidSigned(proof) = &assertion.proof else {
            panic!("a DidSigned assertion: {assertion:?}");
        };
        let record: vta_sdk::keys::KeyRecord = deps
            .keys_ks
            .get(crate::keys::store_key(&proof.verification_method))
            .await
            .unwrap()
            .expect("the key the assertion names");
        let public = vta_sdk::did_key::decode_ed25519_public_key_multibase(&record.public_key)
            .expect("an Ed25519 public key");

        let verified =
            verify_producer_assertion_with_pubkey(&assertion, &client, &bundle_id, Some(&public))
                .expect("verifies");
        assert!(
            matches!(verified, VerifiedAssertion::DidSignedVerified { .. }),
            "{verified:?}"
        );
        assert!(
            verify_producer_assertion_with_pubkey(&assertion, &client, &[4u8; 16], Some(&public))
                .is_err(),
            "the signature binds the bundle id"
        );
    }
}
