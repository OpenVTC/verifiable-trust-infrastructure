//! Consumer-side verification of `SealedPayloadV1::TemplateBootstrap`
//! payloads.
//!
//! Closes the two verification gaps the security review flagged:
//!
//! - **VC verification at open time.** `TemplateBootstrapPayload::authorization`
//!   was previously stored as an opaque `serde_json::Value` with no
//!   caller invoking [`crate::provision_integration::credential::verify_vta_authorization_credential`]
//!   on install. The payload's own comment said "verified at bundle
//!   open; never re-verified after that" — but nothing actually
//!   verified it.
//! - **Pinned `vta_did` requirement.** The VTA's DID + document + log
//!   travel inside the bundle (`vta_trust`). Verifying the VC against
//!   the assertionMethod from *that same doc* is circular — an
//!   attacker who can mint a bundle (whose VC's issuer is attacker-
//!   controlled) can also replace the `vta_trust` with a doc that
//!   authenticates the VC. The caller must supply a pinned
//!   `expected_vta_did` out-of-band; we reject any payload whose
//!   `vta_trust.vta_did` or `admin_of.vta` disagrees, and work the document
//!   out from that DID: from its log, or from the `did:key` itself.
//!
//! Typestate pattern mirrors [`crate::provision_integration::request::BootstrapRequest::verify`]:
//! [`verify_template_bootstrap`] consumes the payload and returns a
//! [`VerifiedTemplateBootstrap`] that exposes the parsed
//! [`VtaAuthorizationClaim`]. Downstream install code only takes the
//! verified form — a call site that forgets to verify doesn't compile.

use affinidi_data_integrity::DataIntegrityProof;
use affinidi_vc::VerifiableCredential;
use chrono::Duration;
use serde_json::Value;

use crate::sealed_transfer::template_bootstrap::{
    TemplateBootstrapConfig, TemplateBootstrapPayload, VtaTrustBundle,
};

use super::ProvisionIntegrationError;
use super::credential::{VtaAuthorizationClaim, verify_vta_authorization_credential};

/// Verified form of [`TemplateBootstrapPayload`]. Only constructable
/// via [`verify_template_bootstrap`].
///
/// Downstream install code takes `&VerifiedTemplateBootstrap` (or
/// consumes `into_inner`) — the compile-time guarantee is that any
/// function accepting this type has received a payload whose VC
/// verified against the pinned VTA DID + issuer key.
pub struct VerifiedTemplateBootstrap {
    inner: TemplateBootstrapPayload,
    parsed_claim: VtaAuthorizationClaim,
    parsed_vc: VerifiableCredential,
}

impl VerifiedTemplateBootstrap {
    /// Parsed, typed view of `credentialSubject`.
    pub fn admin_claim(&self) -> &VtaAuthorizationClaim {
        &self.parsed_claim
    }

    /// The underlying VC, with its proof intact, for audit archival.
    pub fn credential(&self) -> &VerifiableCredential {
        &self.parsed_vc
    }

    /// Non-credential first-boot config (template outputs, VTA trust
    /// bundle, rendered DID document, …).
    pub fn config(&self) -> &TemplateBootstrapConfig {
        &self.inner.config
    }

    /// Private key material keyed by DID. `Zeroizing`-wrapped at rest
    /// inside [`crate::sealed_transfer::template_bootstrap::KeyPair`].
    pub fn secrets(
        &self,
    ) -> &std::collections::BTreeMap<
        String,
        crate::sealed_transfer::template_bootstrap::DidKeyMaterial,
    > {
        &self.inner.secrets
    }

    /// VTA trust material. Safe to consume after verification: `vta_did` is
    /// the pinned DID, and the document is the one that DID gives, not one
    /// that the bundle claims.
    pub fn vta_trust(&self) -> &VtaTrustBundle {
        &self.inner.config.vta_trust
    }

    /// Take ownership of the verified payload. Useful when the caller
    /// wants to re-emit (e.g. to archive) the unverified wire form.
    pub fn into_inner(self) -> TemplateBootstrapPayload {
        self.inner
    }
}

/// Whether any entry of a `did:webvh` log names witnesses, in whatever form. Their proofs are kept
/// beside the log and are not in a bundle, so such a log cannot be checked offline.
#[doc(hidden)] // For the CLIs, which say so before they check the rest.
pub fn names_witnesses(log: &str) -> bool {
    log.lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .any(|entry| {
            let witness = &entry["parameters"]["witness"];
            witness
                .as_object()
                .map_or(!witness.is_null(), |w| !w.is_empty())
        })
}

/// The DID document of `did` that a bundle's VC is judged by, worked out from the DID itself.
///
/// The document in the bundle proves nothing by itself: whoever makes a bundle can put any document
/// in it. A `did:webvh` names the first entry of its log, so the log in the bundle gives the
/// document, and a `did:key` is its own key. Nothing is fetched.
fn document_of(
    did: &str,
    trust: &VtaTrustBundle,
) -> Result<serde_json::Value, ProvisionIntegrationError> {
    let refused = |why: String| Err(ProvisionIntegrationError::InvalidClaim(why));
    if let Some(multikey) = did.strip_prefix("did:key:") {
        let id = format!("{did}#{multikey}");
        return Ok(serde_json::json!({
            "id": did,
            "verificationMethod": [{
                "id": id,
                "type": "Multikey",
                "controller": did,
                "publicKeyMultibase": multikey,
            }],
            "assertionMethod": [id],
            "authentication": [id],
        }));
    }
    if !did.starts_with("did:webvh:") {
        return refused(format!(
            "the DID document of {did} cannot be checked offline: only a did:webvh, by its log, \
             and a did:key can"
        ));
    }
    let Some(log) = trust.vta_did_log.as_deref() else {
        return refused(format!(
            "the bundle holds no DID log for {did}, so its DID document cannot be checked"
        ));
    };
    if names_witnesses(log) {
        return refused(format!(
            "the DID log of {did} names witnesses, whose proofs are not in the bundle, so it cannot \
             be checked"
        ));
    }
    let document = replay(did, log)?;
    if document.get("id").and_then(serde_json::Value::as_str) != Some(did) {
        return refused(format!("the DID log in the bundle is not the log of {did}"));
    }
    if document != trust.vta_did_document {
        return refused(format!(
            "the DID document in the bundle is not the one that the log of {did} gives"
        ));
    }
    Ok(document)
}

/// The document of the last entry of `log`, once every entry of it is verified as `did`'s.
fn replay(did: &str, log: &str) -> Result<serde_json::Value, ProvisionIntegrationError> {
    use didwebvh_rs::log_entry::LogEntryMethods;
    use std::task::{Context, Poll, Waker};

    let mut state = didwebvh_rs::DIDWebVHState::default();
    let resolving = std::pin::pin!(state.resolve_log(did, log, None));
    // Async in its signature only: the log is in memory, so it is ready at once.
    let Poll::Ready(resolved) = resolving.poll(&mut Context::from_waker(Waker::noop())) else {
        return Err(ProvisionIntegrationError::InvalidClaim(
            "the DID log in the bundle could not be read at once".into(),
        ));
    };
    let bad = |e: didwebvh_rs::DIDWebVHError| {
        ProvisionIntegrationError::InvalidClaim(format!(
            "the DID log in the bundle does not verify for {did}: {e}"
        ))
    };
    let (entry, metadata) = resolved.map_err(bad)?;
    if metadata.deactivated {
        return Err(ProvisionIntegrationError::InvalidClaim(format!(
            "{did} is deactivated"
        )));
    }
    entry.get_did_document().map_err(bad)
}

/// Verify a [`TemplateBootstrapPayload`] against a pinned `expected_vta_did`.
///
/// Order of checks (fail-closed — later checks depend on earlier ones):
///
/// 1. `vta_trust.vta_did == expected_vta_did` (pinned DID; rejects
///    bundles from attacker-controlled VTAs).
/// 2. `authorization` parses as a `VerifiableCredential` with type
///    `VtaAuthorizationCredential`.
/// 3. VC's `proof.verificationMethod` names a verification method
///    whose publicKey is present in `vta_trust.vta_did_document` (the
///    trust anchor we just pinned). Extract the Ed25519 pubkey bytes.
/// 4. VC proof verifies against that pubkey; `validFrom`/`validUntil`
///    fresh within `clock_skew`.
/// 5. `credentialSubject` parses as [`VtaAuthorizationClaim`].
/// 6. `claim.admin_of.vta == expected_vta_did` (defence-in-depth: the
///    claim must agree with both the pinned DID and the issuer DID —
///    prevents a VC issued by a different VTA being replayed into a
///    bundle whose `vta_trust` was swapped).
///
/// The VC is judged by the VTA's document as its DID gives it: for a `did:webvh` the log in the
/// bundle is replayed, and a bundle without it, with another DID's log or with another document
/// than the log gives is refused; a `did:key` is its own key. Any other DID method is refused,
/// because its document cannot be checked offline.
///
/// What an offline check does not see: that the log is an old one, which ends before a later key
/// change. A log that names witnesses is refused, because their proofs are not in the bundle.
///
/// Does **not** verify the sealed-bundle producer assertion — that's
/// [`crate::sealed_transfer::verify::verify_producer_assertion_with_pubkey`].
/// Call both at the consumer boundary.
pub fn verify_template_bootstrap(
    mut payload: TemplateBootstrapPayload,
    expected_vta_did: &str,
    clock_skew: Duration,
) -> Result<VerifiedTemplateBootstrap, ProvisionIntegrationError> {
    // (1) Pinned VTA DID check.
    if payload.config.vta_trust.vta_did != expected_vta_did {
        return Err(ProvisionIntegrationError::InvalidClaim(format!(
            "bundle vta_trust.vta_did '{}' does not match pinned expected_vta_did '{}'",
            payload.config.vta_trust.vta_did, expected_vta_did,
        )));
    }

    // The VTA's document, from its DID: never taken from the bundle as it is.
    let document = document_of(expected_vta_did, &payload.config.vta_trust)?;
    if expected_vta_did.starts_with("did:key:") {
        payload.config.vta_trust.vta_did_log = None;
    }
    payload.config.vta_trust.vta_did_document = document;

    // (2) Parse VC shape.
    let vc: VerifiableCredential = serde_json::from_value(payload.authorization.clone())
        .map_err(|e| ProvisionIntegrationError::Parse(format!("parse authorization VC: {e}")))?;

    // (3) Extract issuer pubkey from the trust-bundled DID document,
    //     matching the VM id named in the VC's proof.
    let proof_value = vc
        .proof
        .as_ref()
        .ok_or_else(|| ProvisionIntegrationError::BadProof("VC has no proof".into()))?;
    let proof: DataIntegrityProof = serde_json::from_value(proof_value.clone())
        .map_err(|e| ProvisionIntegrationError::BadProof(format!("parse VC proof: {e}")))?;
    let issuer_pubkey = extract_ed25519_pubkey_from_did_doc(
        &payload.config.vta_trust.vta_did_document,
        &proof.verification_method,
    )?;

    // (4) VC proof + validity window — typestate guarantees the claim
    //     was parsed too, so step (5) is the verified accessor, not a
    //     second-chance parse.
    let verified_vc = verify_vta_authorization_credential(&vc, &issuer_pubkey, clock_skew)?;
    let parsed_claim = verified_vc.claim().clone();

    // (6) Defence-in-depth: claim's own `admin_of.vta` must match the
    //     pinned DID too. An attacker who controls both the bundle
    //     and the VC but doesn't control the pinned DID can't rewrite
    //     this field without invalidating the proof.
    if parsed_claim.admin_of.vta != expected_vta_did {
        return Err(ProvisionIntegrationError::InvalidClaim(format!(
            "VC claim.admin_of.vta '{}' does not match pinned expected_vta_did '{}'",
            parsed_claim.admin_of.vta, expected_vta_did,
        )));
    }

    Ok(VerifiedTemplateBootstrap {
        inner: payload,
        parsed_claim,
        parsed_vc: vc,
    })
}

/// Walk a DID document's `verificationMethod` array looking for an entry
/// whose `id` matches `target_vm_id`. Returns the 32-byte Ed25519
/// public key extracted from `publicKeyMultibase`.
///
/// The VM id can be fully-qualified (`did:webvh:...#key-0`) or a
/// fragment-only suffix (`#key-0`) — both shapes appear in
/// verificationMethod entries produced by `didwebvh-rs` and the admin
/// rollover path.
fn extract_ed25519_pubkey_from_did_doc(
    doc: &Value,
    target_vm_id: &str,
) -> Result<[u8; 32], ProvisionIntegrationError> {
    let vms = doc
        .get("verificationMethod")
        .and_then(|v| v.as_array())
        .ok_or_else(|| {
            ProvisionIntegrationError::InvalidClaim(
                "vta_did_document has no verificationMethod array".into(),
            )
        })?;

    let target_fragment = target_vm_id.split_once('#').map(|(_, f)| f);

    for vm in vms {
        let id = vm.get("id").and_then(|v| v.as_str()).unwrap_or("");
        let id_fragment = id.split_once('#').map(|(_, f)| f);
        let matches =
            id == target_vm_id || (target_fragment.is_some() && target_fragment == id_fragment);
        if !matches {
            continue;
        }
        let mb = vm
            .get("publicKeyMultibase")
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                ProvisionIntegrationError::InvalidClaim(format!(
                    "verificationMethod '{id}' has no publicKeyMultibase"
                ))
            })?;
        return crate::did_key::decode_ed25519_public_key_multibase(mb).map_err(|e| {
            ProvisionIntegrationError::InvalidClaim(format!(
                "decode publicKeyMultibase for '{id}': {e}"
            ))
        });
    }

    Err(ProvisionIntegrationError::InvalidClaim(format!(
        "verificationMethod '{target_vm_id}' not found in vta_did_document"
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::did_key::ed25519_multibase_pubkey;
    use crate::provision_integration::credential::{
        AdminOfClaim, VtaAuthorizationParams, issue_vta_authorization_credential,
    };
    use crate::sealed_transfer::generate_ed25519_keypair;
    use affinidi_secrets_resolver::secrets::Secret;
    use didwebvh_rs::create::{CreateDIDConfig, create_did};
    use didwebvh_rs::parameters::Parameters;
    use didwebvh_rs::witness::{Witness, Witnesses};
    use didwebvh_rs::{DIDWebVHState, Multibase};
    use serde_json::{Value, json};
    use std::sync::Arc;

    /// A VTA as a test makes it, with what it puts in a bundle about itself.
    struct Vta {
        trust: VtaTrustBundle,
        key: [u8; 32],
        key_id: String,
        update: Secret,
        state: DIDWebVHState,
    }

    fn document(multikey: &str) -> Value {
        json!({
            "@context": ["https://www.w3.org/ns/did/v1"],
            "id": "{DID}",
            "verificationMethod": [{
                "id": "{DID}#key-0", "type": "Multikey", "controller": "{DID}",
                "publicKeyMultibase": multikey,
            }],
            "assertionMethod": ["{DID}#key-0"],
            "authentication": ["{DID}#key-0"],
        })
    }

    impl Vta {
        /// A `did:webvh` VTA with a real log.
        async fn webvh() -> Self {
            Self::webvh_with(None).await
        }

        async fn webvh_with(witness: Option<&Secret>) -> Self {
            let (key, public) = generate_ed25519_keypair();
            let mut update = Secret::generate_ed25519(None, None);
            let update_key = update.get_public_keymultibase().unwrap();
            update.id = format!("did:key:{update_key}#{update_key}");
            let mut config = CreateDIDConfig::builder()
                .address("https://vta.example/")
                .authorization_key(update.clone())
                .version_time((chrono::Utc::now() - Duration::hours(1)).fixed_offset())
                .did_document(document(&ed25519_multibase_pubkey(&public)));
            let mut parameters = Parameters {
                update_keys: Some(Arc::new(vec![Multibase::new(update_key)])),
                ..Default::default()
            };
            if let Some(witness) = witness {
                let id = witness.id.split('#').next().unwrap().to_string();
                parameters.witness = Some(Arc::new(Witnesses::Value {
                    threshold: 1,
                    witnesses: vec![Witness {
                        id: Multibase::new(id.clone()),
                    }],
                }));
                config = config.witness_secret(id, witness.clone());
            }
            let created = create_did(config.parameters(parameters).build().unwrap())
                .await
                .unwrap();
            let state = DIDWebVHState::from_log_entries(vec![created.log_entry().clone()]);
            let did = created.did().to_string();
            let mut vta = Self {
                key_id: format!("{did}#key-0"),
                trust: VtaTrustBundle {
                    vta_did: did,
                    vta_did_document: Value::Null,
                    vta_did_log: None,
                },
                key: *key,
                update,
                state,
            };
            vta.publish();
            vta
        }

        /// Take the log and the document from the state.
        fn publish(&mut self) {
            use didwebvh_rs::log_entry::LogEntryMethods;
            let entries = self.state.log_entries();
            let lines = entries
                .iter()
                .map(|e| serde_json::to_string(&e.log_entry).unwrap());
            self.trust.vta_did_log = Some(lines.collect::<Vec<_>>().join("\n"));
            let last = &entries.last().unwrap().log_entry;
            self.trust.vta_did_document = last.get_did_document().unwrap();
        }

        /// Replace `#key-0`, in a further entry of the log.
        async fn replace_key(&mut self) {
            let (key, public) = generate_ed25519_keypair();
            let did = self.trust.vta_did.clone();
            let text = document(&ed25519_multibase_pubkey(&public)).to_string();
            let document: Value = serde_json::from_str(&text.replace("{DID}", &did)).unwrap();
            self.state.validate().unwrap().assert_complete().unwrap();
            self.state
                .create_log_entry(None, &document, &Parameters::default(), &self.update)
                .await
                .unwrap();
            self.key = *key;
            self.publish();
        }

        fn did_key() -> Self {
            let (key, public) = generate_ed25519_keypair();
            let multikey = ed25519_multibase_pubkey(&public);
            let did = format!("did:key:{multikey}");
            Self {
                key_id: format!("{did}#{multikey}"),
                trust: VtaTrustBundle {
                    vta_did_document: json!({ "id": did }),
                    vta_did: did,
                    vta_did_log: None,
                },
                key: *key,
                update: Secret::generate_ed25519(None, None),
                state: DIDWebVHState::default(),
            }
        }

        /// What someone without the VTA's keys can make: its DID, with a document of their own.
        fn imitated(&self) -> Self {
            let (key, public) = generate_ed25519_keypair();
            let text = document(&ed25519_multibase_pubkey(&public)).to_string();
            let text = text.replace("{DID}", &self.trust.vta_did);
            Self {
                trust: VtaTrustBundle {
                    vta_did_document: serde_json::from_str(&text).unwrap(),
                    ..self.trust.clone()
                },
                key: *key,
                key_id: format!("{}#key-0", self.trust.vta_did),
                update: self.update.clone(),
                state: DIDWebVHState::default(),
            }
        }

        async fn payload(&self) -> TemplateBootstrapPayload {
            self.payload_claiming(&self.trust.vta_did).await
        }

        async fn payload_claiming(&self, vta: &str) -> TemplateBootstrapPayload {
            let mut secret = Secret::generate_ed25519(Some(&self.key_id), Some(&self.key));
            secret.id = self.key_id.clone();
            let params = VtaAuthorizationParams::new(VtaAuthorizationClaim {
                id: "did:key:zSubject".into(),
                admin_of: AdminOfClaim {
                    vta: vta.into(),
                    context: "prod-mediator".into(),
                    role: "admin".into(),
                },
                operator_of: None,
            });
            let vc = issue_vta_authorization_credential(&secret, params)
                .await
                .expect("issue VC");
            TemplateBootstrapPayload {
                authorization: serde_json::to_value(&vc).unwrap(),
                secrets: Default::default(),
                config: TemplateBootstrapConfig {
                    template_name: "didcomm-mediator".into(),
                    template_kind: "mediator".into(),
                    did_document: json!({ "id": "did:webvh:integration.example" }),
                    outputs: vec![],
                    vta_url: Some("https://vta.test".into()),
                    vta_trust: self.trust.clone(),
                },
            }
        }
    }

    fn verify(
        payload: TemplateBootstrapPayload,
        pinned: &str,
    ) -> Result<VerifiedTemplateBootstrap, ProvisionIntegrationError> {
        verify_template_bootstrap(payload, pinned, Duration::minutes(5))
    }

    /// The refusal of `payload` for `pinned`.
    fn refused(payload: TemplateBootstrapPayload, pinned: &str) -> String {
        match verify(payload, pinned) {
            Ok(_) => panic!("accepted"),
            Err(e) => e.to_string(),
        }
    }

    #[tokio::test]
    async fn a_payload_of_the_pinned_vta_verifies() {
        for vta in [Vta::webvh().await, Vta::did_key()] {
            let did = &vta.trust.vta_did;
            let verified = match verify(vta.payload().await, did) {
                Ok(verified) => verified,
                Err(e) => panic!("{did}: {e}"),
            };
            assert_eq!(&verified.admin_claim().admin_of.vta, did);
            // What it hands on is the document that the DID gives.
            let document = &verified.vta_trust().vta_did_document;
            assert_eq!(document["id"], json!(did));
            assert_eq!(document["assertionMethod"][0], json!(vta.key_id));
        }
    }

    #[tokio::test]
    async fn the_document_of_the_vta_has_to_be_the_one_its_did_gives() {
        for vta in [Vta::webvh().await, Vta::did_key()] {
            let did = &vta.trust.vta_did;
            let imitated = vta.imitated();
            assert!(imitated.trust.vta_did_log.is_some() == did.starts_with("did:webvh:"));
            let why = refused(imitated.payload().await, did);
            let expected = match did.starts_with("did:webvh:") {
                true => "is not the one that the log",
                false => "not found in vta_did_document",
            };
            assert!(why.contains(expected), "{why}");
        }
    }

    #[tokio::test]
    async fn the_log_has_to_be_there_and_be_the_vtas_own() {
        let vta = Vta::webvh().await;
        let did = vta.trust.vta_did.clone();
        let refused_with = async |log: Option<String>, document: Option<Value>| {
            let mut imitated = vta.imitated();
            imitated.trust.vta_did_log = log;
            if let Some(document) = document {
                imitated.trust.vta_did_document = document;
            }
            refused(imitated.payload().await, &did)
        };

        let why = refused_with(None, None).await;
        assert!(why.contains("holds no DID log"), "{why}");

        let other = Vta::webvh().await;
        let why = refused_with(
            other.trust.vta_did_log.clone(),
            Some(other.trust.vta_did_document.clone()),
        )
        .await;
        assert!(why.contains("does not verify"), "{why}");

        // Another log that names the DID in its document.
        let named = other.trust.vta_did_log.as_deref().unwrap();
        let named = named.replace(&format!("{}#", other.trust.vta_did), &format!("{did}#"));
        let named = named.replace(
            &format!("\"id\":\"{}\"", other.trust.vta_did),
            &format!("\"id\":\"{did}\""),
        );
        let why = refused_with(Some(named), None).await;
        assert!(why.contains("does not verify"), "{why}");

        for log in ["", "{}", "no log"] {
            let why = refused_with(Some(log.into()), None).await;
            assert!(why.contains("does not verify"), "{why}");
        }
    }

    /// The document is that of the last entry, so a replaced key signs no more.
    #[tokio::test]
    async fn a_key_that_the_log_replaced_is_refused() {
        let mut vta = Vta::webvh().await;
        let did = vta.trust.vta_did.clone();
        let before = vta.key;
        vta.replace_key().await;
        verify(vta.payload().await, &did).map(drop).unwrap();
        vta.key = before;
        let why = refused(vta.payload().await, &did);
        assert!(why.contains("proof"), "{why}");
    }

    /// The bundle does not carry the proofs of a log's witnesses.
    #[tokio::test]
    async fn a_log_that_names_witnesses_is_refused() {
        let mut witness = Secret::generate_ed25519(None, None);
        let key = witness.get_public_keymultibase().unwrap();
        witness.id = format!("did:key:{key}#{key}");
        let vta = Vta::webvh_with(Some(&witness)).await;
        let why = refused(vta.payload().await, &vta.trust.vta_did);
        assert!(why.contains("names witnesses"), "{why}");
    }

    /// Whichever entry names them, and whether or not the setting is well formed.
    #[tokio::test]
    async fn a_log_is_refused_by_any_entry_that_names_witnesses() {
        let mut vta = Vta::webvh().await;
        vta.replace_key().await;
        let log = vta.trust.vta_did_log.clone().unwrap();
        for setting in [
            json!({ "threshold": 1, "witnesses": [{ "id": "did:key:z6Mk" }] }),
            json!({ "threshold": 1, "witnesses": [] }),
            json!({ "threshold": "1", "witnesses": [{ "id": "did:key:z6Mk" }] }),
            json!({ "quorum": 1 }),
            json!(["did:key:z6Mk"]),
            json!("did:key:z6Mk"),
            json!(1),
        ] {
            for at in 0..2 {
                let mut lines: Vec<Value> = log
                    .lines()
                    .map(|line| serde_json::from_str(line).unwrap())
                    .collect();
                assert_eq!(lines.len(), 2);
                lines[at]["parameters"]["witness"] = setting.clone();
                let lines: Vec<String> = lines.iter().map(Value::to_string).collect();
                vta.trust.vta_did_log = Some(lines.join("\n"));
                let why = refused(vta.payload().await, &vta.trust.vta_did);
                assert!(why.contains("names witnesses"), "{setting} in {at}: {why}");
            }
        }
        // What says that there are none is no reason to refuse.
        for none in [json!({}), Value::Null] {
            let entry = json!({ "parameters": { "witness": none } });
            assert!(!names_witnesses(&entry.to_string()));
        }
        vta.trust.vta_did_log = Some(log);
        assert!(verify(vta.payload().await, &vta.trust.vta_did).is_ok());
    }

    #[tokio::test]
    async fn a_did_whose_document_cannot_be_checked_offline_is_refused() {
        for did in [
            "did:webs:vta.example:EAbc",
            "did:scid:vh:1:QmAbc?src=vta.example",
        ] {
            let mut vta = Vta::did_key().imitated();
            vta.trust.vta_did = did.into();
            let why = refused(vta.imitated().payload().await, did);
            assert!(why.contains("cannot be checked offline"), "{why}");
        }
    }

    #[tokio::test]
    async fn verify_rejects_mismatched_pinned_did() {
        let why = refused(Vta::did_key().payload().await, "did:key:zSomeoneElse");
        assert!(why.contains("does not match pinned"), "{why}");
    }

    /// The bundle and the pinned DID agree, but the VC's claim names another VTA.
    #[tokio::test]
    async fn verify_rejects_claim_vta_drift() {
        let vta = Vta::webvh().await;
        let payload = vta.payload_claiming("did:key:zAnother").await;
        let why = refused(payload, &vta.trust.vta_did);
        assert!(why.contains("claim.admin_of.vta"), "{why}");
    }

    #[tokio::test]
    async fn verify_rejects_unknown_verification_method() {
        let mut vta = Vta::webvh().await;
        vta.key_id = format!("{}#key-9", vta.trust.vta_did);
        let why = refused(vta.payload().await, &vta.trust.vta_did);
        assert!(why.contains("not found"), "{why}");
    }
}
