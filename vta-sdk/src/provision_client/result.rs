//! Typed view of a successful `provision-integration` round-trip.
//!
//! Wraps the opened [`TemplateBootstrapPayload`] alongside the wire-level
//! metadata (bundle id, digest) and the VTA's own [`ProvisionSummary`] so
//! callers can audit / persist without digging back into the raw payload.
//!
//! `Clone` is derived so the value can ride [`super::event::VtaEvent`] from
//! a background runner task back to the consumer's main loop without extra
//! indirection. The underlying [`TemplateBootstrapPayload`] zeroizes on
//! drop — clones hold their own copies but carry the same contract.

use serde_json::Value;

use crate::provision_integration::BootstrapRequest;
use crate::provision_integration::http::{ProvisionIntegrationResponse, ProvisionSummary};
use crate::provision_integration::payload::{
    DidKeyMaterial, TemplateBootstrapPayload, TemplateOutput,
};
use crate::sealed_transfer::template_bootstrap::{
    DidKeyMaterialV2, RoleKeyMaterial, TemplateBootstrapPayloadV2,
};
use crate::sealed_transfer::{
    OpenedBundle, PinnedOnlyPolicy, SealedPayloadV1, SealedTransferError, armor,
    open_requested_bundle,
};

use super::error::ProvisionError;

/// Result of a successful `provision-integration` round-trip.
#[derive(Debug, Clone)]
pub struct ProvisionResult {
    /// Hex-encoded `bundle_id` (16 bytes). Matches the nonce embedded in
    /// the original VP — useful for cross-checking audit logs.
    pub bundle_id_hex: String,
    /// SHA-256 digest of the armored ciphertext, as returned by the VTA.
    /// The local open already verified against this; downstream storage
    /// may record it for traceability.
    pub digest: String,
    /// Summary block the VTA includes on the response — `admin_did`,
    /// `integration_did`, `admin_rolled_over`, etc.
    pub summary: ProvisionSummary,
    /// Full payload. Private key material is zeroized on drop (via the
    /// payload's own impl).
    pub payload: TemplateBootstrapPayload,
}

impl ProvisionResult {
    /// Long-term admin DID the integration should authenticate as.
    /// Equals [`ProvisionSummary::client_did`] when no rollover happened,
    /// or the freshly-minted admin DID when
    /// [`ProvisionSummary::admin_rolled_over`] is `true`.
    pub fn admin_did(&self) -> &str {
        &self.summary.admin_did
    }

    /// The integration's own DID (rendered from the integration
    /// template). Always `Some(_)` when this `ProvisionResult` came
    /// from a `TemplateBootstrap` ask — `ProvisionResult` is only
    /// constructed by the `TemplateBootstrap` decode path, so callers
    /// can safely `.expect(...)` here in flows they know took the
    /// integration-mint route. The `Option` exists so the field can
    /// share a wire shape with the admin-only flows.
    pub fn integration_did(&self) -> Option<&str> {
        self.summary.integration_did.as_deref()
    }

    /// Private key material the integration needs to authenticate as its
    /// admin DID. Absent if the VTA didn't roll the admin over (legacy
    /// path) — in that case the integration reuses the setup DID's own
    /// private key.
    pub fn admin_key(&self) -> Option<&DidKeyMaterial> {
        self.payload.secrets.get(self.admin_did())
    }

    /// Private key material for the integration DID (the integration's
    /// own service identity). `None` when no integration DID was
    /// minted (e.g. the `AdminRotation` ask, though that flow does
    /// not produce a `ProvisionResult`).
    pub fn integration_key(&self) -> Option<&DidKeyMaterial> {
        self.payload.secrets.get(self.integration_did()?)
    }

    /// `did.jsonl` content for the integration DID when the integration
    /// template targets webvh. The integration writes this to its
    /// `/.well-known/did.jsonl` at startup. `None` when no integration
    /// DID exists.
    pub fn webvh_log(&self) -> Option<&str> {
        let integration_did = self.integration_did()?;
        self.payload
            .config
            .outputs
            .iter()
            .find_map(|out| match out {
                TemplateOutput::WebvhLog { did, log } if did == integration_did => {
                    Some(log.as_str())
                }
                _ => None,
            })
    }

    /// The `keri.cesr` key event stream of the integration DID when it is a
    /// `did:webs`: its key event log, from which its document derives. The
    /// VTA has already published it at the DID's host; there is no
    /// `did.jsonl` for such a DID, and [`Self::webvh_log`] is `None`.
    pub fn webs_keri_cesr(&self) -> Option<&str> {
        webs_keri_cesr(&self.payload.config.outputs, self.integration_did()?)
    }

    /// The authorization VC. Opaque JSON; archive for audit or feed to an
    /// `affinidi-vc` verifier if stronger checks are desired.
    pub fn authorization_vc(&self) -> &Value {
        &self.payload.authorization
    }

    /// REST URL for the VTA. `None` means the integration does not make
    /// outbound REST calls to this VTA (DIDComm-only deployment).
    /// Test-only accessor — production callers read the URL off the VTA
    /// session / persisted admin credential instead.
    #[cfg(test)]
    pub fn vta_url(&self) -> Option<&str> {
        self.payload.config.vta_url.as_deref()
    }
}

/// A provisioning result whose key material may include a signing key beyond
/// the primary one.
///
/// Separate from [`ProvisionResult`] rather than a change to it: that type's
/// `payload` field is public API a consumer in another repository already
/// reads, and widening its type would break them for a capability they have not
/// asked for. A consumer opts in by calling [`response_to_result_v2`].
///
/// **Both sealed variants arrive here as one shape.** A `TemplateBootstrap`
/// payload is lifted through [`DidKeyMaterialV2::from_v1`], so a caller that
/// has learned V2 never has to ask which variant it got — only whether any DID
/// carries extra keys, which is the question it actually has.
#[derive(Debug, Clone)]
pub struct ProvisionResultV2 {
    /// Hex-encoded `bundle_id` (16 bytes), matching the originating VP nonce.
    pub bundle_id_hex: String,
    /// SHA-256 digest of the armored ciphertext, as returned by the VTA.
    pub digest: String,
    /// Summary block the VTA includes on the response.
    pub summary: ProvisionSummary,
    /// Full payload, in the shape that can carry more than one signing key.
    ///
    /// For a key-role integration (a `TemplateBootstrapKeyRoles` bundle) the
    /// integration's entry here is [`RoleKeyMaterial::as_pair`]: its Ed25519
    /// `operational` key as `signing_key` and its X25519 `messaging` key as
    /// `ka_key`, so a consumer that reads the pair keeps working. The full
    /// set, roles included, is [`Self::role_keys`].
    pub payload: TemplateBootstrapPayloadV2,
    /// The integration's keys by role, when it was minted from a key-role
    /// template (level 2): only its `operational` and `messaging` keys, since
    /// its `attestation` and `update` keys never leave the VTA (VTI-VTA-033).
    /// `None` for every other bundle.
    pub role_keys: Option<RoleKeyMaterial>,
}

impl ProvisionResultV2 {
    /// Long-term admin DID the integration should authenticate as.
    pub fn admin_did(&self) -> &str {
        &self.summary.admin_did
    }

    /// The integration's own DID, rendered from the integration template.
    pub fn integration_did(&self) -> Option<&str> {
        self.summary.integration_did.as_deref()
    }

    /// Key material for the integration DID — the primary signing key, the
    /// key-agreement key, and any additional signing keys the template asked
    /// for.
    pub fn integration_key(&self) -> Option<&DidKeyMaterialV2> {
        self.payload.secrets.get(self.integration_did()?)
    }

    /// Key material for the admin DID, when the VTA rolled it over.
    pub fn admin_key(&self) -> Option<&DidKeyMaterialV2> {
        self.payload.secrets.get(self.admin_did())
    }

    /// `did.jsonl` content for the integration DID when its template targets
    /// webvh.
    pub fn webvh_log(&self) -> Option<&str> {
        let integration_did = self.integration_did()?;
        self.payload
            .config
            .outputs
            .iter()
            .find_map(|out| match out {
                TemplateOutput::WebvhLog { did, log } if did == integration_did => {
                    Some(log.as_str())
                }
                _ => None,
            })
    }

    /// The `keri.cesr` key event stream of the integration DID when it is a
    /// `did:webs` (see [`ProvisionResult::webs_keri_cesr`]).
    pub fn webs_keri_cesr(&self) -> Option<&str> {
        webs_keri_cesr(&self.payload.config.outputs, self.integration_did()?)
    }

    /// The integration's working secrets bundle, led by the key its DID
    /// document lists for authentication
    /// ([`DidKeyMaterialV2::secrets_bundle`]): what a host service stores and
    /// signs its Trust Tasks from. `None` when no integration DID was minted.
    pub fn integration_secrets_bundle(&self) -> Option<crate::did_secrets::DidSecretsBundle> {
        let document = &self.payload.config.did_document;
        if let Some(role_keys) = &self.role_keys {
            return Some(role_keys.secrets_bundle(document));
        }
        Some(self.integration_key()?.secrets_bundle(document))
    }

    /// The integration's keys by role, for a key-role integration (see
    /// [`Self::role_keys`]).
    pub fn integration_role_keys(&self) -> Option<&RoleKeyMaterial> {
        self.role_keys.as_ref()
    }

    /// The authorization VC. Opaque JSON.
    pub fn authorization_vc(&self) -> &Value {
        &self.payload.authorization
    }
}

/// The `keri.cesr` output for `did`, if the bundle carries one.
fn webs_keri_cesr<'a>(outputs: &'a [TemplateOutput], did: &str) -> Option<&'a str> {
    outputs.iter().find_map(|out| match out {
        TemplateOutput::WebsKeriCesr { did: d, keri_cesr } if d == did => Some(keri_cesr.as_str()),
        _ => None,
    })
}

/// As [`response_to_result`], but accepting **either** template-bootstrap
/// variant and returning the shape that can hold more than one signing key.
///
/// A consumer whose template may declare extra key slots calls this; one whose
/// template cannot keeps calling [`response_to_result`] and is unaffected. A
/// `TemplateBootstrap` payload lifts losslessly, so this is also the right call
/// for a consumer that simply wants one code path across both.
pub fn response_to_result_v2(
    seed: &[u8; 32],
    vp: &BootstrapRequest,
    response: ProvisionIntegrationResponse,
) -> Result<ProvisionResultV2, ProvisionError> {
    let (bundle_id_hex, digest, opened_payload) = open_provision_bundle(seed, vp, &response)?;

    let mut role_keys = None;
    let payload = match opened_payload {
        SealedPayloadV1::TemplateBootstrapV2(boxed) => *boxed,
        // A key-role integration (level 2). Refused unless it carries exactly
        // what a provisioning bundle may (VTI-VTA-033), and named for the DID
        // the summary says was minted, so a holder never installs role keys
        // for a DID it did not ask for.
        SealedPayloadV1::TemplateBootstrapKeyRoles(boxed) => {
            let p = *boxed;
            p.integration
                .check_deliverable()
                .map_err(ProvisionError::Armor)?;
            if response.summary.integration_did.as_deref() != Some(p.integration.did.as_str()) {
                return Err(ProvisionError::Armor(format!(
                    "the bundle's role keys are for {}, and the VTA's summary names {:?} as the \
                     integration DID",
                    p.integration.did, response.summary.integration_did
                )));
            }
            let mut secrets = p.secrets;
            let pair = p
                .integration
                .as_pair()
                .expect("check_deliverable holds the pair");
            secrets.insert(p.integration.did.clone(), pair);
            role_keys = Some(p.integration);
            TemplateBootstrapPayloadV2 {
                authorization: p.authorization,
                secrets,
                config: p.config,
            }
        }
        SealedPayloadV1::TemplateBootstrap(boxed) => {
            let v1 = *boxed;
            let mut secrets = std::collections::BTreeMap::new();
            for (did, material) in &v1.secrets {
                // Total — see `DidKeyMaterialV2::from_v1`. A V1 bundle that
                // opened before this variant existed must still open now: every
                // runner comes through here, so anything refused at this line is
                // refused for every existing VTA.
                secrets.insert(did.clone(), DidKeyMaterialV2::from_v1(material));
            }
            TemplateBootstrapPayloadV2 {
                authorization: v1.authorization,
                secrets,
                config: v1.config,
            }
        }
        _ => return Err(ProvisionError::WrongPayload),
    };

    Ok(ProvisionResultV2 {
        bundle_id_hex,
        digest,
        summary: response.summary,
        payload,
        role_keys,
    })
}

/// Decode the armor, check the bundle id against the VP nonce, and open.
///
/// Shared by every `response_to_result` entry point so the checks that make the
/// bundle trustworthy — the nonce binding, the digest pin and the suite — cannot
/// come to differ between them.
fn open_provision_bundle(
    seed: &[u8; 32],
    vp: &BootstrapRequest,
    response: &ProvisionIntegrationResponse,
) -> Result<(String, String, SealedPayloadV1), ProvisionError> {
    let (expected, opened) = open_provision_armor(seed, vp, response)?;
    Ok((
        hex_lower(&opened.bundle_id),
        expected.unwrap_or_default(),
        opened.payload,
    ))
}

/// Open the bundle in `response` with `seed`, the key `vp` was signed with,
/// under the suite `vp` asked for.
///
/// A VP that carried `kemKey` (`provision/integration/0.4`) asked for the
/// post-quantum sealed transfer v2, and a v1 bundle is then refused as
/// [`SealedTransferError::Downgrade`]: whoever relayed the request could have
/// stripped the key, so only the VP's own proof — which covers `kemKey` — says
/// what the holder asked for. A VP without one opens v1.
fn open_provision_armor(
    seed: &[u8; 32],
    vp: &BootstrapRequest,
    response: &ProvisionIntegrationResponse,
) -> Result<(Option<String>, OpenedBundle), ProvisionError> {
    let vp_nonce = decode_nonce_b64url(&vp.nonce).map_err(ProvisionError::Armor)?;
    let bundles =
        armor::decode(&response.bundle).map_err(|e| ProvisionError::Armor(e.to_string()))?;
    if bundles.len() != 1 {
        return Err(ProvisionError::Armor(format!(
            "expected exactly one armored bundle, found {}",
            bundles.len()
        )));
    }
    let bundle = &bundles[0];
    if bundle.bundle_id != vp_nonce {
        return Err(ProvisionError::Armor(
            "returned bundle_id does not match the VP nonce".into(),
        ));
    }

    // Decoded back to hex for the comparison: the pin travels as a multibase
    // multihash from 0.3 on, but the opener compares the hex it computes.
    // `None` is a real answer — the member is OPTIONAL, and a holder that does
    // not pin the bundle out of band sends no digest to check against.
    let expected = response
        .digest_multibase
        .as_deref()
        .map(crate::sealed_transfer::multibase_digest_to_hex)
        .transpose()
        .map_err(|e| ProvisionError::Armor(e.to_string()))?;

    if let Some(sent) = &vp.kem_key {
        let (_, pk) = crate::sealed_transfer::derive_xwing_keypair(seed);
        if pk.to_wire() != *sent {
            return Err(ProvisionError::Armor(
                "the VP's kemKey is not the one this seed derives — the bundle cannot be \
                 opened with this key"
                    .into(),
            ));
        }
    }
    if let Some(sent) = &vp.ml_kem_1024_key {
        let (_, pk) = crate::sealed_transfer::derive_mlkem1024_keypair(seed);
        if pk.to_wire() != *sent {
            return Err(ProvisionError::Armor(
                "the VP's mlKem1024Key is not the one this seed derives — the bundle cannot                  be opened with this key"
                    .into(),
            ));
        }
    }
    let suite = vp.requested_suite();
    let opened = open_requested_bundle(
        seed,
        suite,
        bundle,
        expected.as_deref(),
        PinnedOnlyPolicy::RequireOobDigest,
    )
    .map_err(|e| match e {
        SealedTransferError::Downgrade { got, .. } => ProvisionError::Armor(format!(
            "the request asked for a post-quantum (version {}) bundle and the VTA's \
             reply holds a version {got} one; refused, since a relay could have \
             stripped the request's KEM key",
            suite.version()
        )),
        other => ProvisionError::Open(other),
    })?;
    Ok((expected, opened))
}

/// Translate a [`ProvisionIntegrationResponse`] (from either DIDComm or
/// REST) into a [`ProvisionResult`]. Decodes the armored sealed bundle,
/// verifies the bundle id matches the originating VP nonce (so a swapped
/// bundle is rejected), opens the payload with the setup key's X25519
/// secret, and lifts the template-bootstrap payload into the result shape.
///
/// Shared by both transport runners — the wire payload is identical
/// across them.
pub fn response_to_result(
    seed: &[u8; 32],
    vp: &BootstrapRequest,
    response: ProvisionIntegrationResponse,
) -> Result<ProvisionResult, ProvisionError> {
    let (bundle_id_hex, digest, opened_payload) = open_provision_bundle(seed, vp, &response)?;

    let payload = match opened_payload {
        SealedPayloadV1::TemplateBootstrap(boxed) => *boxed,
        // A `TemplateBootstrapV2` bundle reaches here only when the VTA minted
        // a key this caller has no field to put. `WrongPayload` is right: the
        // caller asked for the shape it can install and got another, and
        // silently dropping the extra key would defeat the point of having
        // asked for it. `response_to_result_v2` is the call that takes both.
        _ => return Err(ProvisionError::WrongPayload),
    };

    Ok(ProvisionResult {
        bundle_id_hex,
        digest,
        summary: response.summary,
        payload,
    })
}

/// Translate a [`ProvisionIntegrationResponse`] from the
/// `BootstrapAsk::AdminRotation` flow into an
/// [`super::intent::AdminCredentialReply`].
///
/// Shared by both transport runners. Decodes the armored bundle, opens
/// the payload, and asserts it is a [`SealedPayloadV1::AdminRotation`]
/// — anything else is a wiring bug. The opaque VC + VTA trust bundle
/// inside the payload are dropped; consumers only need the rotated
/// admin DID + its private key for the long-term credential.
pub fn admin_rotation_response_to_reply(
    seed: &[u8; 32],
    vp: &BootstrapRequest,
    response: ProvisionIntegrationResponse,
) -> Result<super::intent::AdminCredentialReply, ProvisionError> {
    let (_, opened) = open_provision_armor(seed, vp, &response)?;

    let payload = match opened.payload {
        SealedPayloadV1::AdminRotation(boxed) => *boxed,
        _ => return Err(ProvisionError::WrongPayload),
    };

    Ok(super::intent::AdminCredentialReply {
        admin_did: payload.admin.did.clone(),
        admin_private_key_mb: payload.admin.signing_key.private_key_multibase.clone(),
    })
}

/// Decode a base64url-no-pad VP nonce string (as carried on
/// `BootstrapRequest::nonce`) back to the 16-byte sealed-bundle id.
///
/// Returns the raw bytes plus a one-line error string on failure.
#[allow(dead_code)] // wired up by the transport runners landing in subsequent tasks.
pub(crate) fn decode_nonce_b64url(s: &str) -> Result<[u8; 16], String> {
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
    let raw = B64URL
        .decode(s)
        .map_err(|e| format!("VP nonce base64url: {e}"))?;
    raw.try_into()
        .map_err(|_| "VP nonce must be 16 bytes".to_string())
}

pub(crate) fn hex_lower(bytes: &[u8]) -> String {
    const T: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(T[(b >> 4) as usize] as char);
        s.push(T[(b & 0xf) as usize] as char);
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provision_client::test_helpers::sample_provision_result;

    #[test]
    fn result_accessors_with_admin_rollover() {
        let r = sample_provision_result(true);
        assert_eq!(r.admin_did(), "did:key:z6MkAdmin");
        assert_eq!(
            r.integration_did(),
            Some("did:webvh:integration.example.com")
        );
        assert!(r.admin_key().is_some());
        assert!(r.integration_key().is_some());
        assert!(r.webvh_log().is_some());
        assert_eq!(r.vta_url(), Some("https://vta.example.com"));
    }

    #[test]
    fn result_accessors_without_admin_rollover_fall_back_to_client_did() {
        let r = sample_provision_result(false);
        assert_eq!(r.admin_did(), "did:key:z6MkSetup");
        assert!(r.admin_key().is_none());
        assert!(r.integration_key().is_some());
    }

    #[test]
    fn webvh_log_matches_integration_did_only() {
        let mut r = sample_provision_result(true);
        r.payload.config.outputs = vec![TemplateOutput::WebvhLog {
            did: "did:webvh:unrelated".into(),
            log: "noise".into(),
        }];
        assert!(r.webvh_log().is_none());
    }

    #[test]
    fn decode_nonce_b64url_round_trip() {
        use base64::Engine;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
        let bytes = [0xab; 16];
        let s = B64URL.encode(bytes);
        assert_eq!(decode_nonce_b64url(&s).unwrap(), bytes);
    }

    #[test]
    fn decode_nonce_b64url_rejects_wrong_length() {
        use base64::Engine;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
        let s = B64URL.encode([0u8; 8]);
        assert!(decode_nonce_b64url(&s).is_err());
    }

    #[test]
    fn hex_lower_matches_known_vector() {
        assert_eq!(hex_lower(&[0x00, 0xff, 0xab, 0x10]), "00ffab10");
    }
}
