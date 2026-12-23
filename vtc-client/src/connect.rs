//! Connecting to a community over the transport its DID document advertises.
//!
//! The workspace rule is TSP, then DIDComm, then HTTPS, and **the DID document
//! is authoritative for which a party speaks**: both sides' capability is read
//! from the advertised services, matched on service `type`, never on the `#id`
//! fragment and never on endpoint shape. [`VtcClient::connect_resolved`] is
//! that rule for a community:
//!
//! - `TSPTransport` advertised → a TSP session (the TSP leg of the one
//!   mediator socket, for an identity that holds a secrets bundle).
//! - Else `DIDCommMessaging` advertised → a DIDComm session.
//! - Else → signed documents posted to the `VTCRest` endpoint, when one is
//!   advertised (or given).
//!
//! A session that was advertised but could not be opened is an error, not a
//! downgrade: the community said it speaks TSP or DIDComm, so answering it
//! over HTTPS instead would be the bridge deciding the community's transport.
//! `TransportChoice::Rest` is the operator's explicit way to do that for a
//! diagnosis, and it says so in the error that recommends it.

use vta_sdk::did_secrets::DidSecretsBundle;
#[cfg(feature = "didcomm")]
use vta_sdk::session::{TransportChoice, VtaEndpoint};

#[cfg(feature = "didcomm")]
use crate::VtcClient;
use crate::{HolderKey, VtcError};

/// The identity a session client speaks as.
#[non_exhaustive]
pub enum SessionIdentity {
    /// An Ed25519 `did:key`, with its private key (multibase).
    DidKey {
        /// The DID.
        did: String,
        /// The Ed25519 private key, multibase-encoded.
        private_key_multibase: String,
    },
    /// A `did:webvh` (or other hosted DID) secrets bundle — what a persona
    /// minted by a VTA has: `#key-0` signs, `#key-1` decrypts.
    Bundle(DidSecretsBundle),
}

/// Written by hand so the private key never reaches a log: a derived `Debug`
/// would print it.
impl std::fmt::Debug for SessionIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::DidKey { did, .. } => f
                .debug_struct("DidKey")
                .field("did", did)
                .field("private_key_multibase", &"<redacted>")
                .finish(),
            Self::Bundle(bundle) => f
                .debug_struct("Bundle")
                .field("did", &bundle.did)
                .field("secrets", &bundle.secrets.len())
                .finish(),
        }
    }
}

impl SessionIdentity {
    /// The DID this identity speaks as.
    pub fn did(&self) -> &str {
        match self {
            Self::DidKey { did, .. } => did,
            Self::Bundle(bundle) => &bundle.did,
        }
    }

    /// The key that signs a document posted over HTTPS: the `did:key` itself,
    /// or, for a bundle, the one Ed25519 key it holds that the identity's own
    /// DID document lists under `authentication` and, at key level 2 or 3,
    /// binds to `operational` (VTI-KEY-087). The document is resolved through
    /// the process's shared DID resolver; [`Self::holder_key_in`] takes it
    /// from the caller.
    ///
    /// # Errors
    ///
    /// [`VtcError::Signing`] when the identity's DID document cannot be read,
    /// or the bundle holds no such key, or more than one: the choice is
    /// refused, never guessed.
    pub async fn holder_key(&self) -> Result<HolderKey, VtcError> {
        let signing =
            |e: vta_sdk::trust_task_sign::TrustTaskSignError| VtcError::Signing(e.to_string());
        match self {
            Self::DidKey {
                did,
                private_key_multibase,
            } => HolderKey::from_did_key(did, private_key_multibase.clone()).map_err(signing),
            Self::Bundle(bundle) => {
                let unresolved = |e: String| {
                    VtcError::Signing(format!(
                        "could not read the DID document of {} to choose its signing key: {e}",
                        bundle.did
                    ))
                };
                let resolver = vta_sdk::resolver::shared_did_resolver_from_env()
                    .await
                    .map_err(|e| unresolved(e.to_string()))?;
                let resolved = resolver
                    .resolve(&bundle.did)
                    .await
                    .map_err(|e| unresolved(e.to_string()))?;
                let document =
                    serde_json::to_value(&resolved.doc).map_err(|e| unresolved(e.to_string()))?;
                select_holder_key(bundle, &document)
            }
        }
    }

    /// [`Self::holder_key`] with the identity's DID `document` supplied by the
    /// caller, which resolves nothing: for a deployment that runs its own
    /// resolution, and for a test whose DID is not published. A `did:key`
    /// identity ignores `document`.
    ///
    /// # Errors
    ///
    /// As [`Self::holder_key`].
    pub fn holder_key_in(&self, document: &serde_json::Value) -> Result<HolderKey, VtcError> {
        match self {
            Self::DidKey {
                did,
                private_key_multibase,
            } => HolderKey::from_did_key(did, private_key_multibase.clone())
                .map_err(|e| VtcError::Signing(e.to_string())),
            Self::Bundle(bundle) => select_holder_key(bundle, document),
        }
    }
}

/// Choose the key a bundle signs documents with, from `document`, the current
/// DID document of the bundle's DID.
///
/// The SDK owns the rule, so this client and the session transports sign with
/// the same key ([`DidSecretsBundle::trust_task_signing_key_for`]): the key
/// `document` lists under `authentication` (a signed request is an
/// authentication, VTI-KEY-022) and, when the document separates its keys by
/// role (key level 2 or 3), the one bound to `operational` (VTI-KEY-087). The
/// key's fragment is never consulted: a persona whose keys are named by role,
/// or by their multibase, is chosen the same as one whose signing key is
/// `#key-0`, and a key the document lists under no relationship (an ID-token
/// key) is never taken.
///
/// Refused, never guessed: a document that is not the bundle's DID's, no
/// Ed25519 key of the bundle that the document lists for the purpose, and a
/// `keyRoles` or `keyAssurance` that cannot be read.
fn select_holder_key(
    bundle: &DidSecretsBundle,
    document: &serde_json::Value,
) -> Result<HolderKey, VtcError> {
    let refuse =
        |why: &str| VtcError::Signing(format!("the secrets bundle for {}: {why}", bundle.did));
    let named = document.get("id").and_then(serde_json::Value::as_str);
    if named.map(vta_sdk::did_scid::strip_src) != Some(vta_sdk::did_scid::strip_src(&bundle.did)) {
        return Err(refuse("its DID document is not the bundle's DID's"));
    }
    let entry = bundle.trust_task_signing_key_for(document).ok_or_else(|| {
        refuse(
            "holds no Ed25519 key that its DID document lists under `authentication` (and, at \
             key level 2 or 3, binds to `operational`) to sign with",
        )
    })?;
    HolderKey::new(entry.key_id.clone(), entry.private_key_multibase.clone())
        .map_err(|e| VtcError::Signing(e.to_string()))
}

/// What a community's DID document advertises, by service type.
#[cfg(feature = "didcomm")]
#[derive(Debug, Default)]
struct Advertised {
    /// The mediator behind `TSPTransport`.
    tsp_mediator: Option<String>,
    /// The mediator behind `DIDCommMessaging`.
    didcomm_mediator: Option<String>,
    /// The `VTCRest` API base.
    rest: Option<String>,
}

#[cfg(feature = "didcomm")]
impl Advertised {
    fn names(&self) -> String {
        let mut have = Vec::new();
        if self.tsp_mediator.is_some() {
            have.push("TSP");
        }
        if self.didcomm_mediator.is_some() {
            have.push("DIDComm");
        }
        if self.rest.is_some() {
            have.push("HTTPS");
        }
        if have.is_empty() {
            "nothing".to_string()
        } else {
            have.join(", ")
        }
    }
}

/// Read the community's advertised transports, matched on service type.
#[cfg(feature = "didcomm")]
async fn advertised_by(vtc_did: &str) -> Result<Advertised, VtcError> {
    let resolve = |e: String| VtcError::NoTransport {
        vtc_did: vtc_did.to_string(),
        detail: format!("could not resolve the community's DID: {e}"),
    };
    let mut out = Advertised::default();
    // The messaging transports, through the SDK's one implementation of
    // "which protocols does this party speak".
    match vta_sdk::session::resolve_vta_endpoint(vtc_did)
        .await
        .map_err(|e| resolve(e.to_string()))?
    {
        VtaEndpoint::Tsp {
            mediator_did,
            didcomm_mediator_did,
            ..
        } => {
            out.tsp_mediator = Some(mediator_did);
            out.didcomm_mediator = didcomm_mediator_did;
        }
        VtaEndpoint::DIDComm { mediator_did, .. } => out.didcomm_mediator = Some(mediator_did),
        _ => {}
    }
    // The community's REST door is `VTCRest`, not the VTA's `VTARest` the
    // SDK read above, so it is read from the document itself.
    let resolver = vta_sdk::resolver::shared_did_resolver_from_env()
        .await
        .map_err(|e| resolve(e.to_string()))?;
    let resolved = resolver
        .resolve(vtc_did)
        .await
        .map_err(|e| resolve(e.to_string()))?;
    let doc = serde_json::to_value(&resolved.doc).map_err(|e| resolve(e.to_string()))?;
    out.rest = crate::api_base_from_did_document(&doc);
    Ok(out)
}

#[cfg(feature = "didcomm")]
impl VtcClient {
    /// Connect to the community `vtc_did` as `identity`, over the transport
    /// its DID document advertises: TSP, else DIDComm, else signed documents
    /// over HTTPS — or the one `choice` pins.
    ///
    /// `rest_url` overrides the advertised `VTCRest` base; without either,
    /// HTTPS is not available. A session client holds a live mediator socket:
    /// close it with [`VtcClient::shutdown`].
    ///
    /// # Errors
    ///
    /// [`VtcError::NoTransport`] when the community advertises no transport
    /// `choice` permits, or advertises one that could not be opened — a
    /// session the community advertises is never silently replaced by HTTPS.
    /// [`VtcError::Signing`] when `identity` holds no usable signing key.
    pub async fn connect_resolved(
        identity: SessionIdentity,
        vtc_did: &str,
        rest_url: Option<&str>,
        choice: TransportChoice,
    ) -> Result<Self, VtcError> {
        let no_transport = |detail: String| VtcError::NoTransport {
            vtc_did: vtc_did.to_string(),
            detail,
        };
        let advertised = advertised_by(vtc_did).await?;
        let rest = rest_url
            .map(|u| u.trim_end_matches('/').to_string())
            .or_else(|| advertised.rest.clone());
        let signer = identity.holder_key().await?;
        let https = |rest: &Option<String>| -> Result<Self, VtcError> {
            let base = rest.as_deref().ok_or_else(|| {
                no_transport(
                    "the community advertises no `VTCRest` endpoint and none was given, so \
                     there is no HTTPS door to post signed documents to"
                        .into(),
                )
            })?;
            Ok(Self::with_key(base, vtc_did, signer.clone()))
        };

        let try_tsp = matches!(choice, TransportChoice::Auto | TransportChoice::Tsp);
        let try_didcomm = matches!(choice, TransportChoice::Auto | TransportChoice::Didcomm);
        if choice == TransportChoice::Rest {
            return https(&rest);
        }

        let mut failed: Vec<String> = Vec::new();
        if try_tsp && let Some(tsp) = &advertised.tsp_mediator {
            match Self::session_tsp(
                &signer,
                &identity,
                vtc_did,
                tsp,
                advertised.didcomm_mediator.as_deref(),
                rest.as_deref(),
            )
            .await
            {
                Ok(client) => return Ok(client),
                Err(e) => failed.push(format!("TSP via {tsp}: {e}")),
            }
        }
        if try_didcomm && let Some(didcomm) = &advertised.didcomm_mediator {
            match Self::session_didcomm(&signer, &identity, vtc_did, didcomm, rest.as_deref()).await
            {
                Ok(client) => return Ok(client),
                Err(e) => failed.push(format!("DIDComm via {didcomm}: {e}")),
            }
        }

        let wanted = match choice {
            TransportChoice::Tsp => "TSP",
            TransportChoice::Didcomm => "DIDComm",
            _ => "TSP or DIDComm",
        };
        if !failed.is_empty() {
            return Err(no_transport(format!(
                "the community advertises {wanted} but no session could be opened ({}). Signed \
                 documents over HTTPS are not substituted for a transport the community \
                 advertises; pass transport = rest to do that for a diagnosis",
                failed.join("; ")
            )));
        }
        match choice {
            TransportChoice::Auto => https(&rest),
            pinned => Err(no_transport(format!(
                "the community advertises {} and {} is pinned",
                advertised.names(),
                match pinned {
                    TransportChoice::Tsp => "TSP",
                    _ => "DIDComm",
                }
            ))),
        }
    }

    /// A TSP session as `identity`. A `did:key` gets a TSP-only client; a
    /// bundle gets a DIDComm session with the TSP leg, on the DIDComm
    /// mediator where the community names one and on the TSP mediator
    /// otherwise — either way one mediator socket per DID.
    async fn session_tsp(
        signer: &HolderKey,
        identity: &SessionIdentity,
        vtc_did: &str,
        tsp_mediator: &str,
        didcomm_mediator: Option<&str>,
        rest: Option<&str>,
    ) -> Result<Self, VtcError> {
        #[cfg(not(feature = "tsp"))]
        {
            let _ = (
                signer,
                identity,
                vtc_did,
                tsp_mediator,
                didcomm_mediator,
                rest,
            );
            Err(VtcError::Unsupported(
                "this build has no TSP transport (feature `tsp`)",
            ))
        }
        #[cfg(feature = "tsp")]
        {
            let session = |e: vta_sdk::error::VtaError| VtcError::Session(e.to_string());
            match identity {
                SessionIdentity::DidKey {
                    did,
                    private_key_multibase,
                } => {
                    Self::connect_tsp(did, private_key_multibase, vtc_did, tsp_mediator, rest).await
                }
                SessionIdentity::Bundle(bundle) => {
                    let mediator = didcomm_mediator.unwrap_or(tsp_mediator);
                    let mut documents = vta_sdk::client::VtaClient::connect_didcomm_bundle(
                        bundle,
                        vtc_did,
                        mediator,
                        rest.map(str::to_string),
                    )
                    .await
                    .map_err(session)?;
                    if let Err(e) = documents.enable_tsp_trust_tasks(tsp_mediator) {
                        documents.shutdown().await;
                        return Err(session(e));
                    }
                    Ok(Self::over_session(
                        documents,
                        &bundle.did,
                        vtc_did,
                        rest,
                        Some(signer.clone()),
                    ))
                }
            }
        }
    }

    /// A DIDComm session as `identity`.
    async fn session_didcomm(
        signer: &HolderKey,
        identity: &SessionIdentity,
        vtc_did: &str,
        mediator: &str,
        rest: Option<&str>,
    ) -> Result<Self, VtcError> {
        match identity {
            SessionIdentity::DidKey {
                did,
                private_key_multibase,
            } => Self::connect_didcomm(did, private_key_multibase, vtc_did, mediator, rest).await,
            SessionIdentity::Bundle(bundle) => {
                let documents = vta_sdk::client::VtaClient::connect_didcomm_bundle(
                    bundle,
                    vtc_did,
                    mediator,
                    rest.map(str::to_string),
                )
                .await
                .map_err(|e| VtcError::Session(e.to_string()))?;
                Ok(Self::over_session(
                    documents,
                    &bundle.did,
                    vtc_did,
                    rest,
                    Some(signer.clone()),
                ))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vta_sdk::keys::KeyType;

    #[tokio::test]
    async fn a_did_key_identity_signs_as_itself() {
        let signing = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
        let did = format!(
            "did:key:{}",
            vta_sdk::did_key::ed25519_multibase_pubkey(&signing.verifying_key().to_bytes())
        );
        let identity = SessionIdentity::DidKey {
            did: did.clone(),
            private_key_multibase: multibase::encode(
                multibase::Base::Base58Btc,
                signing.to_bytes(),
            ),
        };
        assert_eq!(identity.did(), did);
        let key = identity.holder_key().await.unwrap();
        assert!(key.verification_method().starts_with(&did));
    }

    const DID: &str = "did:webvh:abc:example.com:agent";

    fn entry(fragment: &str, key_type: KeyType) -> vta_sdk::did_secrets::SecretEntry {
        vta_sdk::did_secrets::SecretEntry {
            key_id: format!("{DID}#{fragment}"),
            key_type,
            private_key_multibase: "z3u2placeholder".to_string(),
        }
    }

    fn bundle(entries: Vec<vta_sdk::did_secrets::SecretEntry>) -> DidSecretsBundle {
        DidSecretsBundle {
            did: DID.to_string(),
            secrets: entries,
        }
    }

    fn chosen(bundle: &DidSecretsBundle, document: &serde_json::Value) -> Result<String, VtcError> {
        select_holder_key(bundle, document).map(|k| k.verification_method().to_string())
    }

    /// A level-1 persona: `#key-0` signs and is listed under `authentication`.
    #[test]
    fn a_level_1_bundle_signs_with_the_key_its_document_lists_for_authentication() {
        let document = serde_json::json!({
            "id": DID,
            "authentication": ["#key-0"],
            "assertionMethod": ["#key-0"],
        });
        let held = bundle(vec![
            entry("key-1", KeyType::X25519),
            entry("key-0", KeyType::Ed25519),
        ]);
        assert_eq!(chosen(&held, &document).unwrap(), format!("{DID}#key-0"));
    }

    /// The key is chosen by what the document says, not by what it is called:
    /// `#key-0` is an attestation key here, and the first Ed25519 key too.
    #[test]
    fn the_authentication_key_is_chosen_even_when_key_0_is_an_attestation_key() {
        let document = serde_json::json!({
            "id": DID,
            "keyAssurance": { "level": 2 },
            "authentication": ["#z6MkOperational"],
            "assertionMethod": ["#key-0"],
            "keyRoles": {
                "attestation": ["#key-0"],
                "operational": ["#z6MkOperational"],
            },
        });
        let held = bundle(vec![
            entry("key-0", KeyType::Ed25519),
            entry("z6MkOperational", KeyType::Ed25519),
        ]);
        assert_eq!(
            chosen(&held, &document).unwrap(),
            format!("{DID}#z6MkOperational")
        );
    }

    /// A persona whose keys carry no `#key-0` at all, one of them an
    /// ID-token key the document lists under no relationship.
    #[test]
    fn a_key_the_document_does_not_list_for_authentication_is_never_taken() {
        let document = serde_json::json!({
            "id": DID,
            "authentication": [{ "id": format!("{DID}#sign-1"), "type": "Multikey" }],
        });
        let held = bundle(vec![
            entry("id-token-eddsa", KeyType::Ed25519),
            entry("sign-1", KeyType::Ed25519),
        ]);
        assert_eq!(chosen(&held, &document).unwrap(), format!("{DID}#sign-1"));
    }

    /// At level 2 a key listed under `authentication` that is not the
    /// `operational` one does not sign (VTI-KEY-087).
    #[test]
    fn at_level_2_only_the_operational_key_signs() {
        let document = serde_json::json!({
            "id": DID,
            "keyAssurance": { "level": 2 },
            "authentication": ["#a", "#b"],
            "keyRoles": { "attestation": ["#a"], "operational": ["#b"] },
        });
        let held = bundle(vec![
            entry("a", KeyType::Ed25519),
            entry("b", KeyType::Ed25519),
        ]);
        assert_eq!(chosen(&held, &document).unwrap(), format!("{DID}#b"));
        let only_attestation = bundle(vec![entry("a", KeyType::Ed25519)]);
        assert!(matches!(
            chosen(&only_attestation, &document),
            Err(VtcError::Signing(_))
        ));
    }

    /// Two held keys listed under `authentication`: the document's own order
    /// decides, as it does for the session transports.
    #[test]
    fn two_listed_keys_are_chosen_by_the_documents_order() {
        let document = serde_json::json!({ "id": DID, "authentication": ["#b", "#a"] });
        let held = bundle(vec![
            entry("a", KeyType::Ed25519),
            entry("b", KeyType::Ed25519),
        ]);
        assert_eq!(chosen(&held, &document).unwrap(), format!("{DID}#b"));
    }

    /// Refused, not guessed: nothing listed, a document that is not the
    /// bundle's, a role map that cannot be read, no Ed25519 key.
    #[test]
    fn an_absent_key_is_refused() {
        let ed = |f: &str| entry(f, KeyType::Ed25519);
        let none = serde_json::json!({ "id": DID, "authentication": ["#other"] });
        assert!(chosen(&bundle(vec![ed("key-0")]), &none).is_err());

        let unlisted = serde_json::json!({ "id": DID });
        assert!(chosen(&bundle(vec![ed("key-0")]), &unlisted).is_err());

        let elsewhere =
            serde_json::json!({ "id": "did:web:other.test", "authentication": ["#key-0"] });
        assert!(chosen(&bundle(vec![ed("key-0")]), &elsewhere).is_err());

        let malformed = serde_json::json!({
            "id": DID,
            "authentication": ["#key-0"],
            "keyRoles": ["#key-0"],
        });
        assert!(chosen(&bundle(vec![ed("key-0")]), &malformed).is_err());

        let only_x = serde_json::json!({ "id": DID, "authentication": ["#key-1"] });
        assert!(chosen(&bundle(vec![entry("key-1", KeyType::X25519)]), &only_x).is_err());
    }

    /// The document handed in by a caller is judged the same, through the
    /// public method.
    #[test]
    fn holder_key_in_takes_the_callers_document() {
        let document = serde_json::json!({ "id": DID, "authentication": ["#sign-1"] });
        let identity = SessionIdentity::Bundle(bundle(vec![
            entry("key-0", KeyType::Ed25519),
            entry("sign-1", KeyType::Ed25519),
        ]));
        assert_eq!(
            identity
                .holder_key_in(&document)
                .unwrap()
                .verification_method(),
            format!("{DID}#sign-1")
        );
    }

    #[cfg(feature = "didcomm")]
    #[test]
    fn advertised_names_what_it_holds() {
        assert_eq!(Advertised::default().names(), "nothing");
        let both = Advertised {
            tsp_mediator: Some("did:key:zTsp".into()),
            didcomm_mediator: None,
            rest: Some("https://vtc.example.com/v1".into()),
        };
        assert_eq!(both.names(), "TSP, HTTPS");
    }
}
