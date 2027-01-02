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
//! - Else `DIDCommMessaging` advertised → a DIDComm session. This is also the
//!   fallback, with a warning logged, when the TSP session cannot be opened:
//!   the two services may name different mediators.
//! - Else → signed documents posted to the `VTCRest` endpoint, when one is
//!   advertised (or given).
//!
//! When no advertised session can be opened, that is an error, not a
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
    /// or, for a bundle, the first key that the identity's own DID document
    /// lists under `authentication` or, at key level 2 or 3, binds to
    /// `operational` (VTI-KEY-087) and that the bundle holds as an Ed25519 key.
    /// Where it holds several, the document's order decides. The document is resolved
    /// through the process's shared DID
    /// resolver; [`Self::holder_key_in`] takes it from the caller.
    ///
    /// # Errors
    ///
    /// [`VtcError::Signing`] when the identity's DID document cannot be read,
    /// or the bundle holds none of those keys: a key the document does not list
    /// for this is never used in their place.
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

/// Choose the key a bundle signs documents posted over HTTPS with, from
/// `document`, the current DID document of the bundle's DID.
///
/// The SDK owns the rule ([`DidSecretsBundle::trust_task_signing_key_for`]).
/// The TSP and DIDComm session transports do **not** apply it: they sign with
/// the bundle's first Ed25519 key
/// ([`DidSecretsBundle::trust_task_signing_key`]) without reading the
/// document, so the two agree only for a bundle that leads with the key chosen
/// here.
///
/// The rule is the first key `document` lists under `authentication` (a signed
/// request is an authentication, VTI-KEY-022) or, when the document separates
/// its keys by role (key level 2 or 3), binds to `operational` (VTI-KEY-087),
/// that the bundle holds as an Ed25519 key. A listed key it does not hold is
/// passed over, and so is one marked as revoked or expired: a rotation publishes
/// the old key and the new, and an ML-DSA key may stand first. The VTC accepts
/// an Ed25519 key so listed, unless the DID declares the `pq` posture. The key's
/// fragment is never consulted: a persona whose keys are named by role, or by their multibase, is chosen the same as one whose
/// signing key is `#key-0`, and a key the document lists under no relationship
/// (an ID-token key) is never taken.
///
/// Refused, never guessed: a document that is not the bundle's DID's, a bundle
/// that holds no such key, and a `keyRoles` or
/// `keyAssurance` that cannot be read.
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
        let passed_over = ended_key_of(bundle, document).map_or_else(String::new, |id| {
            format!(
                ". It holds {id}, which the document lists but marks as revoked or expired: get a \
                 new secrets bundle"
            )
        });
        refuse(&format!(
            "holds no Ed25519 key that its DID document lists under `authentication` (and, at \
             key level 2 or 3, binds to `operational`) to sign with{passed_over}"
        ))
    })?;
    HolderKey::new(entry.key_id.clone(), entry.private_key_multibase.clone())
        .map_err(|e| VtcError::Signing(e.to_string()))
}

/// The Ed25519 key `bundle` holds that `document` lists to sign with and marks
/// as revoked or expired, if there is one.
fn ended_key_of<'a>(bundle: &'a DidSecretsBundle, document: &serde_json::Value) -> Option<&'a str> {
    let did = vta_sdk::did_scid::strip_src(&bundle.did);
    let ended = vta_sdk::node_keys::NodeKeyIds::ended_authentication_keys(&did, document).ok()?;
    bundle
        .secrets
        .iter()
        .find(|e| {
            matches!(e.key_type, vta_sdk::keys::KeyType::Ed25519) && ended.contains(&e.key_id)
        })
        .map(|e| e.key_id.as_str())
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

/// Open the TSP session, else the DIDComm one; each is a mediator and the
/// attempt to connect through it, which does not run unless it is reached.
/// `Err` lists what failed, and is empty when there was nothing to try.
///
/// The warning leaves the error's text out: it can quote what the other side
/// sent. Pinning TSP returns it to the caller instead.
#[cfg(feature = "didcomm")]
async fn first_session<T>(
    vtc_did: &str,
    tsp: Option<(&str, impl Future<Output = Result<T, VtcError>>)>,
    didcomm: Option<(&str, impl Future<Output = Result<T, VtcError>>)>,
) -> Result<T, Vec<String>> {
    let mut failed = Vec::new();
    let mut failed_tsp_mediator = None;
    if let Some((mediator, session)) = tsp {
        match session.await {
            Ok(client) => return Ok(client),
            Err(e) => {
                failed.push(format!("TSP via {mediator}: {e}"));
                failed_tsp_mediator = Some(mediator);
            }
        }
    }
    if let Some((mediator, session)) = didcomm {
        match session.await {
            Ok(client) => {
                if let Some(tsp_mediator) = failed_tsp_mediator {
                    tracing::warn!(
                        vtc_did,
                        tsp_mediator,
                        didcomm_mediator = mediator,
                        "the community advertises TSP but no TSP session could be opened; using \
                         DIDComm instead (pin the TSP transport to see the error)"
                    );
                }
                return Ok(client);
            }
            Err(e) => failed.push(format!("DIDComm via {mediator}: {e}")),
        }
    }
    Err(failed)
}

#[cfg(feature = "didcomm")]
impl VtcClient {
    /// Connect to the community `vtc_did` as `identity`, over the transport
    /// its DID document advertises: TSP, else DIDComm, else signed documents
    /// over HTTPS — or the one `choice` pins. A TSP session that cannot be
    /// opened falls back to an advertised DIDComm one, with a warning logged,
    /// unless TSP is pinned.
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

        let didcomm_mediator = advertised.didcomm_mediator.as_deref();
        let tsp = advertised
            .tsp_mediator
            .as_deref()
            .filter(|_| try_tsp)
            .map(|mediator| {
                let session = Self::session_tsp(
                    &signer,
                    &identity,
                    vtc_did,
                    mediator,
                    didcomm_mediator,
                    rest.as_deref(),
                );
                (mediator, session)
            });
        let didcomm = didcomm_mediator.filter(|_| try_didcomm).map(|mediator| {
            let session =
                Self::session_didcomm(&signer, &identity, vtc_did, mediator, rest.as_deref());
            (mediator, session)
        });
        let failed = match first_session(vtc_did, tsp, didcomm).await {
            Ok(client) => return Ok(client),
            Err(failed) => failed,
        };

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
                    attach_tsp_leg(&mut documents, vtc_did, tsp_mediator)
                        .await
                        .map_err(session)?;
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

/// The TSP leg of a bundle identity's DIDComm session, as far as attaching it
/// goes. A trait only so a test can record the order the steps run in without a
/// mediator; the one real implementation is [`vta_sdk::client::VtaClient`].
#[cfg(feature = "tsp")]
trait TspLegSetup {
    fn enable_tsp(&mut self, tsp_mediator: &str) -> Result<(), vta_sdk::error::VtaError>;
    async fn relate_tsp(&self, vtc_did: &str) -> Result<(), vta_sdk::error::VtaError>;
    async fn close(&self);
}

#[cfg(feature = "tsp")]
impl TspLegSetup for vta_sdk::client::VtaClient {
    fn enable_tsp(&mut self, tsp_mediator: &str) -> Result<(), vta_sdk::error::VtaError> {
        self.enable_tsp_trust_tasks(tsp_mediator)
    }
    async fn relate_tsp(&self, vtc_did: &str) -> Result<(), vta_sdk::error::VtaError> {
        self.relate_tsp_trust_task_leg(vtc_did).await
    }
    async fn close(&self) {
        self.shutdown().await;
    }
}

/// Put a bundle identity's Trust Tasks on TSP: attach the leg, then form the
/// TSP relationship with the community before any frame is sent. The VTC drops
/// an application message from a VID it holds no relationship with, so a leg
/// without one fails every request with nothing to show for it.
///
/// A failure at either step closes the session and is returned, so a caller
/// that falls back to DIDComm opens its own session with none left behind.
#[cfg(feature = "tsp")]
async fn attach_tsp_leg(
    session: &mut impl TspLegSetup,
    vtc_did: &str,
    tsp_mediator: &str,
) -> Result<(), vta_sdk::error::VtaError> {
    if let Err(e) = session.enable_tsp(tsp_mediator) {
        session.close().await;
        return Err(e);
    }
    if let Err(e) = session.relate_tsp(vtc_did).await {
        session.close().await;
        return Err(e);
    }
    Ok(())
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
    /// decides.
    #[test]
    fn two_listed_keys_are_chosen_by_the_documents_order() {
        let document = serde_json::json!({ "id": DID, "authentication": ["#b", "#a"] });
        let held = bundle(vec![
            entry("a", KeyType::Ed25519),
            entry("b", KeyType::Ed25519),
        ]);
        assert_eq!(chosen(&held, &document).unwrap(), format!("{DID}#b"));
    }

    /// A rotation publishes the old key and the new one together. A bundle that
    /// holds only the new one signs with it, though the old is listed first.
    #[test]
    fn during_a_rotation_the_held_authentication_key_signs() {
        let document = serde_json::json!({ "id": DID, "authentication": ["#old", "#new"] });
        let held = bundle(vec![entry("new", KeyType::Ed25519)]);
        assert_eq!(chosen(&held, &document).unwrap(), format!("{DID}#new"));
    }

    /// The same at level 2, where only `operational` keys are looked through:
    /// the held attestation key, listed for authentication too, is not taken.
    #[test]
    fn during_a_rotation_the_held_operational_key_signs() {
        let document = serde_json::json!({
            "id": DID,
            "keyAssurance": { "level": 2 },
            "authentication": ["#att", "#old", "#new"],
            "keyRoles": { "attestation": ["#att"], "operational": ["#old", "#new"] },
        });
        let held = bundle(vec![
            entry("att", KeyType::Ed25519),
            entry("new", KeyType::Ed25519),
        ]);
        assert_eq!(chosen(&held, &document).unwrap(), format!("{DID}#new"));
        let neither = bundle(vec![entry("att", KeyType::Ed25519)]);
        assert!(chosen(&neither, &document).is_err());
    }

    /// A hybrid identity that lists its ML-DSA key first signs with its Ed25519
    /// key.
    #[test]
    fn a_listed_ml_dsa_key_is_passed_over_for_the_ed25519_key() {
        let document = serde_json::json!({ "id": DID, "authentication": ["#pq", "#ed"] });
        let held = bundle(vec![
            entry("pq", KeyType::MlDsa44),
            entry("ed", KeyType::Ed25519),
        ]);
        assert_eq!(chosen(&held, &document).unwrap(), format!("{DID}#ed"));
        let only_pq = bundle(vec![entry("pq", KeyType::MlDsa44)]);
        assert!(chosen(&only_pq, &document).is_err());
    }

    /// A held key that the document marks as revoked or expired is not signed
    /// with, and the refusal says that this is why.
    #[test]
    fn the_refusal_names_a_held_key_that_has_ended() {
        let held = bundle(vec![entry("old", KeyType::Ed25519)]);
        for (member, at) in [
            ("revoked", "2026-01-01T00:00:00Z"),
            ("expires", "2026-01-01T00:00:00Z"),
        ] {
            let mut old = serde_json::json!({ "id": "#old", "type": "Multikey" });
            old[member] = serde_json::json!(at);
            let document = serde_json::json!({
                "id": DID, "verificationMethod": [old], "authentication": ["#old"],
            });
            let why = chosen(&held, &document).unwrap_err().to_string();
            assert!(why.contains(&format!("{DID}#old")), "{why}");
            assert!(why.contains("revoked or expired"), "{why}");
        }
        let other = serde_json::json!({ "id": DID, "authentication": ["#other"] });
        let why = chosen(&held, &other).unwrap_err().to_string();
        assert!(!why.contains("revoked or expired"), "{why}");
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

    /// A log writer a test can read back.
    #[cfg(feature = "didcomm")]
    #[derive(Clone, Default)]
    struct Logs(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    #[cfg(feature = "didcomm")]
    impl std::io::Write for Logs {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[cfg(feature = "didcomm")]
    #[tokio::test]
    async fn a_tsp_session_that_cannot_be_opened_falls_back_to_didcomm_with_a_warning() {
        let logs = Logs::default();
        let writer = logs.clone();
        let _guard = tracing::subscriber::set_default(
            tracing_subscriber::fmt()
                .with_ansi(false)
                .with_writer(move || writer.clone())
                .finish(),
        );
        // The two services name different mediators, and only TSP's is down.
        let session = first_session(
            "did:webvh:vtc",
            Some(("did:webvh:tsp-mediator", async {
                Err(VtcError::Session("peer said: hunter2".into()))
            })),
            Some(("did:webvh:didcomm-mediator", async { Ok("didcomm") })),
        )
        .await;
        assert_eq!(session, Ok("didcomm"));

        let logs = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
        assert_eq!(logs.matches("WARN").count(), 1, "{logs}");
        for did in [
            "did:webvh:vtc",
            "did:webvh:tsp-mediator",
            "did:webvh:didcomm-mediator",
        ] {
            assert!(logs.contains(did), "{logs}");
        }
        assert!(!logs.contains("hunter2"), "the error text leaked: {logs}");
    }

    #[cfg(feature = "didcomm")]
    #[tokio::test]
    async fn a_tsp_session_that_opens_never_tries_didcomm() {
        let session = first_session(
            "did:webvh:vtc",
            Some(("did:webvh:tsp-mediator", async { Ok("tsp") })),
            Some(("did:webvh:didcomm-mediator", async {
                panic!("DIDComm was tried although TSP opened")
            })),
        )
        .await;
        assert_eq!(session, Ok("tsp"));
    }

    #[cfg(feature = "didcomm")]
    #[tokio::test]
    async fn both_failures_are_reported_when_no_session_opens() {
        let failed = first_session::<()>(
            "did:webvh:vtc",
            Some(("did:webvh:tsp-mediator", async {
                Err(VtcError::Session("no route".into()))
            })),
            Some(("did:webvh:didcomm-mediator", async {
                Err(VtcError::Session("refused".into()))
            })),
        )
        .await
        .unwrap_err();
        assert_eq!(failed.len(), 2);
        assert!(failed[0].contains("TSP via did:webvh:tsp-mediator"));
        assert!(failed[1].contains("DIDComm via did:webvh:didcomm-mediator"));
    }

    /// Records what the TSP leg is asked to do, in order.
    #[cfg(feature = "tsp")]
    #[derive(Default)]
    struct RecordingLeg {
        calls: std::sync::Mutex<Vec<&'static str>>,
        fail_enable: bool,
        fail_relate: bool,
    }

    #[cfg(feature = "tsp")]
    impl RecordingLeg {
        fn calls(&self) -> Vec<&'static str> {
            self.calls.lock().unwrap().clone()
        }
        fn note(&self, what: &'static str) {
            self.calls.lock().unwrap().push(what);
        }
    }

    #[cfg(feature = "tsp")]
    impl TspLegSetup for RecordingLeg {
        fn enable_tsp(&mut self, _: &str) -> Result<(), vta_sdk::error::VtaError> {
            self.note("enable");
            if self.fail_enable {
                return Err(vta_sdk::error::VtaError::Validation("enable".into()));
            }
            Ok(())
        }
        async fn relate_tsp(&self, _: &str) -> Result<(), vta_sdk::error::VtaError> {
            self.note("relate");
            if self.fail_relate {
                return Err(vta_sdk::error::VtaError::TspTransport("relate".into()));
            }
            Ok(())
        }
        async fn close(&self) {
            self.note("close");
        }
    }

    #[cfg(feature = "tsp")]
    #[tokio::test]
    async fn a_bundle_relates_with_the_community_right_after_attaching_the_leg() {
        let mut leg = RecordingLeg::default();
        attach_tsp_leg(&mut leg, "did:webvh:vtc", "did:webvh:mediator")
            .await
            .unwrap();
        // Attach, then relate, and nothing after: no frame can go out before
        // the relationship exists, and the session stays open.
        assert_eq!(leg.calls(), ["enable", "relate"]);
    }

    #[cfg(feature = "tsp")]
    #[tokio::test]
    async fn failing_to_relate_is_an_error_and_closes_the_session() {
        let mut leg = RecordingLeg {
            fail_relate: true,
            ..Default::default()
        };
        let err = attach_tsp_leg(&mut leg, "did:webvh:vtc", "did:webvh:mediator")
            .await
            .unwrap_err();
        assert!(matches!(err, vta_sdk::error::VtaError::TspTransport(_)));
        assert_eq!(leg.calls(), ["enable", "relate", "close"]);
    }

    #[cfg(feature = "tsp")]
    #[tokio::test]
    async fn failing_to_attach_the_leg_closes_the_session_without_relating() {
        let mut leg = RecordingLeg {
            fail_enable: true,
            ..Default::default()
        };
        attach_tsp_leg(&mut leg, "did:webvh:vtc", "did:webvh:mediator")
            .await
            .unwrap_err();
        assert_eq!(leg.calls(), ["enable", "close"]);
    }
}
