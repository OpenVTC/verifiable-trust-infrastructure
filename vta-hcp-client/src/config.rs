//! The client's identity and what it needs to reach the VTA.
//!
//! # Its own identity
//!
//! The Context Client is a third party with **no ACL entry** at the VTA: an
//! entry confers authority (VTI-ACL-001), and the client's authority is meant to
//! be the grant and nothing else (hcp.md §4.3). So it runs under an identity of
//! its own, never a host's VTA identity — and a second session on a DID the
//! host already connects as would duel it on the mediator, which allows one
//! socket per DID.
//!
//! The identity is handed in ([`ClientSecrets::DidKey`], [`ClientSecrets::Bundle`])
//! or kept in a `vta-sdk` [`SessionStore`] under [`session_key`]
//! (`hcp:<vta_did>`), minted there on first use ([`ClientSecrets::load_or_create`]).
//! The private key is never printed, logged or written anywhere else.

use std::sync::Arc;

use serde_json::Value;
use vta_sdk::did_secrets::DidSecretsBundle;
use vta_sdk::error::VtaError;
use vta_sdk::session::SessionStore;
use vta_sdk::trust_task_sign::HolderKey;

use crate::error::HcpError;
use crate::grants::GrantStore;
use crate::observe::{HcpObserver, MemNoticeLog, NoticeLog};
use crate::wire::{HcpWire, SessionWire, choose_leg};

/// The session-store key the client identity for `vta_did` is kept under:
/// `hcp:<vta_did>`, its own namespace apart from `pnm`'s (`vta:<slug>`) and
/// any other identity a host keeps in the same store.
pub fn session_key(vta_did: &str) -> String {
    format!("hcp:{vta_did}")
}

/// The HCP client's own keys.
#[non_exhaustive]
pub enum ClientSecrets {
    /// A `did:key` and its Ed25519 seed (multibase).
    DidKey {
        /// The `did:key`.
        did: String,
        /// The Ed25519 private key, multibase.
        key_multibase: String,
    },
    /// A hosted DID (`did:webvh`, …) whose signing and key-agreement keys are
    /// exported as a bundle.
    Bundle(DidSecretsBundle),
}

/// Written by hand: the keys never reach a log.
impl std::fmt::Debug for ClientSecrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::DidKey { did, .. } => write!(f, "ClientSecrets::DidKey({did}, <redacted>)"),
            Self::Bundle(b) => write!(f, "ClientSecrets::Bundle({}, <redacted>)", b.did),
        }
    }
}

impl ClientSecrets {
    /// A `did:key` identity.
    pub fn did_key(did: impl Into<String>, key_multibase: impl Into<String>) -> Self {
        Self::DidKey {
            did: did.into(),
            key_multibase: key_multibase.into(),
        }
    }

    /// A fresh Ed25519 `did:key`, held in memory only. For a host that must
    /// show the client's DID before it knows which VTA it will use; store it
    /// with [`store`](Self::store) once it does.
    pub fn mint() -> Result<Self, HcpError> {
        let (did, key_multibase, _) = vta_sdk::did_key::generate_did_key()
            .map_err(|e| HcpError::Identity(format!("minting a did:key: {e}")))?;
        Ok(Self::DidKey { did, key_multibase })
    }

    /// A fresh `did:peer:2` for a one-scan site, held in memory only: an
    /// Ed25519 key (`#key-1`, which signs), an X25519 key (`#key-2`), and one
    /// TSP service naming `mediator_did`, which is where the VTA reaches the
    /// site. Mint one per code shown; it is never stored. The mediator is the
    /// one the VTA advertises for TSP ([`ClientSecrets::mint_site_for`] looks
    /// it up).
    pub fn mint_site(mediator_did: &str) -> Result<Self, HcpError> {
        vta_sdk::did_peer::mint_tsp_peer(mediator_did)
            .map(Self::Bundle)
            .map_err(|e| HcpError::Identity(format!("minting a did:peer: {e}")))
    }

    /// [`ClientSecrets::mint_site`] at the mediator `vta_did` advertises for
    /// TSP, read from its DID document (with `resolver` when given, the
    /// environment's otherwise). A VTA that advertises no TSP service is
    /// [`VtaError::NoMatchingProtocol`]: a one-scan site is reached over TSP
    /// only.
    pub async fn mint_site_for(
        vta_did: &str,
        resolver: Option<&affinidi_did_resolver_cache_sdk::DIDCacheClient>,
    ) -> Result<Self, HcpError> {
        let document = resolve_document(vta_did, resolver)
            .await
            .map_err(HcpError::Connect)?;
        let theirs = vta_sdk::protocol::matching::ServiceCapabilities::from_did_document(&document);
        match choose_leg(vta_did, &document).map_err(HcpError::Connect)? {
            (crate::wire::Leg::Tsp, mediator) => Self::mint_site(&mediator),
            _ => Err(HcpError::Connect(VtaError::NoMatchingProtocol {
                counterparty_did: vta_did.to_string(),
                ours: vec![vta_sdk::protocol::matching::Protocol::Tsp],
                theirs: theirs.advertised(),
            })),
        }
    }

    /// The identity for `vta_did` kept in `store` under [`session_key`], if
    /// one is. A stored session for another VTA is refused, never used.
    pub fn stored(store: &SessionStore, vta_did: &str) -> Result<Option<Self>, HcpError> {
        let key = session_key(vta_did);
        let Some(session) = store.loaded_session(&key) else {
            return Ok(None);
        };
        if session.vta_did.as_deref() != Some(vta_did) {
            return Err(HcpError::Identity(format!(
                "the session `{key}` names another VTA ({}); nothing was changed",
                session.vta_did.as_deref().unwrap_or("none")
            )));
        }
        if !session.client_did.starts_with("did:key:z6Mk") {
            return Err(HcpError::Identity(format!(
                "the session `{key}` is not an Ed25519 did:key ({}); nothing was changed",
                session.client_did
            )));
        }
        Ok(Some(Self::DidKey {
            did: session.client_did,
            key_multibase: session.private_key_multibase,
        }))
    }

    /// The identity for `vta_did` from `store`, minted and stored on first
    /// use. Answers it and whether it was minted now. A stored session that is
    /// not an Ed25519 `did:key` for this VTA is refused, never replaced.
    pub fn load_or_create(store: &SessionStore, vta_did: &str) -> Result<(Self, bool), HcpError> {
        if let Some(stored) = Self::stored(store, vta_did)? {
            return Ok((stored, false));
        }
        let minted = Self::mint()?;
        minted.store(store, vta_did)?;
        Ok((minted, true))
    }

    /// Keep this `did:key` identity in `store` as the client identity for
    /// `vta_did`. A bundle identity is the host's to keep; it is refused here.
    pub fn store(&self, store: &SessionStore, vta_did: &str) -> Result<(), HcpError> {
        let Self::DidKey { did, key_multibase } = self else {
            return Err(HcpError::Identity(
                "only a did:key identity is kept in the session store".into(),
            ));
        };
        store
            .store_direct(&session_key(vta_did), did, key_multibase, vta_did)
            .map_err(|e| HcpError::Identity(format!("keeping it in the session store: {e}")))
    }

    /// The client's DID.
    pub fn did(&self) -> &str {
        match self {
            Self::DidKey { did, .. } => did,
            Self::Bundle(b) => &b.did,
        }
    }

    /// The key the client signs its documents with.
    pub(crate) fn holder_key(&self) -> Result<HolderKey, HcpError> {
        match self {
            Self::DidKey { did, key_multibase } => {
                HolderKey::from_did_key(did, key_multibase.clone())
                    .map_err(|e| HcpError::Identity(e.to_string()))
            }
            Self::Bundle(b) => {
                let entry = b.trust_task_signing_key().ok_or_else(|| {
                    HcpError::Identity(format!("the bundle for {} holds no Ed25519 key", b.did))
                })?;
                HolderKey::new(entry.key_id.clone(), entry.private_key_multibase.clone())
                    .map_err(|e| HcpError::Identity(e.to_string()))
            }
        }
    }
}

/// Everything the client needs to reach the VTA, and what it reports to.
#[non_exhaustive]
pub struct HcpConfig {
    /// The client's identity.
    pub client: ClientSecrets,
    /// The VTA — the HCP Provider. Its DID document decides the transport and
    /// the mediator.
    pub vta_did: String,
    /// The mediator the operator expects. Advisory: the VTA's DID document is
    /// authoritative, and a mismatch is logged.
    pub mediator_did: Option<String>,
    /// Open the session on this hub rather than a private one (tests: a hub
    /// whose resolver knows the client's own document).
    pub hub: Option<Arc<vta_sdk::session_hub::SessionHub>>,
    /// Resolve the VTA's DID with this rather than the environment's resolver.
    pub resolver: Option<affinidi_did_resolver_cache_sdk::DIDCacheClient>,
    /// Told of grant decisions, renewals, revocations and directives.
    pub observer: Option<Arc<dyn HcpObserver>>,
    /// Which revocation notices were already handled; in memory by default.
    pub notice_log: Arc<dyn NoticeLog>,
    /// Where grants are kept across a restart ([`GrantStore`]); none by
    /// default, so a restart loses them and the person connects again.
    pub grant_store: Option<GrantStore>,
}

impl HcpConfig {
    /// A client as `client` of the VTA `vta_did`, with no observer and an
    /// in-memory notice log.
    pub fn new(client: ClientSecrets, vta_did: impl Into<String>) -> Self {
        Self {
            client,
            vta_did: vta_did.into(),
            mediator_did: None,
            hub: None,
            resolver: None,
            observer: None,
            notice_log: Arc::new(MemNoticeLog::default()),
            grant_store: None,
        }
    }

    /// The mediator the operator expects (advisory; see [`HcpConfig::mediator_did`]).
    #[must_use]
    pub fn with_mediator_did(mut self, mediator_did: Option<String>) -> Self {
        self.mediator_did = mediator_did;
        self
    }

    /// Open the session on `hub`.
    #[must_use]
    pub fn with_hub(mut self, hub: Arc<vta_sdk::session_hub::SessionHub>) -> Self {
        self.hub = Some(hub);
        self
    }

    /// Resolve the VTA's DID with `resolver`.
    #[must_use]
    pub fn with_resolver(
        mut self,
        resolver: affinidi_did_resolver_cache_sdk::DIDCacheClient,
    ) -> Self {
        self.resolver = Some(resolver);
        self
    }

    /// Report events to `observer`.
    #[must_use]
    pub fn with_observer(mut self, observer: Arc<dyn HcpObserver>) -> Self {
        self.observer = Some(observer);
        self
    }

    /// Keep grants in `store`, so a new client over it reads under the same
    /// grants ([`HcpClient::restore_grants`](crate::HcpClient::restore_grants)).
    #[must_use]
    pub fn with_grant_store(mut self, store: GrantStore) -> Self {
        self.grant_store = Some(store);
        self
    }

    /// Record handled revocation notices in `log`, so one re-delivered after
    /// a restart is acknowledged and not handled again.
    #[must_use]
    pub fn with_notice_log(mut self, log: Arc<dyn NoticeLog>) -> Self {
        self.notice_log = log;
        self
    }
}

/// Written by hand: the client's keys never reach a log.
impl std::fmt::Debug for HcpConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HcpConfig")
            .field("client", &self.client)
            .field("vta_did", &self.vta_did)
            .field("mediator_did", &self.mediator_did)
            .finish_non_exhaustive()
    }
}

/// The VTA's DID document, through `resolver` or the environment's.
pub(crate) async fn resolve_document(
    vta_did: &str,
    resolver: Option<&affinidi_did_resolver_cache_sdk::DIDCacheClient>,
) -> Result<Value, VtaError> {
    let shared;
    let resolver = match resolver {
        Some(r) => r,
        None => {
            shared = vta_sdk::resolver::shared_did_resolver_from_env()
                .await
                .map_err(|e| VtaError::Protocol(format!("DID resolver: {e}")))?;
            &shared
        }
    };
    let resolved = resolver.resolve(vta_did).await.map_err(|e| {
        VtaError::Protocol(format!("the VTA's DID {vta_did} does not resolve: {e}"))
    })?;
    serde_json::to_value(&resolved.doc)
        .map_err(|e| VtaError::Protocol(format!("the VTA's DID document: {e}")))
}

impl HcpConfig {
    async fn vta_document(&self) -> Result<Value, VtaError> {
        resolve_document(&self.vta_did, self.resolver.as_ref()).await
    }

    /// Open the client's one mediator session, on the leg the VTA's DID
    /// document chooses.
    pub(crate) async fn connect(&self) -> Result<Arc<dyn HcpWire>, VtaError> {
        use vta_sdk::didcomm_session::DIDCommSession;
        let document = self.vta_document().await?;
        let (leg, mediator) = choose_leg(&self.vta_did, &document)?;
        if let Some(configured) = &self.mediator_did
            && configured != &mediator
        {
            tracing::warn!(
                configured = %configured,
                advertised = %mediator,
                "the VTA's DID document names a different mediator than the one configured; \
                 the HCP client uses the advertised one"
            );
        }
        let failed = |e: Box<dyn std::error::Error>| {
            VtaError::DidcommTransport(format!("connecting the HCP client to {mediator}: {e}"))
        };
        // The HCP client is long-running: a revocation notice or a held
        // request's answer queued while it was away is delivered, not flushed
        // unread (HCP 6.2.3).
        let keep = vta_sdk::didcomm_session::ConnectOptions::keep_inbox();
        let session = match (&self.client, &self.hub) {
            (ClientSecrets::DidKey { did, key_multibase }, None) => {
                DIDCommSession::connect_with_options(
                    did,
                    key_multibase,
                    &self.vta_did,
                    &mediator,
                    keep,
                )
                .await
                .map_err(failed)?
            }
            (ClientSecrets::DidKey { did, key_multibase }, Some(hub)) => {
                DIDCommSession::connect_on_with_options(
                    hub,
                    did,
                    key_multibase,
                    &self.vta_did,
                    &mediator,
                    keep,
                )
                .await
                .map_err(failed)?
            }
            (ClientSecrets::Bundle(bundle), hub) => {
                let secrets = vta_sdk::did_key::secrets_from_bundle(bundle).map_err(|e| {
                    VtaError::Validation(format!("the HCP client's secrets bundle: {e}"))
                })?;
                match hub {
                    None => DIDCommSession::connect_with_secrets_options(
                        &bundle.did,
                        secrets,
                        &self.vta_did,
                        &mediator,
                        keep,
                    )
                    .await
                    .map_err(failed)?,
                    Some(hub) => DIDCommSession::connect_with_secrets_on_options(
                        hub,
                        &bundle.did,
                        secrets,
                        &self.vta_did,
                        &mediator,
                        keep,
                    )
                    .await
                    .map_err(failed)?,
                }
            }
        };
        tracing::info!(
            transport = leg.as_str(),
            mediator = %mediator,
            "HCP client connected"
        );
        Ok(Arc::new(SessionWire {
            session,
            vta_did: self.vta_did.clone(),
            leg,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vta_sdk::session::testing::InMemorySessionBackend;

    const VTA: &str = "did:webvh:abc:vta.example";

    fn store() -> SessionStore {
        SessionStore::with_backend(Box::new(InMemorySessionBackend::new()))
    }

    #[test]
    fn the_keys_are_never_printed() {
        let secrets = ClientSecrets::did_key("did:key:z6MkX", "zSECRET");
        assert!(!format!("{secrets:?}").contains("zSECRET"));
        let config = HcpConfig::new(secrets, VTA);
        assert!(!format!("{config:?}").contains("zSECRET"));
    }

    /// The identity is minted once, kept under `hcp:<vta_did>`, and the same
    /// one comes back on every later load; it signs.
    #[test]
    fn the_identity_is_kept_in_the_session_store() {
        let store = store();
        assert!(ClientSecrets::stored(&store, VTA).unwrap().is_none());
        let (first, minted) = ClientSecrets::load_or_create(&store, VTA).unwrap();
        assert!(minted);
        assert!(first.did().starts_with("did:key:z6Mk"));
        assert!(store.has_session(&session_key(VTA)));
        assert_eq!(session_key(VTA), format!("hcp:{VTA}"));

        let (again, minted) = ClientSecrets::load_or_create(&store, VTA).unwrap();
        assert!(!minted);
        assert_eq!(again.did(), first.did());
        again.holder_key().expect("a stored identity signs");

        // Another VTA gets its own identity.
        let (other, minted) =
            ClientSecrets::load_or_create(&store, "did:web:other.example").unwrap();
        assert!(minted);
        assert_ne!(other.did(), first.did());
    }

    /// A session under the key that is not this VTA's did:key is refused and
    /// left alone, never overwritten by a fresh mint.
    #[test]
    fn a_foreign_session_under_the_key_is_refused_not_replaced() {
        let store = store();
        store
            .store_direct(
                &session_key(VTA),
                "did:key:z6MkA",
                "zKEY",
                "did:web:someone.else",
            )
            .unwrap();
        let err = ClientSecrets::load_or_create(&store, VTA).unwrap_err();
        assert!(matches!(err, HcpError::Identity(_)), "{err}");
        assert_eq!(
            store.loaded_session(&session_key(VTA)).unwrap().client_did,
            "did:key:z6MkA"
        );

        let store = self::store();
        store
            .store_direct(&session_key(VTA), "did:webvh:x:host", "zKEY", VTA)
            .unwrap();
        assert!(ClientSecrets::stored(&store, VTA).is_err());
    }

    /// A site identity is a did:peer that signs as itself, kept in memory and
    /// never in the session store, and never printed.
    #[test]
    fn a_minted_site_is_a_did_peer_that_signs_and_is_not_stored() {
        let site = ClientSecrets::mint_site("did:web:mediator.example").unwrap();
        assert!(site.did().starts_with("did:peer:2"), "{}", site.did());
        let key = site.holder_key().unwrap();
        assert!(key.verification_method().ends_with("#key-1"));
        let ClientSecrets::Bundle(bundle) = &site else {
            panic!("a bundle")
        };
        for entry in &bundle.secrets {
            assert!(!format!("{site:?}").contains(&entry.private_key_multibase));
        }
        assert!(site.store(&store(), VTA).is_err());
        assert!(ClientSecrets::mint_site("https://mediator.example").is_err());
    }

    #[test]
    fn a_bundle_is_not_kept_in_the_session_store() {
        let bundle = DidSecretsBundle {
            did: "did:webvh:x:host".into(),
            secrets: vec![],
        };
        assert!(ClientSecrets::Bundle(bundle).store(&store(), VTA).is_err());
    }
}
