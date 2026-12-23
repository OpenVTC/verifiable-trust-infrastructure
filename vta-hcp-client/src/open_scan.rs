//! An open one-scan offer (R4; design note §3.3, "One scan"): a site that has
//! a mediator of its own makes a code **before it knows the person's VTA**,
//! takes the first fetch whose sender proves itself as the VTA it names, and
//! holds the push to that VTA.
//!
//! [`HcpClient::offer_by_code`](crate::HcpClient::offer_by_code) needs the VTA's
//! DID up front. `hcp/grants/fetch-request` 0.2 does not: leg B is the
//! provider's fetch of `requestId` from the site, so the site learns the VTA
//! from it (the specification's "Leg B" and "Holding the fetched request"; the
//! site signs the request with `recipient` set to the leg B `issuer`).
//!
//! 1. [`OpenOffer::connect`] opens the site's session with **its own**
//!    mediator (it only receives) and makes the code ([`OpenOffer::code`]).
//!    Nothing is sent to anyone.
//! 2. A fetch is taken only when it is `hcp/grants/fetch-request` addressed to
//!    this site, for this code's `requestId` alone, inside the code's life,
//!    and **proven**: an `authentication` proof that verifies as its `issuer`,
//!    the VTA it names. VTI-LNK-060 applies before the site contacts it: the
//!    issuer's DID text is checked before it is resolved, and the VTA's
//!    document, its mediators and endpoints before the site sends to it
//!    ([`crate::host_rules`]). A fetch that fails any of this gets no answer
//!    and does not count as the first.
//! 3. The first fetch that passes binds the offer to its sender, on the leg
//!    the VTA's document chooses (TSP > DIDComm), and is answered as
//!    [`HcpClient`](crate::HcpClient) answers a fetch. From then on the offer
//!    is that client: a fetch from any other sender, and a push from anyone
//!    but the bound VTA, is ignored with no answer. A push before any fetch is
//!    ignored (there is no request outstanding).
//! 4. What arrived is the VTA's grant. It is not used until the visitor
//!    confirms it ([`OpenOffer::arrived`], [`OpenOffer::confirm`]); only then
//!    does [`OpenOffer::confirmed`] give the client and handle to read under.
//!    The grant is listed ([`HcpClient::grants`](crate::HcpClient::grants)) and
//!    a verified revocation notice ends it, as for any grant of the client.
//! 5. The host supplies what the client needs as for a bound one
//!    ([`OpenHost`]): an observer, a notice log, and a builder for the
//!    [`GrantStore`], called once the VTA is known (the store names it). With
//!    a store the grant is kept, and survives a restart as the host rebuilds
//!    an [`HcpClient`] over the same site identity and VTA and calls
//!    [`restore_grants`](HcpClient::restore_grants).
//!
//! # What it does not settle
//!
//! A signature shows which DID fetched, not that the fetcher is the person at
//! the site's screen: whoever sees the code can fetch it first with a VTA of
//! their own, and the site then holds a grant for them (a relayed code, note
//! §3.3: a stated risk, limited by the code's short life, the grant's short
//! default and the visitor's confirmation). A second fetch of the same code
//! from a different sender gets nothing. The same sender's re-fetch while the
//! code is valid is answered again, as for a known VTA (an answer may have
//! been lost). The site's own mediator and a live VTA are **not run**; see
//! the assumptions document, Step 10.

use std::sync::{Arc, Weak};
use std::time::{Duration, SystemTime};

use serde_json::Value;
use tokio::sync::{Mutex, Notify};
use vta_sdk::trust_task_proof::TrustTaskVmResolver;

use crate::client::{GrantInfo, GrantStatus, HcpClient, check_request};
use crate::config::{ClientSecrets, HcpConfig};
use crate::connect_scan::{DidDocuments, ResolverDocuments, Verdict, check_vta_hosts};
use crate::error::HcpError;
use crate::grants::GrantStore;
use crate::host_rules;
use crate::observe::{HcpObserver, NoticeLog};
use crate::one_scan::{FetchCode, LegB, read_leg_b, same_id};
use crate::uris::FETCH_REQUEST;
use crate::wire::{HcpWire, SessionWire};

/// How long one read of the site's inbox waits.
const LISTEN_SECS: u64 = 20;
/// How long a wait sleeps before it looks again, when nothing wakes it.
const POLL: Duration = Duration::from_secs(1);

/// What a wait for the person's VTA found.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum OpenStatus {
    /// No VTA has fetched yet; the code is still open.
    Unfetched {
        /// When the code stops working, in seconds since the epoch.
        code_expires_at: i64,
    },
    /// The code expired and no VTA fetched it: nothing was asked.
    Expired,
    /// A VTA fetched and the offer is bound to it; `status` is the offer's
    /// ([`GrantStatus::Offered`] until the grant is pushed, then
    /// [`GrantStatus::Granted`], or [`GrantStatus::Ended`]).
    Bound {
        /// The VTA that fetched first.
        vta_did: String,
        /// The offer's state.
        status: GrantStatus,
    },
}

/// What arrived, for the visitor to see and confirm.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct Arrived {
    /// The VTA that fetched and pushed the grant.
    pub vta_did: String,
    /// The grant it pushed, without its token.
    pub grant: GrantInfo,
    /// Whether the visitor has confirmed it.
    pub confirmed: bool,
}

enum Phase {
    /// Waiting for a fetch. Holds the site's identity until it is bound.
    Open(Option<ClientSecrets>),
    Bound {
        client: Arc<HcpClient>,
        handle: String,
        vta_did: String,
        confirmed: bool,
    },
    Closed,
}

/// What an open offer asks for and how long its code lives.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct OpenRequest {
    /// The site's name as shown on the phone.
    pub label: String,
    /// The `hcp/grants/request` payload the site will sign for the VTA that
    /// fetches.
    pub payload: Value,
    /// How long the code stays open (at most
    /// [`MAX_CODE_LIFETIME`](crate::one_scan::MAX_CODE_LIFETIME)).
    pub lifetime: Duration,
}

impl OpenRequest {
    /// A request for `payload` under the site name `label`, open for `lifetime`.
    pub fn new(label: impl Into<String>, payload: Value, lifetime: Duration) -> Self {
        Self {
            label: label.into(),
            payload,
            lifetime,
        }
    }
}

/// Builds the store a grant from `vta_did` is kept in. Called once, when a
/// fetch binds the offer to its VTA: [`GrantStore::new`] takes the VTA's DID,
/// which an open offer does not know until then.
pub type GrantStoreFor = Arc<dyn Fn(&str) -> GrantStore + Send + Sync>;

/// What a host supplies to the client an [`OpenOffer`] becomes, as it would
/// to [`HcpConfig`] for a bound one.
///
/// With no grant store the grant lives in memory: a restart loses it and the
/// person connects again. With one, the grant is kept as for any client
/// ([`HcpClient::restore_grants`](crate::HcpClient::restore_grants)): after a
/// restart the host builds an [`HcpClient`] over **the same site identity**
/// (a `did:peer` the host must itself keep: [`ClientSecrets::mint_site`] holds
/// it in memory only) and the VTA's DID, with the same store, and restores.
#[derive(Default)]
#[non_exhaustive]
pub struct OpenHost {
    /// Told of grant decisions, renewals, revocations and directives.
    pub observer: Option<Arc<dyn HcpObserver>>,
    /// Which revocation notices were handled; in memory when `None`.
    pub notice_log: Option<Arc<dyn NoticeLog>>,
    /// Where the grant is kept; none keeps it in memory only.
    pub grant_store: Option<GrantStoreFor>,
}

impl OpenHost {
    /// Nothing supplied: no observer, an in-memory notice log, no kept grant.
    pub fn new() -> Self {
        Self::default()
    }

    /// Report events to `observer`.
    #[must_use]
    pub fn with_observer(mut self, observer: Arc<dyn HcpObserver>) -> Self {
        self.observer = Some(observer);
        self
    }

    /// Record handled revocation notices in `log`, so one re-delivered after
    /// a restart is acknowledged and not handled again.
    #[must_use]
    pub fn with_notice_log(mut self, log: Arc<dyn NoticeLog>) -> Self {
        self.notice_log = Some(log);
        self
    }

    /// Keep the grant in the store `store_for` builds for the VTA that
    /// fetched.
    #[must_use]
    pub fn with_grant_store(
        mut self,
        store_for: impl Fn(&str) -> GrantStore + Send + Sync + 'static,
    ) -> Self {
        self.grant_store = Some(Arc::new(store_for));
        self
    }
}

/// A one-scan offer made before the VTA is known.
pub struct OpenOffer {
    code: FetchCode,
    payload: Value,
    wire: Arc<dyn HcpWire>,
    resolver: TrustTaskVmResolver,
    docs: Arc<dyn DidDocuments>,
    host: OpenHost,
    phase: Mutex<Phase>,
    changed: Notify,
}

impl OpenOffer {
    /// Open the site's session with **its own** mediator `mediator_did` (the
    /// one `site` was minted for, [`ClientSecrets::mint_site`]) and make a
    /// code for `payload` (an `hcp/grants/request` payload), open for
    /// `lifetime` (at most [`MAX_CODE_LIFETIME`](crate::one_scan::MAX_CODE_LIFETIME)).
    /// `resolver` resolves the DIDs the host rules and proofs read (the
    /// environment's when `None`). `host` is what the host supplies to the
    /// client the offer becomes ([`OpenHost`]: observer, notice log, and the
    /// grant store that keeps the grant across a restart). Nothing is sent to
    /// any VTA.
    ///
    /// **Not run against a live mediator.**
    pub async fn connect(
        site: ClientSecrets,
        mediator_did: &str,
        request: OpenRequest,
        resolver: Option<affinidi_did_resolver_cache_sdk::DIDCacheClient>,
        host: OpenHost,
    ) -> Result<Arc<Self>, HcpError> {
        let ClientSecrets::Bundle(bundle) = &site else {
            return Err(HcpError::Identity(
                "the site's identity is a did:peer bundle (ClientSecrets::mint_site)".into(),
            ));
        };
        check_request(&request.payload)?;
        let secrets = vta_sdk::did_key::secrets_from_bundle(bundle)
            .map_err(|e| HcpError::Identity(format!("the site's secrets: {e}")))?;
        let session = vta_sdk::didcomm_session::DIDCommSession::connect_with_secrets_options(
            &bundle.did,
            secrets,
            // There is no VTA yet; the session only receives.
            mediator_did,
            mediator_did,
            vta_sdk::didcomm_session::ConnectOptions::keep_inbox(),
        )
        .await
        .map_err(|e| HcpError::Internal(format!("connecting to {mediator_did}: {e}")))?;
        let shared;
        let vm = match &resolver {
            Some(r) => Some(r.clone()),
            None => {
                shared = vta_sdk::resolver::shared_did_resolver_from_env().await.ok();
                shared
            }
        };
        let offer = Arc::new(Self::build(
            site,
            Arc::new(SessionWire::unbound(session)),
            request,
            TrustTaskVmResolver::from_optional(vm.clone()),
            Arc::new(ResolverDocuments(vm)),
            host,
        )?);
        spawn_listener(Arc::downgrade(&offer), offer.wire.clone());
        Ok(offer)
    }

    /// An offer on a wire already open, for tests of a host built on this
    /// crate.
    #[cfg(any(test, feature = "test-support"))]
    pub fn with_wire(
        site: ClientSecrets,
        wire: Arc<dyn HcpWire>,
        request: OpenRequest,
        resolver: TrustTaskVmResolver,
        docs: Arc<dyn DidDocuments>,
        host: OpenHost,
    ) -> Result<Arc<Self>, HcpError> {
        check_request(&request.payload)?;
        Ok(Arc::new(Self::build(
            site, wire, request, resolver, docs, host,
        )?))
    }

    fn build(
        site: ClientSecrets,
        wire: Arc<dyn HcpWire>,
        request: OpenRequest,
        resolver: TrustTaskVmResolver,
        docs: Arc<dyn DidDocuments>,
        host: OpenHost,
    ) -> Result<Self, HcpError> {
        let code = FetchCode::new(
            site.did(),
            &request.label,
            affinidi_time::now(),
            request.lifetime,
        )?
        .shown_on_site();
        // A code too long to scan is refused before anything is shown.
        code.link()?;
        Ok(Self {
            code,
            payload: request.payload,
            wire,
            resolver,
            docs,
            host,
            phase: Mutex::new(Phase::Open(Some(site))),
            changed: Notify::new(),
        })
    }

    /// The code to show (`https://link.trustoverip.org/t#…`, `_c=site`).
    pub fn code(&self) -> &FetchCode {
        &self.code
    }

    /// The site's DID, which the code names.
    pub fn site_did(&self) -> &str {
        &self.code.site_did
    }

    /// The VTA the offer is bound to, once a fetch was taken.
    pub async fn bound_vta(&self) -> Option<String> {
        match &*self.phase.lock().await {
            Phase::Bound { vta_did, .. } => Some(vta_did.clone()),
            _ => None,
        }
    }

    /// Read a fetch at `now` and, when it is the first to meet every
    /// requirement, bind the offer to its sender. Every other document, and
    /// every later one, is [`Verdict::Ignored`]: no reply, nothing changed.
    /// Does not answer the fetch; [`handle_inbound`](Self::handle_inbound)
    /// does.
    async fn take_first(&self, doc: &Value, now: SystemTime) -> Verdict {
        use Verdict::Ignored;
        if !matches!(&*self.phase.lock().await, Phase::Open(Some(_))) {
            return Ignored("a VTA was already taken, or the offer is closed");
        }
        if self.code.expired_at(now) {
            return Ignored("the code has expired");
        }
        if doc.get("type").and_then(Value::as_str) != Some(FETCH_REQUEST) {
            return Ignored("not a fetch");
        }
        let site = self.code.site_did.as_str();
        let Some(vta) = doc.get("issuer").and_then(Value::as_str) else {
            return Ignored("no issuer");
        };
        if !vta.starts_with("did:") || vta == site {
            return Ignored("the issuer is not a VTA's DID");
        }
        // VTI-LNK-060 on the DID's text, before anything resolves it: the
        // proof check below resolves a did:web, which is a contact.
        if !host_rules::did_is_allowed(vta) {
            return Ignored("the VTA's DID breaks the host rules");
        }
        // Recipient, issuer, proof as the VTA, window and payload shape: the
        // reading a bound client makes, with the VTA taken from the document.
        match read_leg_b(doc, site, vta, now, &self.resolver).await {
            LegB::Asks(id) if same_id(&id, &self.code.request_id) => {}
            LegB::Asks(_) => return Ignored("a fetch for another request"),
            LegB::Malformed => return Ignored("the payload is not exactly { requestId }"),
            LegB::Ignore(why) => return Ignored(why),
        }
        let leg = match check_vta_hosts(vta, self.docs.as_ref()).await {
            Ok(leg) => leg,
            Err(why) => return Ignored(why),
        };
        let mut phase = self.phase.lock().await;
        let Phase::Open(slot) = &mut *phase else {
            return Ignored("a VTA was already taken, or the offer is closed");
        };
        let Some(site_secrets) = slot.take() else {
            return Ignored("a VTA was already taken");
        };
        let mut config = HcpConfig::new(site_secrets, vta);
        config.observer = self.host.observer.clone();
        if let Some(log) = &self.host.notice_log {
            config.notice_log = log.clone();
        }
        if let Some(store_for) = &self.host.grant_store {
            // Built now: the store names the VTA, which was not known before
            // this fetch.
            config.grant_store = Some(store_for(vta));
        }
        let client =
            match HcpClient::with_open_wire(config, self.wire.clone(), self.resolver.clone()) {
                Ok(c) => c,
                Err(e) => {
                    tracing::warn!(error = %e, "hcp open offer: could not build the client");
                    return Ignored("the client could not be built");
                }
            };
        let handle = client.adopt_offer(&self.code, self.payload.clone()).await;
        self.wire.bind_peer(vta, leg);
        *phase = Phase::Bound {
            client,
            handle,
            vta_did: vta.to_string(),
            confirmed: false,
        };
        drop(phase);
        self.changed.notify_waiters();
        Verdict::Accepted {
            vta_did: vta.to_string(),
        }
    }

    /// Read one document the site's inbox delivered, as of now.
    pub async fn handle_inbound(&self, doc: Value) {
        self.handle_inbound_at(doc, affinidi_time::now()).await;
    }

    /// [`handle_inbound`](Self::handle_inbound) as if read at `now`.
    #[cfg(any(test, feature = "test-support"))]
    pub async fn handle_inbound_as_of(&self, doc: Value, now: SystemTime) {
        self.handle_inbound_at(doc, now).await;
    }

    async fn handle_inbound_at(&self, doc: Value, now: SystemTime) {
        if self.bound().await.is_none() {
            match self.take_first(&doc, now).await {
                Verdict::Accepted { .. } => {}
                Verdict::Ignored(why) => {
                    tracing::info!(why, "hcp open offer: a document was ignored");
                    return;
                }
            }
        }
        // Bound: the client reads it, and ignores what is not the VTA's.
        if let Some((client, _)) = self.bound().await {
            client.handle_inbound_at(doc, now).await;
            self.changed.notify_waiters();
        }
    }

    async fn bound(&self) -> Option<(Arc<HcpClient>, String)> {
        match &*self.phase.lock().await {
            Phase::Bound { client, handle, .. } => Some((client.clone(), handle.clone())),
            _ => None,
        }
    }

    /// Wait, at most `max_wait` (capped at the push wait's cap), for a VTA to
    /// fetch and for the grant to be pushed. Answers where the offer stands;
    /// call again to keep waiting. A decline pushes nothing, so it shows as
    /// waits that run out, then [`EndReason::NoPush`].
    pub async fn wait(&self, max_wait: Duration) -> Result<OpenStatus, HcpError> {
        let deadline = tokio::time::Instant::now() + max_wait;
        loop {
            let notified = self.changed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if let Some((client, handle)) = self.bound().await {
                let left = deadline.saturating_duration_since(tokio::time::Instant::now());
                let status = client.wait_for_pushed_grant(&handle, left).await?;
                let vta_did = client.vta_did().to_string();
                return Ok(OpenStatus::Bound { vta_did, status });
            }
            if self.code.expired_at(affinidi_time::now()) {
                return Ok(OpenStatus::Expired);
            }
            if tokio::time::Instant::now() >= deadline {
                return Ok(OpenStatus::Unfetched {
                    code_expires_at: self.code.expires_at,
                });
            }
            let step = deadline
                .saturating_duration_since(tokio::time::Instant::now())
                .min(POLL);
            let _ = tokio::time::timeout(step, notified).await;
        }
    }

    /// What arrived, for the visitor to see: the VTA and the grant it pushed.
    /// `None` until a grant is held.
    pub async fn arrived(&self) -> Option<Arrived> {
        let phase = self.phase.lock().await;
        let Phase::Bound {
            client,
            handle,
            vta_did,
            confirmed,
        } = &*phase
        else {
            return None;
        };
        match client.status(handle).await {
            Some(GrantStatus::Granted(grant)) => Some(Arrived {
                vta_did: vta_did.clone(),
                grant,
                confirmed: *confirmed,
            }),
            _ => None,
        }
    }

    /// The visitor confirms what [`arrived`](Self::arrived) showed. Refused
    /// with [`HcpError::NotGranted`] while no grant is held.
    pub async fn confirm(&self) -> Result<(), HcpError> {
        let mut phase = self.phase.lock().await;
        let Phase::Bound {
            client,
            handle,
            confirmed,
            ..
        } = &mut *phase
        else {
            return Err(HcpError::NotGranted {
                handle: String::new(),
            });
        };
        match client.status(handle).await {
            Some(GrantStatus::Granted(_)) => {
                *confirmed = true;
                Ok(())
            }
            _ => Err(HcpError::NotGranted {
                handle: handle.clone(),
            }),
        }
    }

    /// The client and the grant handle to read under, **only after** the
    /// visitor confirmed: [`HcpError::NotConfirmed`] before. Reading and
    /// writing, and ending the grant, go through the client.
    pub async fn confirmed(&self) -> Result<(Arc<HcpClient>, String), HcpError> {
        match &*self.phase.lock().await {
            Phase::Bound {
                client,
                handle,
                confirmed: true,
                ..
            } => Ok((client.clone(), handle.clone())),
            _ => Err(HcpError::NotConfirmed),
        }
    }

    /// Close the site's session and stop listening. The grant, if held, stays
    /// with the client until it ends.
    pub async fn shutdown(&self) {
        *self.phase.lock().await = Phase::Closed;
        self.wire.shutdown().await;
        self.changed.notify_waiters();
    }
}

fn spawn_listener(offer: Weak<OpenOffer>, wire: Arc<dyn HcpWire>) {
    tokio::spawn(async move {
        loop {
            let Some(o) = offer.upgrade() else { break };
            if matches!(&*o.phase.lock().await, Phase::Closed) {
                break;
            }
            drop(o);
            match wire.next_inbound(LISTEN_SECS).await {
                Ok(Some(doc)) => {
                    let Some(o) = offer.upgrade() else { break };
                    o.handle_inbound(doc).await;
                }
                Ok(None) => {}
                Err(e) => {
                    tracing::warn!(error = %e, "hcp open offer: reading the inbox failed");
                    tokio::time::sleep(Duration::from_secs(5)).await;
                }
            }
        }
    });
}

#[cfg(test)]
mod tests;
