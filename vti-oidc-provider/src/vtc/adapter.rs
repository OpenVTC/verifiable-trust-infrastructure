//! [`ClientSource`]: the [`MemberSource`] over `vtc-client` (note §7).
//!
//! The transport is `vtc-client`'s: TSP, then DIDComm, then HTTPS, by the
//! service types the VTC's DID advertises (never the `#id`), with session and
//! retry done there. Over TSP and DIDComm the session authenticates the
//! reply's sender. Over HTTPS the reply proof is NOT verified yet: only TLS
//! protects it (`post_document` in `vtc-client` returns the payload without
//! checking its proof), and a separate `vtc-client` security change is
//! coming. Do not use VTC admission over HTTPS for a real community until it
//! lands; configure `transport = "didcomm"` or `"tsp"`. This module writes none of it;
//! it connects lazily (a VTC that is down at start is reached when it is back,
//! and `/readyz` says not ready meanwhile), maps what comes back to the two
//! reads, and drops every roster field the provider does not use.

use tokio::sync::Mutex;
use vta_sdk::did_secrets::DidSecretsBundle;
use vta_sdk::session::TransportChoice;
use vta_sdk::trust_task_sign::HolderKey;
use vtc_client::{MemberRecord, SessionIdentity, VtcClient, VtcError};

use super::source::{Member, MemberSource, SourceError};
use crate::config::{VtcConfig, VtcTransportChoice};

/// The `vtc-client` choice a configured transport means.
pub fn transport_choice(choice: VtcTransportChoice) -> TransportChoice {
    match choice {
        VtcTransportChoice::Auto => TransportChoice::Auto,
        VtcTransportChoice::Tsp => TransportChoice::Tsp,
        VtcTransportChoice::Didcomm => TransportChoice::Didcomm,
        VtcTransportChoice::Https => TransportChoice::Rest,
    }
}

/// The text of a failed connect. Under `auto`, a VTC that advertises TSP or
/// DIDComm whose session cannot be opened is refused, and the provider does not
/// fall back to HTTPS (its replies are not proof-checked yet). Say so, and name
/// the setting, instead of leaving the operator to wonder why HTTPS was not tried.
pub fn explain_connect_error(choice: VtcTransportChoice, e: &VtcError) -> String {
    let text = e.to_string();
    match (choice, e) {
        (VtcTransportChoice::Auto, VtcError::NoTransport { detail, .. })
            if detail.contains("no session could be opened") =>
        {
            format!(
                "{text}. The provider refuses on purpose to use HTTPS in place of a TSP or \
                 DIDComm transport the VTC advertises. To change what it does, set `[vtc] \
                 transport` in provider.toml: `didcomm` or `tsp` to use only that one (the one \
                 that works), or `https` to use HTTPS only (not for a real community: HTTPS \
                 replies are not proof-checked yet)"
            )
        }
        _ => text,
    }
}

/// The provider's identity at the VTC and how to reach it.
pub struct ClientSource {
    vtc_did: String,
    rest_url: Option<String>,
    choice: VtcTransportChoice,
    /// The provider's service DID and its secrets (note §3: one identity).
    bundle: DidSecretsBundle,
    client: Mutex<Option<std::sync::Arc<VtcClient>>>,
}

impl std::fmt::Debug for ClientSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientSource")
            .field("vtc_did", &self.vtc_did)
            .field("choice", &self.choice)
            .finish_non_exhaustive()
    }
}

impl ClientSource {
    /// A source for the community in `vtc`, speaking as the DID `bundle` holds.
    pub fn new(vtc: &VtcConfig, bundle: DidSecretsBundle) -> Self {
        Self {
            vtc_did: vtc.did.clone(),
            rest_url: vtc.rest_url.clone(),
            choice: vtc.transport,
            bundle,
            client: Mutex::new(None),
        }
    }

    async fn connect(&self) -> Result<VtcClient, SourceError> {
        let choice = self.choice;
        let failed = |e: VtcError| SourceError::Failed(explain_connect_error(choice, &e));
        if self.choice == VtcTransportChoice::Https {
            // No DID resolution is needed to post signed documents to a URL.
            let base = self.rest_url.as_deref().ok_or_else(|| {
                SourceError::Failed("transport = \"https\" needs vtc.rest_url".into())
            })?;
            let entry = self
                .bundle
                .secrets
                .iter()
                .find(|s| {
                    matches!(s.key_type, vta_sdk::keys::KeyType::Ed25519)
                        && s.key_id.ends_with("#key-0")
                })
                .or_else(|| {
                    self.bundle
                        .secrets
                        .iter()
                        .find(|s| matches!(s.key_type, vta_sdk::keys::KeyType::Ed25519))
                })
                .ok_or_else(|| SourceError::Failed("the DID holds no Ed25519 key".into()))?;
            let key = HolderKey::new(entry.key_id.clone(), entry.private_key_multibase.clone())
                .map_err(|e| SourceError::Failed(e.to_string()))?;
            return Ok(VtcClient::with_key(base, &self.vtc_did, key));
        }
        VtcClient::connect_resolved(
            SessionIdentity::Bundle(self.bundle.clone()),
            &self.vtc_did,
            self.rest_url.as_deref(),
            transport_choice(self.choice),
        )
        .await
        .map_err(failed)
    }

    async fn client(&self) -> Result<std::sync::Arc<VtcClient>, SourceError> {
        let mut slot = self.client.lock().await;
        if let Some(client) = &*slot {
            return Ok(client.clone());
        }
        let client = std::sync::Arc::new(self.connect().await?);
        *slot = Some(client.clone());
        Ok(client)
    }
}

/// Reduce a roster row to what admission uses; everything else is dropped here.
fn member(record: MemberRecord) -> Member {
    Member {
        did: record.did,
        role: record.role,
        joined_at: record.joined_at,
        status_list_index: record.status_list_index,
    }
}

/// A refusal of the provider's own authority, versus every other failure.
fn classify(e: VtcError) -> SourceError {
    let text = e.to_string();
    let denied = match &e {
        VtcError::Http { status, body } => *status == 403 || body.contains("permissionDenied"),
        // Unsigned: the status is believed, the body never read.
        VtcError::HttpStatus { status, .. } => *status == 403,
        VtcError::Refused { document } => document.contains("permissionDenied"),
        // A session reports the refusal as text.
        VtcError::Session(text) => text.contains("permissionDenied"),
        _ => false,
    };
    if denied {
        SourceError::Denied(text)
    } else {
        SourceError::Failed(text)
    }
}

/// What `check --online` found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OnlineReport {
    /// Members `members/list` returned.
    pub members: usize,
}

impl ClientSource {
    /// `check --online` (note §10): one `members/list`, and one verb the
    /// provider's entry must **not** be allowed (`audit/verify`, which needs the
    /// unrestricted administrator): it has to be refused as `permissionDenied`,
    /// or the entry is wider than the read-only role it needs.
    pub async fn check_online(&self) -> Result<OnlineReport, String> {
        let client = self.client().await.map_err(|e| e.to_string())?;
        let rows = client
            .list_members(None)
            .await
            .map_err(|e| format!("members/list: {}", classify(e)))?;
        match client.audit_verify().await {
            Ok(_) => Err(
                "audit/verify was allowed: the provider's entry is wider than the \
                          read-only `oidc-provider-read` role it needs"
                    .to_string(),
            ),
            Err(e) => match classify(e) {
                SourceError::Denied(_) => Ok(OnlineReport {
                    members: rows.len(),
                }),
                SourceError::Failed(why) => Err(format!(
                    "audit/verify was not clearly refused (expected permissionDenied): {why}"
                )),
            },
        }
    }
}

#[async_trait::async_trait]
impl MemberSource for ClientSource {
    async fn list(&self) -> Result<Vec<Member>, SourceError> {
        let client = self.client().await?;
        client
            .list_members(None)
            .await
            .map(|rows| rows.into_iter().map(member).collect())
            .map_err(classify)
    }

    async fn show(&self, did: &str) -> Result<Option<Member>, SourceError> {
        let client = self.client().await?;
        client
            .show_member(did)
            .await
            .map(|row| row.map(member))
            .map_err(classify)
    }
}

impl Drop for ClientSource {
    fn drop(&mut self) {
        // A session client holds a live mediator socket that Drop cannot close
        // (`VtcClient::shutdown`); close it on the runtime if there is one.
        if let Some(client) = self.client.get_mut().take()
            && let Ok(handle) = tokio::runtime::Handle::try_current()
        {
            handle.spawn(async move { client.shutdown().await });
        }
    }
}
