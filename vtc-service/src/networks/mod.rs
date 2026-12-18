//! The community as a member of Verifiable Trust Networks (`vtc/networks/*`).
//!
//! A Verifiable Trust Network (VTN) curates communities and networks (VTI-VTN-001 – 063).
//! It may list this community without asking (VTI-VTN-010). The listing only becomes
//! membership when the community acknowledges it (VTI-VTN-013). This module is the
//! community's side of that relationship:
//!
//! - **Join**: verify the network at the administrator's URL answers as the DID the
//!   administrator named, verify its listing, register groups for its roles, sign the
//!   acknowledgement and verify the grant. Every request to the network is a `vtn/*` Trust
//!   Task (`vti_vtn::tasks`) signed **as the community**, with no sign-in, and every
//!   statement in it is too,
//!   by [`crate::credentials::LocalSigner`], so a community holding a post-quantum key signs
//!   with a proof set. A network verifies proof sets (`vti_vtn::verify`).
//! - **Repudiate** a listing, or **leave** by repudiating the grant.
//! - **Register a group** for a network role. The network learns the group's DID, never
//!   its members.
//! - **Deliver**: a network delivers a broadcast for a role to this community's Trust Task
//!   endpoint (`vtc/networks/deliver/0.1`), signed by the network. The envelope is verified
//!   end to end, and the community pushes it, unchanged, to the active members of the group
//!   it registered for that role as `vtc/networks/notice/0.1`.
//! - **Evidence**: a member gets the registration and acceptance linking a group they are
//!   in to a network, to present for a network room pass.
//!
//! Records live in `community_ks`: `network-membership:<network DID>`, plus a seen-set of
//! relayed broadcast ids, `network-broadcast-seen:<message id>`.
//!
//! **Not a capability module yet.** Enabling a capability module projects it to the trust
//! registry (`crate::capability_modules`), which has no `vtn-membership` module to accept
//! it. Until it does, these tasks are gated by the ACL alone (`vtc.config.admin`, plus the
//! requester's bound step-up for every write).

use crate::clock;
use std::sync::Arc;
use std::time::SystemTime;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use trust_tasks_rs::RequestPayload;
use vtc_audit::{AuditEvent, NetworkMembershipChangedData};
use vti_common::error::AppError;
use vti_specs::vtn::entries::show::v0_1 as entries_show;
use vti_specs::vtn::membership::{
    acknowledge::v0_1 as acknowledge, offer::v0_1 as offer, repudiate::v0_1 as repudiate_task,
};
use vti_vtn::credentials::member;
use vti_vtn::identity::{Party, SignFuture};
use vti_vtn::model::EntryKind;
use vti_vtn::relay::{self, Envelope};
use vti_vtn::resolve::VmKeyResolver;
use vti_vtn::verify::verify_signed_by;
use vti_vtn::vocab::{GROUP_REGISTERED_V1, LISTS_V1};
use vti_vtn::{ClientError, VtnClient, VtnError};

use crate::credentials::Issuer;
use crate::credentials::delivery::{Thread, push_document};
use crate::server::AppState;

const KEY_PREFIX: &str = "network-membership:";
const SEEN_PREFIX: &str = "network-broadcast-seen:";
/// Where a network delivers broadcasts for this community's groups, under the public URL:
/// its Trust Task endpoint, as `vtc/networks/deliver`.
pub const DELIVERY_PATH: &str = "/v1/trust-tasks";
/// What the community pushes to a group member for each relayed broadcast.
pub const NOTICE_TYPE: &str =
    <vti_specs::vtc::networks::notice::v0_1::Payload as trust_tasks_rs::Payload>::TYPE_URI;

/// Where a membership stands.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum State {
    Acknowledged,
    Repudiated,
    Departed,
}

/// A community group registered for one of the network's roles.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct RegisteredGroup {
    pub role: String,
    pub group_id: String,
    pub group_did: String,
    pub endpoint: String,
    pub registration: Value,
    pub acceptance: Value,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub registered_at: SystemTime,
}

/// The community's membership of one network. Serialises as the shared
/// `vtc/_shared/0.6` `NetworkMembership` record the tasks answer with.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Membership {
    pub network: String,
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub state: State,
    pub listing: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acknowledgement: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repudiation: Option<Value>,
    #[serde(default)]
    pub groups: Vec<RegisteredGroup>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(with = "affinidi_time::serde_rfc3339_option")]
    pub joined_at: Option<SystemTime>,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub updated_at: SystemTime,
}

/// Why a network operation was refused.
#[derive(Debug, thiserror::Error)]
pub enum NetError {
    #[error("the network does not list this community: {0}")]
    NotListed(String),
    #[error("{0}")]
    Mismatch(String),
    #[error("the network requires a group for role `{0}`, and none was assigned")]
    RoleUnassigned(String),
    #[error("`{0}` is not a group of this community with a DID of its own")]
    UnknownGroup(String),
    #[error("the network refused: {0}")]
    Refused(String),
    #[error("this community is not a member of that network")]
    NotMember,
    #[error("this community is already a member of that network")]
    AlreadyMember,
    #[error("this community is a member of that network; it leaves with vtc/networks/leave")]
    IsMember,
    #[error("no membership record for that network")]
    NotFound,
    #[error("{0}")]
    Unavailable(String),
    /// An inbound delivery for a role no group is registered for with that network.
    #[error("{0}")]
    RoleUnregistered(String),
    /// An inbound delivery that does not verify.
    #[error("{0}")]
    Rejected(String),
    #[error(transparent)]
    App(#[from] AppError),
}

impl From<VtnError> for NetError {
    fn from(e: VtnError) -> Self {
        NetError::Refused(e.to_string())
    }
}

/// A network's refusal: `notListed` (from any `vtn/*` task that declares it) as such,
/// anything else as the network's refusal.
fn refused(e: ClientError) -> NetError {
    // An answer not provably the network's is the network's URL answering as another.
    if matches!(e, ClientError::Unverified(_)) {
        return NetError::Mismatch(e.to_string());
    }
    match e.code() {
        Some(code) if code.ends_with(":notListed") => NetError::NotListed(e.to_string()),
        _ => NetError::Refused(e.to_string()),
    }
}

/// Send `json` as task `P` to `network`, signed by the community; the answer as JSON.
async fn ask<P>(
    client: &VtnClient,
    community: &Community,
    network: &str,
    json: Value,
) -> Result<Value, NetError>
where
    P: RequestPayload + serde::de::DeserializeOwned,
    P::Response: Serialize,
{
    let payload: P = serde_json::from_value(json)
        .map_err(|e| NetError::Refused(format!("building {}: {e}", P::TYPE_URI)))?;
    let answer = client
        .task(community, network, &payload)
        .await
        .map_err(refused)?;
    serde_json::to_value(answer).map_err(|e| NetError::Refused(e.to_string()))
}

/// Allow for clock skew between the community and the network on what we sign.
fn signing_time() -> SystemTime {
    SystemTime::now() - clock::seconds(30)
}

// ------------------------------------------------------------- the community

/// The community, signing as its DID: credentials through its [`Issuer`]
/// (VTI-KEY-080), requests with its operational key (VTI-KEY-081).
pub(crate) struct Community {
    did: String,
    issuer: Issuer,
}

impl Party for Community {
    fn did(&self) -> &str {
        &self.did
    }

    /// The scope the community declares for itself everywhere: `[credentials]
    /// issuer_scope`.
    fn issuer_scope(&self) -> dtg_credentials::IssuerScope {
        self.issuer.issuer_scope()
    }

    fn sign_for<'a>(&'a self, mut document: Value, purpose: &'a str) -> SignFuture<'a> {
        Box::pin(async move {
            // `vti_vtn` signs for `assertionMethod` only a DTG credential
            // (`sign_credential_as`), an attestation artefact.
            let signed = if purpose == "authentication" {
                self.issuer
                    .signer()
                    .sign_authentication_doc(&mut document)
                    .await
            } else {
                self.issuer
                    .attest(
                        crate::credentials::issuer::ArtefactKind::Credential,
                        &mut document,
                    )
                    .await
            };
            signed.map_err(|e| VtnError::Internal(format!("sign as the community: {e}")))?;
            Ok(document)
        })
    }
}

async fn community(state: &AppState) -> Result<Community, NetError> {
    let did = state
        .config
        .read()
        .await
        .vtc_did
        .clone()
        .filter(|d| !d.is_empty())
        .ok_or_else(|| NetError::Unavailable("this community has no DID yet".into()))?;
    if state.credential_signer.is_none() {
        return Err(NetError::Unavailable(
            "this community has no signing key".into(),
        ));
    }
    let issuer = crate::credentials::Issuer::of(state)
        .await
        .map_err(|e| NetError::Unavailable(e.to_string()))?;
    Ok(Community { did, issuer })
}

/// Parties' keys, through the community's DID resolver, checked for the proof's purpose.
fn resolver(state: &AppState) -> VmKeyResolver {
    VmKeyResolver::from(state.trust_task_vm_resolver())
}

/// A client for the network at `url`, over the hardened foreign-fetch client, verifying the
/// network's answers through the community's resolver. The URL is one an administrator
/// named, so the workspace's private-endpoint opt-in applies.
fn client(state: &AppState, url: &str) -> Result<VtnClient, NetError> {
    let resolver = Arc::new(resolver(state));
    // Tests reach a fake network on loopback without TLS. Never in a production build: the
    // same gate as `crate::test_support`.
    #[cfg(any(test, feature = "test-support"))]
    if url.starts_with("http://127.0.0.1:") {
        return Ok(VtnClient::new(url).verifying(resolver));
    }
    let policy = vta_sdk::http::EndpointPolicy::process_default();
    vta_sdk::http::guard_foreign_url(url, policy)
        .map_err(|e| NetError::Refused(format!("{url}: {e}")))?;
    Ok(
        VtnClient::with_http(vta_sdk::http::foreign_fetch_client_for(policy), url)
            .verifying(resolver),
    )
}

/// Where the network delivers broadcasts for the community's groups: the same endpoint for
/// every group, since each delivery names its role.
async fn delivery_endpoint(state: &AppState) -> Result<String, NetError> {
    let base = state
        .config
        .read()
        .await
        .public_url
        .clone()
        .filter(|u| !u.is_empty())
        .ok_or_else(|| {
            NetError::Unavailable(
                "this community has no public_url, so a network cannot reach its groups".into(),
            )
        })?;
    Ok(format!("{}{DELIVERY_PATH}", base.trim_end_matches('/')))
}

async fn group(state: &AppState, group_id: &str) -> Result<crate::groups::Group, NetError> {
    crate::groups::get(state.directory.ks(), group_id)
        .await?
        .filter(|g| !g.group_did.is_empty())
        .ok_or_else(|| NetError::UnknownGroup(group_id.to_string()))
}

/// The DIDs of a group's active members.
async fn active_members(state: &AppState, group_id: &str) -> Result<Vec<String>, AppError> {
    let ks = state.directory.ks();
    let mut out = Vec::new();
    for m in crate::groups::members_of(ks, group_id).await? {
        if m.state != "active" {
            continue;
        }
        if let Some(card) = crate::directory::cards::get(ks, &m.entry_id).await? {
            out.push(card.did);
        }
    }
    out.sort();
    out.dedup();
    Ok(out)
}

// ------------------------------------------------------------------ records

pub async fn load(state: &AppState, network: &str) -> Result<Option<Membership>, AppError> {
    state
        .community_ks
        .get(format!("{KEY_PREFIX}{network}"))
        .await
}

async fn save(state: &AppState, m: &Membership) -> Result<(), AppError> {
    state
        .community_ks
        .insert(format!("{KEY_PREFIX}{}", m.network), m)
        .await
}

/// Every membership record, by network DID.
pub async fn list(state: &AppState) -> Result<Vec<Membership>, AppError> {
    let mut out: Vec<Membership> = state
        .community_ks
        .prefix_iter_raw(KEY_PREFIX.as_bytes().to_vec())
        .await?
        .into_iter()
        .filter_map(|(_, v)| serde_json::from_slice(&v).ok())
        .collect();
    out.sort_by(|a, b| a.network.cmp(&b.network));
    Ok(out)
}

async fn audit(state: &AppState, actor: &str, data: NetworkMembershipChangedData) {
    if let Some(writer) = state.audit_writer.as_ref()
        && let Err(e) = writer
            .write(actor, None, AuditEvent::NetworkMembershipChanged(data))
            .await
    {
        tracing::warn!(error = %e, "could not audit a network membership change");
    }
}

fn audit_data(network: &str, event: &str) -> NetworkMembershipChangedData {
    NetworkMembershipChangedData {
        network: network.to_string(),
        event: event.to_string(),
        role: None,
        group_id: None,
        reason: None,
        message_id: None,
        recipients: None,
    }
}

// --------------------------------------------------------------- the network

/// Read the network's profile at `url` and check it is `network`. There is nothing to sign
/// in to: each request the community sends is signed (`vtn/*` Trust Tasks).
async fn session(
    state: &AppState,
    url: &str,
    network: &str,
) -> Result<(VtnClient, Value), NetError> {
    let client = client(state, url)?;
    let profile = client.profile().await.map_err(refused)?;
    let answering = profile["did"].as_str().unwrap_or_default();
    if answering != network {
        return Err(NetError::Mismatch(format!(
            "the network at {url} answers as {answering}, not {network}"
        )));
    }
    Ok((client, profile))
}

/// The community's entry at the network, with its listing verified as the network's.
async fn own_listing(
    client: &VtnClient,
    network: &str,
    community: &Community,
    resolver: &VmKeyResolver,
) -> Result<Value, NetError> {
    Ok(own_entry(client, network, community, resolver).await?["listing"].clone())
}

/// [`own_listing`], with the rest of the entry the network answered.
async fn own_entry(
    client: &VtnClient,
    network: &str,
    community: &Community,
    resolver: &VmKeyResolver,
) -> Result<Value, NetError> {
    check_own_entry(client, network, community, resolver)
        .await
        .map_err(EntryCheck::into_net_error)
}

/// Why the community could not confirm a network lists it (`vtc/networks/preview`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListingProblem {
    /// The network answered: it holds no entry for this community.
    NotListed,
    /// The network answered with an entry whose listing does not verify as the network's,
    /// or does not list this community as a community.
    InvalidListing,
    /// The network refused the community's signed read of its own entry, so whether it
    /// lists the community is unknown. A network that cannot verify the community's
    /// signature (for one, a DID method it cannot resolve) refuses like this.
    Refused,
    /// The network did not answer the read.
    Unreachable,
}

impl ListingProblem {
    /// The wire value, under the preview's `ext."org.openvtc".listingProblem`.
    pub fn as_str(self) -> &'static str {
        match self {
            ListingProblem::NotListed => "notListed",
            ListingProblem::InvalidListing => "invalidListing",
            ListingProblem::Refused => "refused",
            ListingProblem::Unreachable => "unreachable",
        }
    }
}

/// What reading the community's own entry at a network found, short of a verified listing.
#[derive(Debug)]
enum EntryCheck {
    /// The answer is not provably the network's: its URL answers as another.
    Mismatch(String),
    Unconfirmed(ListingProblem, String),
}

impl EntryCheck {
    fn into_net_error(self) -> NetError {
        match self {
            EntryCheck::Mismatch(m) => NetError::Mismatch(m),
            EntryCheck::Unconfirmed(
                ListingProblem::NotListed | ListingProblem::InvalidListing,
                why,
            ) => NetError::NotListed(why),
            EntryCheck::Unconfirmed(ListingProblem::Refused, why) => NetError::Refused(why),
            EntryCheck::Unconfirmed(ListingProblem::Unreachable, why) => NetError::Unavailable(why),
        }
    }
}

/// Whether a refusal of `vtn/entries/show` says the network has no entry for the reader:
/// a declared `…:notListed`, or the framework's not-found (`taskFailed` with
/// `details.reason: not_found`, or a bare `notFound`). Any other refusal says nothing
/// about the entry.
fn is_no_entry(e: &ClientError) -> bool {
    let ClientError::Refused { code, details, .. } = e else {
        return false;
    };
    code.ends_with(":notListed")
        || code == "notFound"
        || (code == "taskFailed"
            && details
                .as_ref()
                .and_then(|d| d["reason"].as_str())
                .is_some_and(|r| r == vta_sdk::protocols::trust_task_reject_reasons::NOT_FOUND))
}

/// Read the community's own entry at `network` and verify its listing, telling a network
/// that answered "no entry" apart from one that refused or could not be reached.
async fn check_own_entry(
    client: &VtnClient,
    network: &str,
    community: &Community,
    resolver: &VmKeyResolver,
) -> Result<Value, EntryCheck> {
    use ListingProblem::{InvalidListing, NotListed, Refused, Unreachable};
    let payload: entries_show::Payload = serde_json::from_value(json!({ "did": community.did }))
        .map_err(|e| {
            let task = <entries_show::Payload as trust_tasks_rs::Payload>::TYPE_URI;
            EntryCheck::Unconfirmed(Refused, format!("building {task}: {e}"))
        })?;
    // A party always reads its own entry, so a "no entry" answer means it is not listed.
    // An answer that is not the network's says nothing about the entry.
    let answer = match client.task(community, network, &payload).await {
        Ok(answer) => serde_json::to_value(answer)
            .map_err(|e| EntryCheck::Unconfirmed(Refused, e.to_string()))?,
        Err(e @ ClientError::Unverified(_)) => return Err(EntryCheck::Mismatch(e.to_string())),
        Err(e) if is_no_entry(&e) => {
            return Err(EntryCheck::Unconfirmed(
                NotListed,
                format!("{network} has no entry for this community"),
            ));
        }
        Err(e @ ClientError::Transport(_)) => {
            return Err(EntryCheck::Unconfirmed(
                Unreachable,
                format!("{network} did not answer: {e}"),
            ));
        }
        Err(e) => {
            return Err(EntryCheck::Unconfirmed(
                Refused,
                format!("{network} refused this community's request: {e}"),
            ));
        }
    };
    let listing = answer["entry"]["listing"].clone();
    let vsc = verify_signed_by(&listing, network, resolver, std::time::SystemTime::now())
        .await
        .map_err(|e| {
            EntryCheck::Unconfirmed(InvalidListing, format!("the listing does not verify: {e}"))
        })?;
    if vsc.subject() != community.did || vsc.predicate() != Some(LISTS_V1) {
        return Err(EntryCheck::Unconfirmed(
            InvalidListing,
            "the network's listing does not list this community".into(),
        ));
    }
    if listing["credentialSubject"]["object"]["value"]["nodeType"].as_str()
        != Some(EntryKind::Community.node_type())
    {
        return Err(EntryCheck::Unconfirmed(
            InvalidListing,
            "the network's listing does not list this party as a community".into(),
        ));
    }
    Ok(answer["entry"].clone())
}

/// What [`preview`] found at a network.
#[derive(Debug, Clone, PartialEq)]
pub struct Preview {
    pub network: String,
    pub url: String,
    /// The network's `/.well-known/vtn` profile, as it answered.
    pub profile: Value,
    /// `Ok(entry state)` when the network verifiably lists this community; `Err((problem,
    /// why))` when that could not be confirmed, and why.
    pub listing: Result<String, (ListingProblem, String)>,
    /// The community's own record of the membership, if it holds one.
    pub membership: Option<State>,
}

/// Read a network before joining it (`vtc/networks/preview`): its profile, and whether it
/// lists this community, with the same check [`join`] makes. Signs nothing but the
/// community's own read of its entry, and changes nothing here or there.
pub async fn preview(
    state: &AppState,
    url: &str,
    expected: Option<&str>,
) -> Result<Preview, NetError> {
    let url = url.trim_end_matches('/');
    let client = client(state, url)?;
    let profile = client.profile().await.map_err(|e| match refused(e) {
        NetError::Mismatch(m) => NetError::Mismatch(m),
        other => NetError::Unavailable(format!("{url} did not answer as a network: {other}")),
    })?;
    let network = profile["did"]
        .as_str()
        .filter(|d| d.starts_with("did:"))
        .ok_or_else(|| NetError::Unavailable(format!("{url} names no network DID")))?
        .to_string();
    if let Some(expected) = expected
        && expected != network
    {
        return Err(NetError::Mismatch(format!(
            "the network at {url} answers as {network}, not {expected}"
        )));
    }
    let community = community(state).await?;
    let listing = match check_own_entry(&client, &network, &community, &resolver(state)).await {
        Ok(entry) => Ok(entry["state"].as_str().unwrap_or("listed").to_string()),
        Err(EntryCheck::Unconfirmed(problem, why)) => Err((problem, why)),
        Err(EntryCheck::Mismatch(m)) => return Err(NetError::Mismatch(m)),
    };
    let membership = load(state, &network).await?.map(|m| m.state);
    Ok(Preview {
        network,
        url: url.to_string(),
        profile,
        listing,
        membership,
    })
}

/// Register `group` for `role` with the network, and verify the network's acceptance.
async fn register_with(
    state: &AppState,
    client: &VtnClient,
    network: &str,
    community: &Community,
    role: &str,
    group: &crate::groups::Group,
    resolver: &VmKeyResolver,
) -> Result<RegisteredGroup, NetError> {
    let endpoint = delivery_endpoint(state).await?;
    let registration =
        vti_vtn::groups::register_as(community, network, role, &group.group_did, &endpoint).await?;
    // The registration is the signed `vtn/groups/register` request itself.
    let accepted: Value = client
        .send_request(&registration, network)
        .await
        .map_err(refused)?;
    let acceptance = accepted["group"]["acceptance"].clone();
    let vsc =
        verify_signed_by(&acceptance, network, resolver, std::time::SystemTime::now()).await?;
    if vsc.predicate() != Some(GROUP_REGISTERED_V1) || vsc.subject() != group.group_did {
        return Err(NetError::Refused(
            "the network's acceptance does not name the group".into(),
        ));
    }
    Ok(RegisteredGroup {
        role: role.to_string(),
        group_id: group.group_id.clone(),
        group_did: group.group_did.clone(),
        endpoint,
        registration,
        acceptance,
        registered_at: SystemTime::now(),
    })
}

/// What [`join`] checks before it signs anything: not already a member, every assigned
/// group exists with a DID, the network at `url` answers as `network`, every role it
/// requires is assigned, and it lists this community. Run before the administrator's
/// step-up, so a join that would fail does not cost them a gesture; [`join`] checks it all
/// again, since any of it can change between the two.
pub async fn join_preflight(
    state: &AppState,
    url: &str,
    network: &str,
    assignments: &[(String, String)],
) -> Result<(), NetError> {
    let community = community(state).await?;
    if load(state, network)
        .await?
        .is_some_and(|m| m.state == State::Acknowledged)
    {
        return Err(NetError::AlreadyMember);
    }
    for (_, group_id) in assignments {
        group(state, group_id).await?;
    }
    let (client, profile) = session(state, url.trim_end_matches('/'), network).await?;
    if let Some(required) = unassigned_role(&profile, assignments) {
        return Err(NetError::RoleUnassigned(required));
    }
    own_listing(&client, network, &community, &resolver(state)).await?;
    Ok(())
}

/// What [`repudiate`] checks before it signs anything: not a member, the network at `url`
/// answers as `network` and lists this community. Run before the step-up, as
/// [`join_preflight`].
pub async fn repudiate_preflight(
    state: &AppState,
    url: &str,
    network: &str,
) -> Result<(), NetError> {
    let community = community(state).await?;
    if load(state, network)
        .await?
        .is_some_and(|m| m.state == State::Acknowledged)
    {
        return Err(NetError::IsMember);
    }
    let (client, _) = session(state, url.trim_end_matches('/'), network).await?;
    own_listing(&client, network, &community, &resolver(state)).await?;
    Ok(())
}

/// What [`leave`] checks before it signs anything: the community is a member.
pub async fn leave_preflight(state: &AppState, network: &str) -> Result<(), NetError> {
    load(state, network)
        .await?
        .filter(|m| m.state == State::Acknowledged && m.grant.is_some())
        .map(|_| ())
        .ok_or(NetError::NotMember)
}

/// The first role the network's profile marks required that `assignments` leaves out.
fn unassigned_role(profile: &Value, assignments: &[(String, String)]) -> Option<String> {
    profile["roles"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|r| r["required"] == true)
        .filter_map(|r| r["name"].as_str())
        .find(|required| !assignments.iter().any(|(role, _)| role == required))
        .map(str::to_string)
}

/// Accept a network's listing: register the assigned groups, acknowledge, verify the grant.
pub async fn join(
    state: &AppState,
    actor: &str,
    url: &str,
    network: &str,
    assignments: &[(String, String)],
) -> Result<Membership, NetError> {
    let community = community(state).await?;
    if load(state, network)
        .await?
        .is_some_and(|m| m.state == State::Acknowledged)
    {
        return Err(NetError::AlreadyMember);
    }
    // Every check that needs nothing from the network, before anything is sent.
    let mut groups = Vec::new();
    for (role, group_id) in assignments {
        groups.push((role.clone(), group(state, group_id).await?));
    }
    let url = url.trim_end_matches('/');
    let (client, profile) = session(state, url, network).await?;
    if let Some(required) = unassigned_role(&profile, assignments) {
        return Err(NetError::RoleUnassigned(required));
    }
    let resolver = resolver(state);
    let listing = own_listing(&client, network, &community, &resolver).await?;

    let mut registered = Vec::new();
    for (role, g) in &groups {
        registered
            .push(register_with(state, &client, network, &community, role, g, &resolver).await?);
    }

    let offer =
        ask::<offer::Payload>(&client, &community, network, json!({})).await?["offer"].clone();
    if offer["issuer"].as_str() != Some(network)
        || offer["credentialSubject"]["id"].as_str() != Some(community.did.as_str())
    {
        return Err(NetError::Refused(
            "the network's offer is not a membership of this community".into(),
        ));
    }
    let ack = member::acknowledge_as(&offer, &community, signing_time(), None).await?;
    let answer = ask::<acknowledge::Payload>(
        &client,
        &community,
        network,
        json!({ "acknowledgement": ack }),
    )
    .await?;
    let grant = answer["entry"]["grant"].clone();
    let grant_vc =
        verify_signed_by(&grant, network, &resolver, std::time::SystemTime::now()).await?;
    let mut claims = ack.clone();
    if let Some(o) = claims.as_object_mut() {
        o.remove("proof");
    }
    let ack_vc: dtg_credentials::DTGCredential = serde_json::from_value(claims)
        .map_err(|e| NetError::Refused(format!("acknowledgement: {e}")))?;
    if grant_vc.subject() != community.did
        || !ack_vc
            .acknowledges(&grant_vc)
            .map_err(|e| NetError::Refused(e.to_string()))?
    {
        return Err(NetError::Refused(
            "the network's grant does not match the acknowledgement".into(),
        ));
    }

    let now = SystemTime::now();
    let membership = Membership {
        network: network.to_string(),
        url: url.to_string(),
        name: profile["profile"]["name"].as_str().map(str::to_string),
        state: State::Acknowledged,
        listing,
        grant: Some(grant),
        acknowledgement: Some(ack),
        repudiation: None,
        groups: registered,
        joined_at: Some(now),
        updated_at: now,
    };
    save(state, &membership).await?;
    audit(state, actor, audit_data(network, "joined")).await;
    Ok(membership)
}

/// Reject a network's listing of the community (VTI-VTN-012).
pub async fn repudiate(
    state: &AppState,
    actor: &str,
    url: &str,
    network: &str,
    reason: Option<String>,
) -> Result<Membership, NetError> {
    let community = community(state).await?;
    if load(state, network)
        .await?
        .is_some_and(|m| m.state == State::Acknowledged)
    {
        return Err(NetError::IsMember);
    }
    let url = url.trim_end_matches('/');
    let (client, profile) = session(state, url, network).await?;
    let listing = own_listing(&client, network, &community, &resolver(state)).await?;
    let repudiation = member::repudiate_as(&listing, &community, signing_time()).await?;
    ask::<repudiate_task::Payload>(
        &client,
        &community,
        network,
        json!({ "repudiation": repudiation }),
    )
    .await?;
    let membership = Membership {
        network: network.to_string(),
        url: url.to_string(),
        name: profile["profile"]["name"].as_str().map(str::to_string),
        state: State::Repudiated,
        listing,
        grant: None,
        acknowledgement: None,
        repudiation: Some(repudiation),
        groups: Vec::new(),
        joined_at: None,
        updated_at: SystemTime::now(),
    };
    save(state, &membership).await?;
    let mut data = audit_data(network, "repudiated");
    data.reason = reason;
    audit(state, actor, data).await;
    Ok(membership)
}

/// Leave a network by repudiating its grant (VTI-VTN-053).
pub async fn leave(
    state: &AppState,
    actor: &str,
    network: &str,
    reason: Option<String>,
) -> Result<Membership, NetError> {
    let community = community(state).await?;
    let mut membership = load(state, network)
        .await?
        .filter(|m| m.state == State::Acknowledged)
        .ok_or(NetError::NotMember)?;
    let grant = membership.grant.clone().ok_or(NetError::NotMember)?;
    let repudiation = member::repudiate_as(&grant, &community, signing_time()).await?;
    ask::<repudiate_task::Payload>(
        &client(state, &membership.url)?,
        &community,
        network,
        json!({ "repudiation": repudiation }),
    )
    .await?;
    membership.state = State::Departed;
    membership.repudiation = Some(repudiation);
    membership.updated_at = SystemTime::now();
    save(state, &membership).await?;
    let mut data = audit_data(network, "left");
    data.reason = reason;
    audit(state, actor, data).await;
    Ok(membership)
}

/// Register (or re-register) a community group for one of the network's roles.
pub async fn register_group(
    state: &AppState,
    actor: &str,
    network: &str,
    role: &str,
    group_id: &str,
) -> Result<Membership, NetError> {
    let community = community(state).await?;
    let mut membership = load(state, network)
        .await?
        .filter(|m| m.state == State::Acknowledged)
        .ok_or(NetError::NotMember)?;
    let g = group(state, group_id).await?;
    let client = client(state, &membership.url)?;
    let registered = register_with(
        state,
        &client,
        network,
        &community,
        role,
        &g,
        &resolver(state),
    )
    .await?;
    membership.groups.retain(|r| r.role != role);
    membership.groups.push(registered);
    membership.groups.sort_by(|a, b| a.role.cmp(&b.role));
    membership.updated_at = SystemTime::now();
    save(state, &membership).await?;
    let mut data = audit_data(network, "groupRegistered");
    data.role = Some(role.to_string());
    data.group_id = Some(group_id.to_string());
    audit(state, actor, data).await;
    Ok(membership)
}

// ------------------------------------------------------------------ deliver

/// The network `deliverer` (the delivery's verified signer) delivers a broadcast for its
/// `role` (`vtc/networks/deliver/0.1`). Verified end to end, then pushed to the active
/// members of the group this community registered for that role. Answers the status.
pub async fn deliver(
    state: &AppState,
    deliverer: &str,
    role: &str,
    envelope: Envelope,
) -> Result<Value, NetError> {
    // Who delivers first: a party this community has not joined learns nothing more.
    let membership = load(state, deliverer)
        .await?
        .filter(|m| m.state == State::Acknowledged)
        .ok_or(NetError::NotMember)?;
    let registered = membership
        .groups
        .iter()
        .find(|r| r.role == role)
        .ok_or_else(|| {
            NetError::RoleUnregistered(format!(
                "this community registered no group for {role} with {deliverer}"
            ))
        })?;
    let group_id = registered.group_id.as_str();
    let verified = relay::verify(
        &envelope,
        &resolver(state),
        std::time::SystemTime::now(),
        relay::DEFAULT_MAX_HOPS,
    )
    .await
    .map_err(|e| NetError::Rejected(e.to_string()))?;
    // The last hop is the deliverer's, to the group it registered for the role.
    if verified.from != deliverer {
        return Err(NetError::Rejected(format!(
            "the envelope's last hop is {}'s, not the deliverer's",
            verified.from
        )));
    }
    if verified.to != registered.group_did {
        return Err(NetError::Rejected(
            "the envelope is not addressed to the group registered for this role".into(),
        ));
    }
    let first = state
        .community_ks
        .insert_if_absent(format!("{SEEN_PREFIX}{}", verified.id), &SystemTime::now())
        .await?;
    if !first {
        return Ok(json!({ "status": "duplicate" }));
    }
    let payload = json!({
        "network": deliverer,
        "role": registered.role,
        "groupId": group_id,
        "envelope": envelope,
    });
    let members = active_members(state, group_id).await?;
    let mut queued = 0u32;
    for did in &members {
        match push_document(state, did, NOTICE_TYPE, payload.clone(), Thread::New).await {
            Ok(_) => queued += 1,
            Err(e) => tracing::warn!(member = %did, error = %e, "could not queue a network notice"),
        }
    }
    let mut data = audit_data(&verified.from, "broadcastRelayed");
    data.role = Some(registered.role.clone());
    data.group_id = Some(group_id.to_string());
    data.message_id = Some(verified.id.clone());
    data.recipients = Some(queued);
    audit(state, &verified.from, data).await;
    tracing::info!(
        network = %verified.from,
        group = group_id,
        members = members.len(),
        queued,
        "network broadcast relayed to a group"
    );
    Ok(json!({ "status": "delivered" }))
}

// ----------------------------------------------------------------- evidence

/// The chain links `caller` may present: for each group they are an active member of, and
/// each network that group is registered with.
pub async fn evidence(
    state: &AppState,
    caller: &str,
    group_filter: Option<&str>,
    network_filter: Option<&str>,
) -> Result<Vec<Value>, AppError> {
    let mut links = Vec::new();
    for m in list(state).await? {
        if m.state != State::Acknowledged || network_filter.is_some_and(|n| n != m.network) {
            continue;
        }
        for g in &m.groups {
            if group_filter.is_some_and(|f| f != g.group_id) {
                continue;
            }
            if !active_members(state, &g.group_id)
                .await?
                .iter()
                .any(|d| d == caller)
            {
                continue;
            }
            links.push(json!({
                "groupId": g.group_id,
                "groupDid": g.group_did,
                "network": m.network,
                "role": g.role,
                "registration": g.registration,
                "acceptance": g.acceptance,
            }));
        }
    }
    Ok(links)
}

#[cfg(test)]
mod tests;
