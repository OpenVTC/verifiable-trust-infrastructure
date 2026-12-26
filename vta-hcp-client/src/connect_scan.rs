//! The connect scan (design note §3.3, links specification flows `vta-ask` and
//! `hcp-connect`): a site that knows no VTA starts a grant with a code, the
//! person's VTA answers with the signed task `hcp/grants/vta-answer`, and the
//! site then sends `hcp/grants/request` to the VTA that answered.
//!
//! 1. [`ConnectScan::new`] makes the grant client (a `did:key`), a request id
//!    (a lower-case version 4 UUID) and holds the site's `did:peer`, on the
//!    site's own mediator, for the answer. [`ConnectScan::vta_ask_link`] is
//!    the code to show.
//! 2. The VTA's answer arrives on the site's mediator. [`ConnectScan::accept`]
//!    reads it: the first answer that meets every requirement wins, and every
//!    other is ignored and changes nothing.
//! 3. [`ConnectScan::request_access`] builds the client for the VTA that
//!    answered and sends `hcp/grants/request` on the thread
//!    `urn:uuid:<request id>`. The person decides on it in their wallet (the
//!    `hcp-connect` screen, [`ConnectScan::connect_link`]); the match number is
//!    a convention of some wallets ([`match_number`]), never a requirement.
//!
//! # What an answer must be
//!
//! An answer is read only when it is the task [`VTA_ANSWER`], addressed to the
//! site's `did:peer`, carrying exactly `{ requestId }` of this code, inside the
//! code's life, and **proven**: an `authentication` proof that verifies as its
//! `issuer`. Nothing unproven is acted on, and the issuer's DID and the hosts
//! its document names are checked against the host rules (VTI-LNK-060,
//! [`crate::host_rules`]) before they are contacted: the DID's text before it
//! is resolved, the document's mediators and endpoints before the client opens
//! a session. An answer that fails any of this is ignored with no reply and
//! does not count as the first.
//!
//! # What it does not settle
//!
//! A signature shows which DID answered, not that the answerer is the person
//! at the site's screen: anyone who sees the code can answer it first with a
//! VTA of their own. The visitor must confirm what arrived
//! (`docs/05-design-notes/native-hcp-developer.md` §3.2) before it is used.
//! The mediator inbox ([`MediatorInbox`]) is not proven against a live
//! mediator.

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::sync::Mutex;
use vta_sdk::specs::hcp::grants::vta_answer::v0_1 as vta_answer;
use vta_sdk::trust_task_proof::TrustTaskVmResolver;

use crate::client::{GrantStatus, HcpClient};
use crate::config::{ClientSecrets, HcpConfig, resolve_document};
use crate::error::HcpError;
use crate::host_rules;
use crate::one_scan::{
    CLOCK_SKEW, LINK_HOST, MAX_CODE_LIFETIME, clean_label, encode_from, issued_at, minus,
    percent_decode, percent_encode, plus, proven_by, same_id,
};
use crate::uris::VTA_ANSWER;
use crate::wire::choose_leg;

/// The `vta-ask` flow, in path form.
pub const VTA_ASK_FLOW: &str = "/vti/flow/vta-ask/0.1";
/// The `hcp-connect` flow, in path form.
pub const HCP_CONNECT_FLOW: &str = "/vti/flow/hcp-connect/0.1";
const HCP_CONNECT_FLOW_ABSOLUTE: &str = "https://link.trustoverip.org/vti/flow/hcp-connect/0.1";
/// The longest a `vta-ask` link may be, in bytes (VTI-LNK-144).
pub const VTA_ASK_MAX_LINK_BYTES: usize = 1000;
/// The longest an `hcp-connect` link may be, in bytes: VTI-LNK-081's limit at
/// QR level M (VTI-LNK-145).
pub const HCP_CONNECT_MAX_LINK_BYTES: usize = 251;

/// Why a link was not read. The names are the links specification's reasons
/// (VTI-LNK-020); a wallet shows the person only their outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum LinkReason {
    /// Not an `https://link.trustoverip.org/t#…` link of this crate's flows.
    NotOurs,
    /// Longer than the flow allows.
    TooLong,
    /// A name given more than once.
    RepeatedParam,
    /// A member that is not `name=value`, or a value that does not decode.
    BadGrammar,
    /// `_from` absent.
    MissingFrom,
    /// `_from` is not a contact the flow allows.
    FromNotAllowed,
    /// `_id` is not a lower-case version 4 UUID (absent included).
    BadId,
    /// `_exp` absent where the flow requires it.
    MissingExp,
    /// `_exp` is not a number, or is more than ten minutes ahead.
    BadExp,
    /// `_exp` has passed.
    Expired,
    /// `_type` absent or not a flow `_type`.
    BadType,
    /// A version of the flow this crate does not read.
    UnsupportedVersion,
    /// Another flow.
    UnknownFlow,
    /// A name the flow does not allow.
    UnknownName,
    /// `_agent` is not an Ed25519 `did:key`.
    BadAgent,
}

impl LinkReason {
    /// The specification's name for the reason.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NotOurs => "not-ours",
            Self::TooLong => "too-long",
            Self::RepeatedParam => "repeated-param",
            Self::BadGrammar => "bad-grammar",
            Self::MissingFrom => "missing-from",
            Self::FromNotAllowed => "from-not-allowed",
            Self::BadId => "bad-id",
            Self::MissingExp => "missing-exp",
            Self::BadExp => "bad-exp",
            Self::Expired => "expired",
            Self::BadType => "bad-type",
            Self::UnsupportedVersion => "unsupported-version",
            Self::UnknownFlow => "unknown-flow",
            Self::UnknownName => "unknown-name",
            Self::BadAgent => "bad-agent",
        }
    }
}

impl std::fmt::Display for LinkReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A lower-case version 4 UUID with hyphens (VTI-LNK-140).
pub fn is_request_id(id: &str) -> bool {
    let b = id.as_bytes();
    b.len() == 36
        && b.iter().enumerate().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => *c == b'-',
            14 => *c == b'4',
            19 => matches!(c, b'8' | b'9' | b'a' | b'b'),
            _ => matches!(c, b'0'..=b'9' | b'a'..=b'f'),
        })
}

/// An Ed25519 `did:key`: `did:key:z6Mk` and 44 base58 characters.
pub fn is_ed25519_did_key(did: &str) -> bool {
    did.strip_prefix("did:key:z6Mk").is_some_and(|rest| {
        rest.len() == 44
            && rest
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() && !matches!(b, b'0' | b'O' | b'I' | b'l'))
    })
}

/// A `did:peer` of numalgo 2.
fn is_peer_2(did: &str) -> bool {
    did.strip_prefix("did:peer:2.")
        .is_some_and(|r| !r.is_empty())
}

/// The match number some wallets ask the person to type (VTI-LNK-148): the
/// first 4 bytes of `SHA-256(UTF-8(thread_id) || 0x00 || UTF-8(client_vid))`
/// as an unsigned big-endian integer, modulo 10000, in 4 digits with leading
/// zeros. Anyone who sees the code can compute it: it is a comparison, not
/// authentication, and the connect scan never requires it.
pub fn match_number(thread_id: &str, client_vid: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(thread_id.as_bytes());
    hasher.update([0u8]);
    hasher.update(client_vid.as_bytes());
    let d = hasher.finalize();
    let value = u32::from_be_bytes([d[0], d[1], d[2], d[3]]);
    format!("{:04}", value % 10_000)
}

// ─── Reading links ────────────────────────────────────────────────────────

fn fragment_of(link: &str) -> Result<&str, LinkReason> {
    link.strip_prefix(&format!("https://{LINK_HOST}/t#"))
        .ok_or(LinkReason::NotOurs)
}

/// The members of a fragment, decoded, each name at most once.
fn members(fragment: &str) -> Result<Vec<(String, String)>, LinkReason> {
    let mut out: Vec<(String, String)> = Vec::new();
    for member in fragment.split('&') {
        if member.is_empty() {
            return Err(LinkReason::BadGrammar);
        }
        let (name, value) = member.split_once('=').ok_or(LinkReason::BadGrammar)?;
        let value = percent_decode(value).ok_or(LinkReason::BadGrammar)?;
        if out.iter().any(|(n, _)| n == name) {
            return Err(LinkReason::RepeatedParam);
        }
        out.push((name.to_string(), value));
    }
    Ok(out)
}

fn take(members: &[(String, String)], name: &str) -> Option<String> {
    members
        .iter()
        .find(|(n, _)| n == name)
        .map(|(_, v)| v.clone())
}

/// The flow a `_type` names, and its version, or the reason it is no `_type`.
fn flow_of(typ: Option<String>, expected: &str) -> Result<(), LinkReason> {
    let typ = typ.ok_or(LinkReason::BadType)?;
    let path = typ
        .strip_prefix("https://link.trustoverip.org")
        .unwrap_or(&typ);
    if !path.starts_with('/') {
        return Err(LinkReason::BadType);
    }
    if path == expected {
        return Ok(());
    }
    let (flow, version) = path.rsplit_once('/').ok_or(LinkReason::BadType)?;
    let expected_flow = expected.rsplit_once('/').map(|(f, _)| f);
    let well_formed = version.split_once('.').is_some_and(|(a, b)| {
        !a.is_empty() && !b.is_empty() && a.bytes().chain(b.bytes()).all(|c| c.is_ascii_digit())
    });
    if !well_formed {
        return Err(LinkReason::BadType);
    }
    if Some(flow) == expected_flow {
        Err(LinkReason::UnsupportedVersion)
    } else {
        Err(LinkReason::UnknownFlow)
    }
}

/// What a `vta-ask` code says (the reader's side, for a wallet in the kit and
/// for the vectors).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct VtaAskCode {
    /// The site's `did:peer` (`_from`).
    pub site_did: String,
    /// The request id (`_id`).
    pub request_id: String,
    /// When the code stops working (`_exp`).
    pub expires_at: i64,
    /// The site's name for itself, cleaned; empty when absent or repeated.
    pub label: String,
    /// `_c=site`.
    pub from_site: bool,
    /// The grant client's `did:key` (`_agent`), when the code names one.
    pub agent: Option<String>,
}

/// Read a `vta-ask` link at `now` (seconds since the epoch), as the links
/// specification's flow states (VTI-LNK-140, -143, -144).
pub fn read_vta_ask(link: &str, now: i64) -> Result<VtaAskCode, LinkReason> {
    if link.len() > VTA_ASK_MAX_LINK_BYTES {
        return Err(LinkReason::TooLong);
    }
    let fragment = fragment_of(link)?;
    // A repeated `_label` or `_c` reads as absent, not as a refusal (VTI-LNK-143),
    // so those two are counted apart from the reserved names.
    let (mut label_count, mut c_count) = (0, 0);
    let mut reserved = Vec::new();
    for member in fragment.split('&') {
        match member.split_once('=').map(|(n, _)| n) {
            Some("_label") => label_count += 1,
            Some("_c") => c_count += 1,
            _ => reserved.push(member),
        }
    }
    let ms = members(&reserved.join("&"))?;
    let all = members_lenient(fragment)?;
    flow_of(take(&ms, "_type"), VTA_ASK_FLOW)?;
    let site_did = take(&ms, "_from").ok_or(LinkReason::MissingFrom)?;
    if !is_peer_2(&site_did) {
        return Err(LinkReason::FromNotAllowed);
    }
    let request_id = take(&ms, "_id").ok_or(LinkReason::BadId)?;
    if !is_request_id(&request_id) {
        return Err(LinkReason::BadId);
    }
    let expires_at = take(&ms, "_exp")
        .ok_or(LinkReason::MissingExp)?
        .parse::<i64>()
        .map_err(|_| LinkReason::BadExp)?;
    if expires_at.saturating_add(60) <= now {
        return Err(LinkReason::Expired);
    }
    if expires_at > now.saturating_add(MAX_CODE_LIFETIME.as_secs() as i64 + 60) {
        return Err(LinkReason::BadExp);
    }
    let label = if label_count == 1 {
        take(&all, "_label")
            .map(|l| clean_label(&l))
            .unwrap_or_default()
    } else {
        String::new()
    };
    let from_site = c_count == 1 && take(&all, "_c").as_deref() == Some("site");
    let agent = match take(&ms, "_agent") {
        None => None,
        Some(a) if is_ed25519_did_key(&a) => Some(a),
        // A bad `_agent` is ignored: the answer is still sent, and the reader
        // goes no further than it (VTI-LNK-143).
        Some(_) => None,
    };
    Ok(VtaAskCode {
        site_did,
        request_id,
        expires_at,
        label,
        from_site,
        agent,
    })
}

/// Every member decoded, with repeated names keeping the first.
fn members_lenient(fragment: &str) -> Result<Vec<(String, String)>, LinkReason> {
    let mut out: Vec<(String, String)> = Vec::new();
    for member in fragment.split('&') {
        let (name, value) = member.split_once('=').ok_or(LinkReason::BadGrammar)?;
        let value = percent_decode(value).ok_or(LinkReason::BadGrammar)?;
        if !out.iter().any(|(n, _)| n == name) {
            out.push((name.to_string(), value));
        }
    }
    Ok(out)
}

/// What an `hcp-connect` link says.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct HcpConnectLink {
    /// The grant client (`_from`), an Ed25519 `did:key`.
    pub client_vid: String,
    /// The request's UUID (`_id`).
    pub uuid: String,
    /// The thread the request was sent on: `urn:uuid:<uuid>`.
    pub thread_id: String,
}

/// Read an `hcp-connect` link (VTI-LNK-145, -146): `_from`, `_id` and `_type`
/// once each; other `_`-names are skipped and counted toward the length; a
/// name that does not begin with `_` is refused; `_exp` is refused with
/// `bad-exp`, since the link carries no expiry.
///
/// The checks run in VTI-LNK-020's order, so a link that fails two of them is
/// refused for the one the specification names first: the general rules, then
/// the flow's resolution (step 8), then the flow's own field rules (step 9) —
/// `from-not-allowed`, `too-long` at 251 bytes, a UUID `_id`, no `_exp`.
pub fn read_hcp_connect(link: &str) -> Result<HcpConnectLink, LinkReason> {
    // Step 1: the general bound on any trigger link.
    if link.chars().count() > MAX_TRIGGER_LINK_CODE_POINTS {
        return Err(LinkReason::TooLong);
    }
    // Steps 2–5.
    let fragment = fragment_of(link)?;
    let ms = members(fragment)?;
    if ms.iter().any(|(n, _)| !n.starts_with('_')) {
        return Err(LinkReason::UnknownName);
    }
    // Step 6.
    let client_vid = take(&ms, "_from").ok_or(LinkReason::MissingFrom)?;
    // Step 7: `_id` present; `_exp`, if present, an epoch (VTI-LNK-036).
    let uuid = take(&ms, "_id").ok_or(LinkReason::BadId)?;
    let exp = take(&ms, "_exp");
    if exp.as_deref().is_some_and(|e| !is_link_epoch(e)) {
        return Err(LinkReason::BadExp);
    }
    // Step 8: the flow.
    let typ = take(&ms, "_type");
    let flow_ok = matches!(
        typ.as_deref(),
        Some(HCP_CONNECT_FLOW | HCP_CONNECT_FLOW_ABSOLUTE)
    );
    if !flow_ok {
        flow_of(typ, HCP_CONNECT_FLOW)?;
    }
    // Step 9: the flow's own rules (VTI-LNK-145).
    if !is_ed25519_did_key(&client_vid) {
        return Err(LinkReason::FromNotAllowed);
    }
    if link.len() > HCP_CONNECT_MAX_LINK_BYTES {
        return Err(LinkReason::TooLong);
    }
    if !is_request_id(&uuid) {
        return Err(LinkReason::BadId);
    }
    if exp.is_some() {
        return Err(LinkReason::BadExp);
    }
    Ok(HcpConnectLink {
        thread_id: format!("urn:uuid:{uuid}"),
        client_vid,
        uuid,
    })
}

/// VTI-LNK-020 step 1: no trigger link is longer than this, in code points.
const MAX_TRIGGER_LINK_CODE_POINTS: usize = 1_536;

/// VTI-LNK-036: UTC epoch seconds as a decimal integer — `0`, or with no
/// leading zero — at most 2^53−1.
fn is_link_epoch(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| b.is_ascii_digit())
        && (s == "0" || !s.starts_with('0'))
        && s.parse::<u64>().is_ok_and(|v| v < (1u64 << 53))
}

// ─── The scan ─────────────────────────────────────────────────────────────

/// Where the site learns the DID documents the host rules read: the VTA's, and
/// each mediator's. Injected so the checks run without a network.
#[async_trait::async_trait]
pub trait DidDocuments: Send + Sync {
    /// The document of `did`, or `None` when it does not resolve.
    async fn document(&self, did: &str) -> Option<Value>;
}

/// The environment's DID resolver, or the one given.
pub struct ResolverDocuments(pub Option<affinidi_did_resolver_cache_sdk::DIDCacheClient>);

#[async_trait::async_trait]
impl DidDocuments for ResolverDocuments {
    async fn document(&self, did: &str) -> Option<Value> {
        resolve_document(did, self.0.as_ref()).await.ok()
    }
}

/// What reading an answer led to.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Verdict {
    /// The first valid answer: this VTA answered, and nothing else is read.
    Accepted {
        /// The DID that answered (the document's `issuer`).
        vta_did: String,
    },
    /// Not acted on, and not the first: nothing changed. Never answered.
    Ignored(&'static str),
}

struct Phase {
    answered: Option<String>,
}

/// One connect scan: the code, the grant client and the first answer.
pub struct ConnectScan {
    site_did: String,
    /// The grant client's `did:key` and its Ed25519 key (multibase), kept
    /// as text so they are never printed (no `Debug` on this type).
    client_did: String,
    client_key: String,
    request_id: String,
    created_at: SystemTime,
    expires_at: i64,
    label: String,
    from_site: bool,
    phase: Mutex<Phase>,
}

impl ConnectScan {
    /// A scan for `site_did` (a `did:peer:2` on the site's own mediator), with
    /// a fresh grant client and request id, open for `lifetime` (at least a
    /// second, at most [`MAX_CODE_LIFETIME`]).
    pub fn new(
        site_did: &str,
        label: &str,
        now: SystemTime,
        lifetime: Duration,
    ) -> Result<Self, HcpError> {
        Self::with_client(site_did, ClientSecrets::mint()?, label, now, lifetime)
    }

    /// [`ConnectScan::new`] with the grant client given: an Ed25519 `did:key`.
    pub fn with_client(
        site_did: &str,
        grant_client: ClientSecrets,
        label: &str,
        now: SystemTime,
        lifetime: Duration,
    ) -> Result<Self, HcpError> {
        Self::with_request_id(
            site_did,
            grant_client,
            &uuid::Uuid::new_v4().to_string(),
            label,
            now,
            lifetime,
        )
    }

    /// [`ConnectScan::with_client`] with the request id given (tests, vectors).
    pub fn with_request_id(
        site_did: &str,
        grant_client: ClientSecrets,
        request_id: &str,
        label: &str,
        now: SystemTime,
        lifetime: Duration,
    ) -> Result<Self, HcpError> {
        if !is_peer_2(site_did) {
            return Err(HcpError::InvalidArguments(format!(
                "a connect scan names a did:peer:2 site, not `{site_did}`"
            )));
        }
        let ClientSecrets::DidKey {
            did: client_did,
            key_multibase: client_key,
        } = grant_client
        else {
            return Err(HcpError::InvalidArguments(
                "the grant client is an Ed25519 did:key".into(),
            ));
        };
        if !is_ed25519_did_key(&client_did) {
            return Err(HcpError::InvalidArguments(
                "the grant client is an Ed25519 did:key".into(),
            ));
        }
        if !is_request_id(request_id) {
            return Err(HcpError::InvalidArguments(
                "a request id is a lower-case version 4 UUID".into(),
            ));
        }
        let secs = lifetime.as_secs().clamp(1, MAX_CODE_LIFETIME.as_secs());
        Ok(Self {
            site_did: site_did.to_string(),
            client_did,
            client_key,
            request_id: request_id.to_string(),
            created_at: now,
            expires_at: affinidi_time::unix_seconds(now)
                .saturating_add(i64::try_from(secs).unwrap_or(i64::MAX)),
            label: clean_label(label),
            from_site: false,
            phase: Mutex::new(Phase { answered: None }),
        })
    }

    /// The same scan, marked as shown on a website (`_c=site`).
    #[must_use]
    pub fn shown_on_site(mut self) -> Self {
        self.from_site = true;
        self
    }

    /// The site's `did:peer`.
    pub fn site_did(&self) -> &str {
        &self.site_did
    }

    /// The grant client's `did:key`.
    pub fn client_did(&self) -> &str {
        &self.client_did
    }

    /// The request id (the code's `_id`).
    pub fn request_id(&self) -> &str {
        &self.request_id
    }

    /// The thread the grant request goes on: `urn:uuid:<request id>`.
    pub fn thread_id(&self) -> String {
        format!("urn:uuid:{}", self.request_id)
    }

    /// When the code stops working, in seconds since the epoch.
    pub fn expires_at(&self) -> i64 {
        self.expires_at
    }

    /// Whether the code has stopped working at `now`.
    pub fn expired_at(&self, now: SystemTime) -> bool {
        affinidi_time::unix_seconds(now) >= self.expires_at
    }

    /// The match number a wallet may ask for (see [`match_number`]).
    pub fn match_number(&self) -> String {
        match_number(&self.thread_id(), self.client_did())
    }

    /// The `vta-ask` code to show: a link, which is also what a QR code draws.
    pub fn vta_ask_link(&self) -> Result<String, HcpError> {
        let mut link = format!(
            "https://{LINK_HOST}/t#_from={}&_id={}&_exp={}",
            encode_from(&self.site_did),
            self.request_id,
            self.expires_at
        );
        if !self.label.is_empty() {
            link.push_str("&_label=");
            link.push_str(&percent_encode(&self.label));
        }
        if self.from_site {
            link.push_str("&_c=site");
        }
        link.push_str(&format!(
            "&_agent={}&_type={VTA_ASK_FLOW}",
            self.client_did()
        ));
        if link.len() > VTA_ASK_MAX_LINK_BYTES {
            return Err(HcpError::InvalidArguments(format!(
                "the code is {} bytes, over the {VTA_ASK_MAX_LINK_BYTES} a phone reads",
                link.len()
            )));
        }
        Ok(link)
    }

    /// The `hcp-connect` link for this scan's request: what the wallet builds
    /// for itself after it answers, and what a terminal client shows when it
    /// skips the first step.
    pub fn connect_link(&self) -> String {
        format!(
            "https://{LINK_HOST}/t#_from={}&_id={}&_type={HCP_CONNECT_FLOW}",
            self.client_did(),
            self.request_id
        )
    }

    /// The VTA that answered first, if one has.
    pub async fn answered_by(&self) -> Option<String> {
        self.phase.lock().await.answered.clone()
    }

    /// Read an answer that arrived at `now`. The first that meets every
    /// requirement is [`Verdict::Accepted`]; every other, and every later one
    /// whatever it says, is [`Verdict::Ignored`]: no reply, nothing changed.
    pub async fn accept(
        &self,
        doc: &Value,
        now: SystemTime,
        resolver: &TrustTaskVmResolver,
        docs: &dyn DidDocuments,
    ) -> Verdict {
        use Verdict::Ignored;
        if self.phase.lock().await.answered.is_some() {
            return Ignored("an answer was already taken");
        }
        if self.expired_at(now) {
            return Ignored("the code has expired");
        }
        if doc.get("type").and_then(Value::as_str) != Some(VTA_ANSWER) {
            return Ignored("not a VTA answer");
        }
        if doc.get("recipient").and_then(Value::as_str) != Some(self.site_did.as_str()) {
            return Ignored("not addressed to this site");
        }
        let payload_ok = doc
            .get("payload")
            .and_then(|p| serde_json::from_value::<vta_answer::Payload>(p.clone()).ok())
            .is_some_and(|p| same_id(&p.request_id, &self.request_id));
        if !payload_ok {
            return Ignored("the payload is not exactly this code's requestId");
        }
        let Some(vta) = doc.get("issuer").and_then(Value::as_str) else {
            return Ignored("no issuer");
        };
        if !vta.starts_with("did:") || vta == self.site_did || vta == self.client_did() {
            return Ignored("the issuer is not a VTA's DID");
        }
        let issued = issued_at(doc);
        let window_ok = issued.is_some_and(|t| {
            plus(now, CLOCK_SKEW).is_none_or(|latest| t <= latest)
                && minus(self.created_at, CLOCK_SKEW).is_none_or(|earliest| t >= earliest)
        });
        if !window_ok {
            return Ignored("issued outside the code's life");
        }
        if let Some(ends) = doc
            .get("expiresAt")
            .and_then(Value::as_str)
            .and_then(|t| affinidi_time::parse_rfc3339(t).ok())
            && ends <= now
        {
            return Ignored("the answer itself has expired");
        }
        // The host rules come before anything is resolved or contacted
        // (VTI-LNK-060): resolving a did:web is a contact.
        if !host_rules::did_is_allowed(vta) {
            return Ignored("the VTA's DID breaks the host rules");
        }
        if !proven_by(doc, vta, resolver).await {
            return Ignored("no proof, or one that does not verify as the issuer");
        }
        if let Err(why) = check_vta_hosts(vta, docs).await {
            return Ignored(why);
        }
        let mut phase = self.phase.lock().await;
        if phase.answered.is_some() {
            return Ignored("an answer was already taken");
        }
        phase.answered = Some(vta.to_string());
        Verdict::Accepted {
            vta_did: vta.to_string(),
        }
    }

    /// The client for the VTA that answered. `config` is told the VTA and uses
    /// the grant client's own identity; set the resolver, hub and observer on
    /// it as for any client.
    pub fn config_for(&self, vta_did: &str) -> HcpConfig {
        let client = ClientSecrets::did_key(self.client_did.clone(), self.client_key.clone());
        HcpConfig::new(client, vta_did)
    }

    /// Send `hcp/grants/request` with `payload` to the VTA that answered, on
    /// this scan's thread, as the grant client; the person then decides in
    /// their wallet. Refused (`Identity`) while no VTA has answered.
    ///
    /// `config` is [`config_for`](Self::config_for)'s result, which the host
    /// may adjust (resolver, hub, observer) before the call.
    pub async fn request_access(
        &self,
        config: HcpConfig,
        payload: Value,
    ) -> Result<(Arc<HcpClient>, GrantStatus), HcpError> {
        let client = HcpClient::new(config)?;
        let status = self.request_access_via(&client, payload).await?;
        Ok((client, status))
    }

    /// [`request_access`](Self::request_access) through a client the host
    /// built. Nothing is sent unless a VTA has answered, the client is the
    /// grant client of this code, and it is the VTA that answered's.
    pub async fn request_access_via(
        &self,
        client: &Arc<HcpClient>,
        payload: Value,
    ) -> Result<GrantStatus, HcpError> {
        let answered = self.answered_by().await.ok_or_else(|| {
            HcpError::Identity("no VTA has answered this code; nothing is sent".into())
        })?;
        if client.vta_did() != answered || client.did() != self.client_did() {
            return Err(HcpError::Identity(
                "the client is not the grant client of this code for the VTA that answered".into(),
            ));
        }
        client.request_access_on(payload, self.thread_id()).await
    }
}

/// The VTA's document, its transport, and every mediator and endpoint host
/// it names, against the host rules. Nothing is contacted past the
/// resolution of documents whose DIDs have passed.
pub(crate) async fn check_vta_hosts(
    vta: &str,
    docs: &dyn DidDocuments,
) -> Result<crate::wire::Leg, &'static str> {
    let Some(document) = docs.document(vta).await else {
        return Err("the VTA's DID does not resolve");
    };
    let Ok((leg, _)) = choose_leg(vta, &document) else {
        return Err("the VTA advertises neither TSP nor DIDComm");
    };
    if !host_rules::endpoints_are_allowed(&document) {
        return Err("an endpoint host in the VTA's document breaks the host rules");
    }
    for mediator in host_rules::endpoint_dids(&document) {
        if !host_rules::did_is_allowed(&mediator) {
            return Err("a mediator the VTA names breaks the host rules");
        }
        // A mediator's own document is read only for the hosts it names.
        if mediator.starts_with("did:web") {
            let Some(mdoc) = docs.document(&mediator).await else {
                return Err("a mediator the VTA names does not resolve");
            };
            if !host_rules::endpoints_are_allowed(&mdoc) {
                return Err("an endpoint host in a mediator's document breaks the host rules");
            }
        }
    }
    Ok(leg)
}

/// Wait for the first answer: read documents from `inbox` until one is
/// accepted, the code expires or `max_wait` passes. Bounded, and sends
/// nothing.
pub async fn wait_for_answer(
    scan: &ConnectScan,
    inbox: &dyn AnswerInbox,
    resolver: &TrustTaskVmResolver,
    docs: &dyn DidDocuments,
    max_wait: Duration,
) -> Option<String> {
    let deadline = tokio::time::Instant::now() + max_wait;
    loop {
        let now = affinidi_time::now();
        if scan.expired_at(now) {
            return None;
        }
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        if left.is_zero() {
            return None;
        }
        let step = left.as_secs().clamp(1, 5);
        if let Some(doc) = inbox.next_document(step).await
            && let Verdict::Accepted { vta_did } = scan
                .accept(&doc, affinidi_time::now(), resolver, docs)
                .await
        {
            return Some(vta_did);
        }
    }
}

/// Where answers to the code arrive: what the site's mediator delivers.
#[async_trait::async_trait]
pub trait AnswerInbox: Send + Sync {
    /// The next document that arrived, or `None` after `timeout_secs`.
    async fn next_document(&self, timeout_secs: u64) -> Option<Value>;
}

/// The site's session with its own mediator, read for answers.
///
/// **Not proven live.** It listens as the site's `did:peer` on the mediator the
/// site's DID names and hands over each Trust Task document that arrives, TSP
/// or DIDComm; the sender is not authenticated by it (the document's proof is
/// what [`ConnectScan::accept`] reads). Whether a mediator delivers an
/// anonymous-sender answer to a `did:peer`, and whether this session may
/// connect as one, has not been run against a real mediator.
pub struct MediatorInbox {
    session: vta_sdk::didcomm_session::DIDCommSession,
}

impl MediatorInbox {
    /// Connect as the site (`site` from [`ClientSecrets::mint_site`]) to
    /// `mediator_did`, keeping what arrived while it was away.
    pub async fn connect(site: &ClientSecrets, mediator_did: &str) -> Result<Self, HcpError> {
        let ClientSecrets::Bundle(bundle) = site else {
            return Err(HcpError::Identity(
                "the site's identity is a did:peer bundle (ClientSecrets::mint_site)".into(),
            ));
        };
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
        Ok(Self { session })
    }

    /// Close the session.
    pub async fn shutdown(&self) {
        self.session.shutdown().await;
    }
}

#[async_trait::async_trait]
impl AnswerInbox for MediatorInbox {
    async fn next_document(&self, timeout_secs: u64) -> Option<Value> {
        let raw = self.session.receive_next(timeout_secs).await.ok()??;
        let value: Value = serde_json::from_str(&raw).ok()?;
        // DIDComm hands back the message, the document its body; TSP the document.
        match value.get("body").filter(|b| b.get("type").is_some()) {
            Some(body) => Some(body.clone()),
            None => value.get("type").is_some().then_some(value),
        }
    }
}

#[cfg(test)]
mod tests;
