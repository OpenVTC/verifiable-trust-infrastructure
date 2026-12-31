//! A one-scan start (`hcp/grants/fetch-request/0.1` and `hcp/grants/issued/0.1`,
//! hcp.md §5.3): the site shows a code, the person scans it, their VTA fetches
//! the site's grant request from the site, and once the person approves the VTA
//! pushes the grant to the site. The site never sends a request first and never
//! polls.
//!
//! This module holds the code and the pure checks on what the VTA sends. The
//! exchange itself — the offer, the hand-over, the push and its
//! acknowledgement — is [`HcpClient::offer_by_code`](crate::HcpClient::offer_by_code)
//! and [`HcpClient::wait_for_pushed_grant`](crate::HcpClient::wait_for_pushed_grant).
//!
//! # The code
//!
//! ```text
//! https://link.trustoverip.org/t#_from=<site did:peer>&_id=<requestId>&_exp=<epoch seconds>
//!     [&_label=<site name>]&_type=/vti/flow/hcp-fetch/0.1[&_c=site]
//! ```
//!
//! The specification defines what the Management Client sends its VTA
//! (`sitePeerDid`, `requestId`), not how a site shows it; this format is the
//! one the `vta-agent-memory` plugin and Keyring agreed on, and
//! `tests/fixtures/hcp-fetch.json` pins it. `_id` is 32 random bytes in
//! base64url without padding (43 characters; the schema asks for at least 22).
//! It is a single-use bearer value for this one offer, handed over once, for
//! the code's lifetime only; nothing else in the code is secret.
//!
//! # What is checked
//!
//! A fetch (leg B) is read only when it is addressed to this site, issued by
//! the client's VTA, carries an `authentication` proof that verifies as the
//! VTA, and was issued no more than [`LEG_B_MAX_AGE`] ago and not in the future
//! (both with [`CLOCK_SKEW`]). Anything else is ignored with no answer: there
//! is nobody provable to answer. A push is read only when it is addressed to
//! this site; the grant response it carries must be the VTA's answer, signed by
//! the VTA, to a request this client handed over, and not older than the
//! hand-over.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use serde_json::Value;
use vta_sdk::trust_task_proof::TrustTaskVmResolver;

use crate::error::HcpError;

/// The flow type a one-scan code names.
pub const FETCH_FLOW: &str = "/vti/flow/hcp-fetch/0.1";
/// The host a one-scan code's link is on.
pub const LINK_HOST: &str = "link.trustoverip.org";
/// The longest a code may stay open.
pub const MAX_CODE_LIFETIME: Duration = Duration::from_secs(600);
/// The longest [`HcpClient::wait_for_pushed_grant`](crate::HcpClient::wait_for_pushed_grant)
/// waits in one call.
pub const MAX_PUSH_WAIT: Duration = Duration::from_secs(600);
/// The oldest a fetch may be when it arrives. The specification states no
/// window; the VTA sends a fetch at once, inside its own 30 second bound.
pub const LEG_B_MAX_AGE: Duration = Duration::from_secs(300);
/// How long a handed-over offer waits for its push before the handle ends:
/// past the VTA's hold (300 s by default), the persistence election after it
/// (300 s) and the hour in which a grant may still be collected or re-pushed,
/// with some margin. A push after that answers no request of this client's.
pub const HANDED_OVER_LIFETIME: Duration = Duration::from_secs(75 * 60);
/// The allowance for clocks apart on every `issuedAt` checked here.
pub const CLOCK_SKEW: Duration = Duration::from_secs(60);
/// The longest a code's link may be, in characters (what a phone's reader takes).
pub const MAX_LINK_CHARS: usize = 1000;
/// The longest site name a code carries, in characters.
pub const MAX_LABEL_CHARS: usize = 64;
/// How many random bytes a request id carries.
const REQUEST_ID_BYTES: usize = 32;
/// What a code from a website (not a terminal) adds after `_type`.
const ORIGIN_MEMBER: &str = "_c";
const ORIGIN_SITE: &str = "site";

/// The one message every refused fetch carries, whatever the cause: no offer
/// under that id, or one that has expired.
pub(crate) const NOT_OFFERED: &str = "No request is offered under that id.";

/// A one-scan code: what the site shows the person.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct FetchCode {
    /// The site's `did:peer`: the DID the VTA fetches from, which signs the
    /// request (`sitePeerDid`).
    pub site_did: String,
    /// The offer's one-time id (`requestId`).
    pub request_id: String,
    /// When the code stops working, in seconds since the epoch.
    pub expires_at: i64,
    /// The site's name as shown on the phone; empty leaves `_label` out.
    pub label: String,
    /// The code is shown on a website: `_c=site` follows `_type`.
    pub from_site: bool,
}

impl FetchCode {
    /// A code made at `now` for `site_did`, with a fresh request id, open for
    /// `lifetime` (at least a second, at most [`MAX_CODE_LIFETIME`]).
    pub fn new(
        site_did: &str,
        label: &str,
        now: SystemTime,
        lifetime: Duration,
    ) -> Result<Self, HcpError> {
        let mut bytes = [0u8; REQUEST_ID_BYTES];
        getrandom::fill(&mut bytes)
            .map_err(|e| HcpError::Internal(format!("drawing a request id: {e}")))?;
        let id = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        Self::with_request_id(site_did, &id, label, now, lifetime)
    }

    /// [`FetchCode::new`] with the request id given.
    pub fn with_request_id(
        site_did: &str,
        request_id: &str,
        label: &str,
        now: SystemTime,
        lifetime: Duration,
    ) -> Result<Self, HcpError> {
        if !site_did.starts_with("did:peer:") {
            return Err(HcpError::InvalidArguments(format!(
                "a one-scan code names a did:peer site, not `{site_did}`"
            )));
        }
        check_request_id(request_id)?;
        let secs = lifetime.as_secs().clamp(1, MAX_CODE_LIFETIME.as_secs());
        Ok(Self {
            site_did: site_did.to_string(),
            request_id: request_id.to_string(),
            expires_at: affinidi_time::unix_seconds(now)
                .saturating_add(i64::try_from(secs).unwrap_or(i64::MAX)),
            label: clean_label(label),
            from_site: false,
        })
    }

    /// The same code, marked as shown on a website (`_c=site`).
    #[must_use]
    pub fn shown_on_site(mut self) -> Self {
        self.from_site = true;
        self
    }

    /// When the code stops working.
    pub fn expiry(&self) -> SystemTime {
        affinidi_time::from_unix_seconds(self.expires_at).unwrap_or(UNIX_EPOCH)
    }

    /// Whether the code has stopped working at `now`.
    pub fn expired_at(&self, now: SystemTime) -> bool {
        affinidi_time::unix_seconds(now) >= self.expires_at
    }

    /// The link, which is also what a QR code draws. Refused when longer than
    /// [`MAX_LINK_CHARS`].
    pub fn link(&self) -> Result<String, HcpError> {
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
        link.push_str("&_type=");
        link.push_str(FETCH_FLOW);
        if self.from_site {
            link.push_str(&format!("&{ORIGIN_MEMBER}={ORIGIN_SITE}"));
        }
        let chars = link.chars().count();
        if chars > MAX_LINK_CHARS {
            return Err(HcpError::InvalidArguments(format!(
                "the code is {chars} characters, over the {MAX_LINK_CHARS} a phone reads"
            )));
        }
        Ok(link)
    }

    /// Read a code's link. Every member is checked; one this format does not
    /// define, or one given twice, is refused.
    pub fn parse(link: &str) -> Result<Self, HcpError> {
        let bad = |why: &str| HcpError::InvalidArguments(format!("not a one-scan code: {why}"));
        if link.chars().count() > MAX_LINK_CHARS {
            return Err(bad("too long"));
        }
        let fragment = link
            .strip_prefix(&format!("https://{LINK_HOST}/t#"))
            .ok_or_else(|| bad("not a link.trustoverip.org/t link"))?;
        let (mut from, mut id, mut exp, mut label, mut typ, mut origin) =
            (None, None, None, None, None, None);
        for member in fragment.split('&') {
            let (name, value) = member
                .split_once('=')
                .ok_or_else(|| bad("a member with no value"))?;
            let slot = match name {
                "_from" => &mut from,
                "_id" => &mut id,
                "_exp" => &mut exp,
                "_label" => &mut label,
                "_type" => &mut typ,
                ORIGIN_MEMBER => &mut origin,
                _ => return Err(bad("an unknown member")),
            };
            if slot.replace(value).is_some() {
                return Err(bad("a member given twice"));
            }
        }
        if typ != Some(FETCH_FLOW) {
            return Err(bad("another flow type"));
        }
        let from_site = match origin {
            None => false,
            Some(ORIGIN_SITE) => true,
            Some(_) => return Err(bad("an unknown origin")),
        };
        let site_did = percent_decode(from.ok_or_else(|| bad("no _from"))?)
            .ok_or_else(|| bad("_from does not decode"))?;
        if !site_did.starts_with("did:peer:") {
            return Err(bad("_from is not a did:peer"));
        }
        let request_id = id.ok_or_else(|| bad("no _id"))?;
        check_request_id(request_id)?;
        let expires_at = exp
            .ok_or_else(|| bad("no _exp"))?
            .parse::<i64>()
            .map_err(|_| bad("_exp is not a number"))?;
        let label = match label {
            Some(l) => percent_decode(l).ok_or_else(|| bad("_label does not decode"))?,
            None => String::new(),
        };
        if label != clean_label(&label) {
            return Err(bad("_label is not a clean site name"));
        }
        Ok(Self {
            site_did,
            request_id: request_id.to_string(),
            expires_at,
            label,
            from_site,
        })
    }
}

/// A request id as a link's `_id` (VTI-LNK-033): 16 to 32 bytes written as
/// canonical unpadded base64url, so 22 to 43 characters of `A-Za-z0-9-_`. The
/// Trust Task schema admits up to 256, but a code carries the id as `_id`, and
/// a reader refuses a longer one as `bad-id`. A length no whole number of bytes produces (1 more than a
/// multiple of 4) is refused, and so is a last character whose unused bits are
/// not zero, so each id has one spelling.
fn check_request_id(id: &str) -> Result<(), HcpError> {
    let shape = (22..=43).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if !shape {
        return Err(HcpError::InvalidArguments(
            "a request id is 22 to 43 characters of base64url".into(),
        ));
    }
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let last = ALPHABET
        .iter()
        .position(|&c| c == id.as_bytes()[id.len() - 1])
        .expect("the alphabet was checked") as u8;
    let canonical = match id.len() % 4 {
        0 => true,
        // Two characters carry one byte: the last has 4 unused bits.
        2 => last & 0b1111 == 0,
        // Three carry two bytes: the last has 2 unused bits.
        3 => last & 0b11 == 0,
        _ => false,
    };
    if canonical {
        Ok(())
    } else {
        Err(HcpError::InvalidArguments(
            "a request id is not canonical base64url: its length is not a whole number of bytes, or its last character has unused bits set".into(),
        ))
    }
}

/// A site name as a code carries it: whitespace collapsed, no control
/// characters, at most [`MAX_LABEL_CHARS`].
pub(crate) fn clean_label(label: &str) -> String {
    label
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_LABEL_CHARS)
        .collect::<String>()
        .trim()
        .to_string()
}

/// `_from` as the link carries it: only the characters that would end a member
/// or the fragment are escaped.
pub(crate) fn encode_from(did: &str) -> String {
    let mut out = String::with_capacity(did.len());
    for c in did.chars() {
        match c {
            '&' | '=' | '#' | '%' => out.push_str(&format!("%{:02X}", c as u32)),
            _ => out.push(c),
        }
    }
    out
}

/// Percent-encode everything but letters, digits, `-`, `.`, `_` and `~`.
pub(crate) fn percent_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Undo percent-encoding; `None` for a broken escape or bytes that are not UTF-8.
pub(crate) fn percent_decode(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = std::str::from_utf8(bytes.get(i + 1..i + 3)?).ok()?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// Compare two request ids without stopping at the first difference.
pub(crate) fn same_id(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.bytes()
            .zip(b.bytes())
            .fold(0u8, |acc, (x, y)| acc | (x ^ y))
            == 0
}

// ─── Reading what the VTA sends ───────────────────────────────────────────

/// What a fetch (leg B) asks, once it is provably the VTA's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LegB {
    /// Not provably a fetch from the VTA for this site: no answer.
    Ignore(&'static str),
    /// From the VTA, but the payload is not exactly `{ requestId }`.
    Malformed,
    /// The VTA asks for the request offered under this id.
    Asks(String),
}

/// What a push (`hcp/grants/issued`) carries, once its envelope is checked.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Push {
    /// Not provably a push from the VTA to this site (wrong recipient or
    /// issuer, a proof that does not verify, no usable `issuedAt`): no answer,
    /// as for a fetch. Nothing unproven is answered, so a forged push cannot
    /// make the site sign anything.
    Ignore(&'static str),
    /// From the VTA, but the payload is not exactly `{ response }`.
    Malformed,
    /// The grant response it carries, still to be checked.
    Carries(Value),
}

pub(crate) fn issued_at(doc: &Value) -> Option<SystemTime> {
    doc.get("issuedAt")
        .and_then(Value::as_str)
        .and_then(|t| affinidi_time::parse_rfc3339(t).ok())
}

/// `t` in RFC 3339, whole seconds with `Z` (an `issuedAt` as this client
/// writes it); an instant RFC 3339 cannot write is written empty.
pub(crate) fn rfc3339_secs(t: SystemTime) -> String {
    affinidi_time::format_rfc3339_secs(t).unwrap_or_default()
}

/// `t + d`, or `None` past the clock's range.
pub(crate) fn plus(t: SystemTime, d: Duration) -> Option<SystemTime> {
    t.checked_add(d)
}

/// `t - d`, or `None` before the clock's range.
pub(crate) fn minus(t: SystemTime, d: Duration) -> Option<SystemTime> {
    t.checked_sub(d)
}

/// Whether `doc` is proven to be `signer`'s for `authentication`, by one proof
/// or by a proof set (framework SPEC §4.7.4), as a VTA with a second key signs.
///
/// Each member of a set must be for `authentication`, and
/// [`verify_trust_task_issuer`](vta_sdk::trust_task_proof::verify_trust_task_issuer)
/// refuses the document unless every member verifies and names one signer; a
/// member under an unknown cryptosuite is not set aside.
pub(crate) async fn proven_by(doc: &Value, signer: &str, resolver: &TrustTaskVmResolver) -> bool {
    let authenticates =
        |p: &Value| p.get("proofPurpose").and_then(Value::as_str) == Some("authentication");
    // Read before the verifier resolves anything. An empty set is no proof.
    let for_authentication = match doc.get("proof") {
        Some(Value::Array(set)) => !set.is_empty() && set.iter().all(authenticates),
        Some(proof) => authenticates(proof),
        None => false,
    };
    if !for_authentication {
        return false;
    }
    matches!(
        vta_sdk::trust_task_proof::verify_trust_task_issuer(doc, resolver).await,
        Ok(who) if who == signer
    )
}

/// Read a fetch addressed to `site` from `vta` at `now`.
pub(crate) async fn read_leg_b(
    doc: &Value,
    site: &str,
    vta: &str,
    now: SystemTime,
    resolver: &TrustTaskVmResolver,
) -> LegB {
    if doc.get("type").and_then(Value::as_str) != Some(crate::uris::FETCH_REQUEST) {
        return LegB::Ignore("not a fetch");
    }
    if doc.get("recipient").and_then(Value::as_str) != Some(site) {
        return LegB::Ignore("not addressed to this site");
    }
    if doc.get("issuer").and_then(Value::as_str) != Some(vta) {
        return LegB::Ignore("not from this client's VTA");
    }
    if !proven_by(doc, vta, resolver).await {
        return LegB::Ignore("the proof does not verify as the VTA's");
    }
    let Some(issued) = issued_at(doc) else {
        return LegB::Ignore("no issuedAt");
    };
    // The window `[now - LEG_B_MAX_AGE - skew, now + skew]`; a bound past the
    // clock's range cannot be passed, so that side is open.
    let latest = plus(now, CLOCK_SKEW);
    let earliest = minus(now, LEG_B_MAX_AGE).and_then(|t| minus(t, CLOCK_SKEW));
    if latest.is_some_and(|l| issued > l) || earliest.is_some_and(|e| issued < e) {
        return LegB::Ignore("issued outside the window");
    }
    match doc
        .get("payload")
        .and_then(Value::as_object)
        .filter(|p| p.len() == 1)
        .and_then(|p| p.get("requestId"))
        .and_then(Value::as_str)
    {
        Some(id) => LegB::Asks(id.to_string()),
        None => LegB::Malformed,
    }
}

/// Read a push's envelope, addressed to `site` from `vta`, at `now`. The
/// carried response is taken out of `doc`, not copied, so the token in it has
/// one copy to zero.
pub(crate) async fn read_push(
    doc: &mut Value,
    site: &str,
    vta: &str,
    now: SystemTime,
    resolver: &TrustTaskVmResolver,
) -> Push {
    if doc.get("recipient").and_then(Value::as_str) != Some(site) {
        return Push::Ignore("not addressed to this site");
    }
    if doc.get("issuer").and_then(Value::as_str) != Some(vta) {
        return Push::Ignore("not from this client's VTA");
    }
    if !proven_by(doc, vta, resolver).await {
        return Push::Ignore("the proof does not verify as the VTA's");
    }
    match issued_at(doc) {
        Some(t) if plus(now, CLOCK_SKEW).is_none_or(|l| t <= l) => {}
        _ => return Push::Ignore("no issuedAt, or one in the future"),
    }
    match doc
        .get_mut("payload")
        .and_then(Value::as_object_mut)
        .filter(|p| p.len() == 1)
        .and_then(|p| p.get_mut("response"))
        .filter(|r| r.is_object())
    {
        Some(response) => Push::Carries(response.take()),
        None => Push::Malformed,
    }
}

/// Whether `response` is the VTA's `response_type` answer to the request
/// handed over on `thread`: issued and signed by `vta`, addressed to `site`,
/// not before the hand-over (`handed_over`, when known) and not in the future.
pub(crate) async fn carried_response_holds(
    response: &Value,
    response_type: &str,
    thread: &str,
    site: &str,
    vta: &str,
    handed_over: Option<SystemTime>,
    now: SystemTime,
    resolver: &TrustTaskVmResolver,
) -> bool {
    response.get("type").and_then(Value::as_str) == Some(response_type)
        && response.get("threadId").and_then(Value::as_str) == Some(thread)
        && response.get("issuer").and_then(Value::as_str) == Some(vta)
        && response.get("recipient").and_then(Value::as_str) == Some(site)
        && issued_at(response).is_some_and(|t| {
            plus(now, CLOCK_SKEW).is_none_or(|l| t <= l)
                && handed_over.is_none_or(|h| minus(h, CLOCK_SKEW).is_none_or(|e| t >= e))
        })
        && proven_by(response, vta, resolver).await
}

#[cfg(test)]
mod tests;
