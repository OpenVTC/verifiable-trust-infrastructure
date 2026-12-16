//! `keys/sign-http-message/0.1`: the signature base of an HTTP Message
//! Signature (RFC 9421) and the rules for building it.
//!
//! The producer names each covered component and gives its canonicalised
//! value; the signer checks every one, writes the signature parameters itself
//! (`created`, `expires`, `alg`, `keyid`), and builds the signature base. It
//! never sees the HTTP message and never signs a base the producer wrote, so a
//! signature made here verifies as an HTTP message signature and as nothing
//! else: the base is ASCII text whose last line begins `"@signature-params": (`.
//!
//! As for the other formats: [`prepare_http_message`] (what is signed), the
//! signature however the key is held, [`finish_http_message`] (the
//! `Signature-Input` and `Signature` members). [`sign_http_message`] is the
//! three in one call; [`verify_http_message`] checks a result.
//!
//! The algorithm is the key's (RFC 9421 §3.3.4, §3.3.6): Ed25519 signs as
//! `ed25519`, P-256 as `ecdsa-p256-sha256` (SHA-256 of the base, the 64-octet
//! `r || s`). The HTTP Signature Algorithms registry names no ML-DSA algorithm,
//! so an ML-DSA key signs nothing here.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;

use crate::{Algorithm, FormatRefusal, PublicKey, SignError, Signer, VerifyError};

/// The most covered components a request may name (the schema's bound).
pub const MAX_COMPONENTS: usize = 32;

/// The longest component value, in characters (the schema's bound).
pub const MAX_VALUE_LEN: usize = 8192;

/// The longest signature base this module builds, in octets. A request whose
/// base would be longer is refused (`keys:invalidArgument`).
pub const MAX_SIGNATURE_BASE: usize = 16_384;

/// The longest lifetime a signature may be given, in seconds.
pub const MAX_LIFETIME_SECS: u64 = 86_400;

/// The derived components RFC 9421 §2.2 defines, `@signature-params` aside,
/// which the signer writes itself and is never a covered component.
const DERIVED: &[&str] = &[
    "@method",
    "@target-uri",
    "@authority",
    "@scheme",
    "@request-target",
    "@path",
    "@query",
    "@query-param",
    "@status",
];

/// The registry name of the HTTP signature algorithm a key of `algorithm`
/// signs with, or `None` when the registry names none for it.
pub fn algorithm_name(algorithm: Algorithm) -> Option<&'static str> {
    match algorithm {
        Algorithm::EdDsa => Some("ed25519"),
        Algorithm::Es256 => Some("ecdsa-p256-sha256"),
        _ => None,
    }
}

/// Whether the signed message is a request or a response (RFC 9421 §2.2,
/// §2.4): it decides which derived components may be covered and whether one
/// may carry `req`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageType {
    Request,
    Response,
}

/// The RFC 9421 parameters of one covered component.
///
/// Not `#[non_exhaustive]`: the set is RFC 9421's, and a caller builds it with
/// struct-update syntax.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ComponentParams {
    /// `name`: the query parameter of `@query-param`.
    pub name: Option<String>,
    /// `key`: the Dictionary member of a Dictionary Structured Field.
    pub key: Option<String>,
    /// `sf`: the field's strict Structured Field serialisation.
    pub sf: bool,
    /// `bs`: the field's lines as Byte Sequences.
    pub bs: bool,
    /// `req`: in a response, the component of the request it answers.
    pub req: bool,
    /// `tr`: the field from the trailers.
    pub tr: bool,
}

/// One covered component: its name, its parameters, and its value exactly as
/// it appears in the signature base.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Component {
    pub name: String,
    pub params: ComponentParams,
    pub value: String,
}

impl Component {
    /// A component without parameters.
    pub fn new(name: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            params: ComponentParams::default(),
            value: value.into(),
        }
    }

    /// The same component with `params`.
    #[must_use]
    pub fn with_params(mut self, params: ComponentParams) -> Self {
        self.params = params;
        self
    }

    /// The component identifier: the name as an sf-string and the parameters
    /// in the order `name`, `key`, `sf`, `bs`, `req`, `tr`.
    fn identifier(&self) -> String {
        let mut out = format!("\"{}\"", self.name);
        if let Some(name) = &self.params.name {
            out.push_str(&format!(";name=\"{name}\""));
        }
        if let Some(key) = &self.params.key {
            out.push_str(&format!(";key=\"{key}\""));
        }
        for (set, flag) in [
            (self.params.sf, ";sf"),
            (self.params.bs, ";bs"),
            (self.params.req, ";req"),
            (self.params.tr, ";tr"),
        ] {
            if set {
                out.push_str(flag);
            }
        }
        out
    }
}

/// What the producer may choose of the signature parameters. `created`,
/// `expires` and `alg` are the signer's.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SignatureParams {
    /// The Dictionary key of the two members.
    pub label: String,
    /// `created`, a UNIX timestamp in whole seconds: the signer's clock.
    pub created: u64,
    /// How long the signature is valid; `expires` is `created` plus this.
    pub lifetime_secs: u64,
    /// `keyid`: what tells the verifier which key to check with.
    pub keyid: String,
    /// `nonce`, when the verifier's protocol asks for one.
    pub nonce: Option<String>,
    /// `tag`, the application profile.
    pub tag: Option<String>,
}

impl SignatureParams {
    /// Parameters labelled `sig1`, with no nonce or tag.
    pub fn new(created: u64, lifetime_secs: u64, keyid: impl Into<String>) -> Self {
        Self {
            label: "sig1".into(),
            created,
            lifetime_secs,
            keyid: keyid.into(),
            nonce: None,
            tag: None,
        }
    }

    /// The same parameters under `label`.
    #[must_use]
    pub fn with_label(mut self, label: impl Into<String>) -> Self {
        self.label = label.into();
        self
    }

    /// The same parameters with `nonce`.
    #[must_use]
    pub fn with_nonce(mut self, nonce: impl Into<String>) -> Self {
        self.nonce = Some(nonce.into());
        self
    }

    /// The same parameters with `tag`.
    #[must_use]
    pub fn with_tag(mut self, tag: impl Into<String>) -> Self {
        self.tag = Some(tag.into());
        self
    }

    /// `expires`.
    pub fn expires(&self) -> u64 {
        self.created.saturating_add(self.lifetime_secs)
    }
}

/// A signature base, before it is signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureBase {
    base: String,
    /// The `@signature-params` value: the inner list and its parameters.
    params_value: String,
    label: String,
    algorithm: Algorithm,
    created: u64,
    expires: u64,
}

impl SignatureBase {
    /// The bytes to sign.
    pub fn bytes(&self) -> &[u8] {
        self.base.as_bytes()
    }

    /// The signature base as text.
    pub fn as_str(&self) -> &str {
        &self.base
    }

    /// The algorithm the signature must be made with.
    pub fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    /// The registry name written as `alg`.
    pub fn algorithm_name(&self) -> &'static str {
        algorithm_name(self.algorithm).expect("a base is built only for a named algorithm")
    }

    /// The signature label.
    pub fn label(&self) -> &str {
        &self.label
    }

    /// `created`, as written.
    pub fn created(&self) -> u64 {
        self.created
    }

    /// `expires`, as written.
    pub fn expires(&self) -> u64 {
        self.expires
    }
}

/// A finished signature: what the producer adds to the message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedHttpMessage {
    /// The `Signature-Input` member, `<label>=(…);created=…`.
    pub signature_input: String,
    /// The `Signature` member, `<label>=:<base64>:`.
    pub signature: String,
    /// The signature base that was signed.
    pub signature_base: String,
}

fn invalid_component(index: usize, reason: impl Into<String>) -> FormatRefusal {
    FormatRefusal::ComponentInvalid {
        index,
        reason: reason.into(),
    }
}

fn invalid(reason: impl Into<String>) -> FormatRefusal {
    FormatRefusal::InvalidArgument(reason.into())
}

/// A Structured Field key: `( lcalpha / "*" ) *( lcalpha / DIGIT / "_" / "-" /
/// "." / "*" )`, here at most 64 characters.
fn is_sf_key(s: &str) -> bool {
    let mut chars = s.chars();
    matches!(chars.next(), Some('a'..='z' | '*'))
        && s.len() <= 64
        && chars.all(|c| matches!(c, 'a'..='z' | '0'..='9' | '_' | '-' | '.' | '*'))
}

/// Text an sf-string carries without escaping: printable ASCII and space, no
/// `"` or `\`, non-empty and at most `max` characters.
fn is_plain_sf_string(s: &str, max: usize) -> bool {
    !s.is_empty()
        && s.len() <= max
        && s.bytes()
            .all(|b| (0x20..=0x7e).contains(&b) && b != b'"' && b != b'\\')
}

/// An HTTP token (RFC 9110 §5.6.2).
fn is_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

/// A field name as RFC 9421 §2.1 requires it: a lowercase token.
fn is_field_name(s: &str) -> bool {
    is_token(s) && !s.bytes().any(|b| b.is_ascii_uppercase()) && s.len() <= 128
}

/// A canonical component value: printable ASCII and space (and, inside a field
/// value, HTAB), no leading or trailing whitespace.
fn value_shape(value: &str, derived: bool) -> Result<(), &'static str> {
    if value.len() > MAX_VALUE_LEN {
        return Err("the value is longer than 8,192 characters");
    }
    if let Some(b) = value
        .bytes()
        .find(|&b| !((0x20..=0x7e).contains(&b) || (!derived && b == b'\t')))
    {
        return Err(if b == b'\t' {
            "a derived component's value holds no tab"
        } else if b == b'\n' || b == b'\r' {
            "a value holds no line break"
        } else {
            "a value is printable ASCII"
        });
    }
    if value.starts_with([' ', '\t']) || value.ends_with([' ', '\t']) {
        return Err("a canonical value has no leading or trailing whitespace");
    }
    Ok(())
}

/// `host[:port]` in lowercase, with no userinfo, path, query or fragment.
fn is_authority(s: &str) -> bool {
    if s.is_empty()
        || s.bytes()
            .any(|b| b.is_ascii_uppercase() || b"@/?#".contains(&b) || b == b' ')
    {
        return false;
    }
    let (host, port) = if let Some(rest) = s.strip_prefix('[') {
        // An IP literal: `[…]` and an optional `:port`.
        let Some(close) = rest.find(']') else {
            return false;
        };
        let after = &rest[close + 1..];
        let port = match after.strip_prefix(':') {
            Some(p) => Some(p),
            None if after.is_empty() => None,
            None => return false,
        };
        (&rest[..close], port)
    } else {
        match s.rsplit_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (s, None),
        }
    };
    !host.is_empty()
        && !host.contains('[')
        && port
            .is_none_or(|p| !p.is_empty() && p.len() <= 5 && p.bytes().all(|b| b.is_ascii_digit()))
}

/// The checks RFC 9421 §2.2 and RFC 9530 let a signer make of a value without
/// the message.
fn check_value(c: &Component) -> Result<(), String> {
    let v = c.value.as_str();
    let ok = match c.name.as_str() {
        "@method" => is_token(v),
        "@scheme" => {
            let mut b = v.bytes();
            matches!(b.next(), Some(b'a'..=b'z'))
                && b.all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'+' | b'.' | b'-'))
        }
        "@authority" => is_authority(v),
        "@target-uri" => {
            let Some((scheme, rest)) = v.split_once("://") else {
                return Err("@target-uri is an absolute URI with an authority".into());
            };
            let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
            let mut b = scheme.bytes();
            matches!(b.next(), Some(b'a'..=b'z'))
                && b.all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'+' | b'.' | b'-'))
                && is_authority(authority)
        }
        "@path" => v.starts_with('/'),
        "@query" => v.starts_with('?'),
        "@request-target" => !v.is_empty(),
        "@query-param" => !v.bytes().any(|b| b"&=#".contains(&b)),
        "@status" => v.len() == 3 && v.bytes().all(|b| b.is_ascii_digit()),
        "content-digest" | "repr-digest" => return check_digest(c),
        _ => true,
    };
    if ok {
        Ok(())
    } else {
        Err(format!("not a well-formed {} value", c.name))
    }
}

/// One RFC 9530 digest: `sha-256` (32 octets) or `sha-512` (64), as an sf
/// Byte Sequence `:…:`.
fn check_digest_member(algorithm: &str, byte_sequence: &str) -> Result<(), String> {
    let expected = match algorithm {
        "sha-256" => 32,
        "sha-512" => 64,
        other => {
            return Err(format!(
                "digest algorithm {other} is not sha-256 or sha-512"
            ));
        }
    };
    let inner = byte_sequence
        .strip_prefix(':')
        .and_then(|s| s.strip_suffix(':'))
        .ok_or("a digest is an sf Byte Sequence, `:…:`")?;
    let bytes = STANDARD
        .decode(inner)
        .map_err(|_| "a digest is base64".to_string())?;
    if bytes.len() == expected {
        Ok(())
    } else {
        Err(format!(
            "a {algorithm} digest is {expected} octets, not {}",
            bytes.len()
        ))
    }
}

/// `content-digest` / `repr-digest`: without `key`, a Dictionary of
/// `sha-256` / `sha-512` members; with `key` (one of the two), that member's
/// Byte Sequence; never with `bs`.
fn check_digest(c: &Component) -> Result<(), String> {
    if c.params.bs {
        return Err(format!("{} is never covered with bs", c.name));
    }
    if let Some(key) = &c.params.key {
        return check_digest_member(key, &c.value);
    }
    let mut members = 0;
    for member in c.value.split(',') {
        let member = member.trim_matches([' ', '\t']);
        let (algorithm, value) = member
            .split_once('=')
            .ok_or("a digest member is `<algorithm>=:<base64>:`")?;
        check_digest_member(algorithm, value)?;
        members += 1;
    }
    if members == 0 {
        return Err("a digest field names at least one digest".into());
    }
    Ok(())
}

/// Check one covered component as `keys/sign-http-message/0.1` *Covered
/// components* requires, in its order.
fn check_component(c: &Component, message_type: MessageType) -> Result<(), String> {
    let derived = c.name.starts_with('@');
    // 1. The name.
    if derived {
        if !DERIVED.contains(&c.name.as_str()) {
            return Err(format!("{} is not a derived component", c.name));
        }
    } else if !is_field_name(&c.name) {
        return Err(format!("{} is not a lowercase field name", c.name));
    }
    // 2. The message type.
    match message_type {
        MessageType::Request => {
            if c.name == "@status" {
                return Err("@status is a response's".into());
            }
            if c.params.req {
                return Err("req is only for a response".into());
            }
        }
        MessageType::Response => {
            if c.name == "@status" && c.params.req {
                return Err("@status is never the request's".into());
            }
            if derived && c.name != "@status" && !c.params.req {
                return Err(format!("{} describes a request: cover it with req", c.name));
            }
        }
    }
    // 3. The parameters.
    match (&c.params.name, c.name == "@query-param") {
        (None, true) => return Err("@query-param requires name".into()),
        (Some(_), false) => return Err("name is only for @query-param".into()),
        (Some(name), true) if !is_plain_sf_string(name, 256) => {
            return Err("name is printable ASCII without `\"` or `\\`".into());
        }
        _ => {}
    }
    if derived && (c.params.key.is_some() || c.params.sf || c.params.bs || c.params.tr) {
        return Err("key, sf, bs and tr are for HTTP fields".into());
    }
    if let Some(key) = &c.params.key
        && !is_sf_key(key)
    {
        return Err("key is a Structured Field key".into());
    }
    if c.params.bs && (c.params.sf || c.params.key.is_some()) {
        return Err("bs is never combined with sf or key".into());
    }
    // 5. The value.
    value_shape(&c.value, derived).map_err(str::to_string)?;
    check_value(c)
}

/// The `@signature-params` value: the inner list of `identifiers` and the
/// parameters, in the order given.
fn params_value(identifiers: &[String], params: &[(&str, ParamValue<'_>)]) -> String {
    let mut out = format!("({})", identifiers.join(" "));
    for (name, value) in params {
        match value {
            ParamValue::Integer(n) => out.push_str(&format!(";{name}={n}")),
            ParamValue::String(s) => out.push_str(&format!(";{name}=\"{s}\"")),
        }
    }
    out
}

enum ParamValue<'a> {
    Integer(u64),
    String(&'a str),
}

/// The signature base over `components` (already checked) with the
/// `@signature-params` value `params_value` (RFC 9421 §2.5).
fn build_base(components: &[Component], params_value: &str) -> String {
    let mut base = String::new();
    for c in components {
        base.push_str(&c.identifier());
        base.push_str(": ");
        base.push_str(&c.value);
        base.push('\n');
    }
    base.push_str("\"@signature-params\": ");
    base.push_str(params_value);
    base
}

/// Check `components` and `params`, and build the signature base a key of
/// `algorithm` signs. Nothing is signed; a refusal here means nothing ever
/// will be.
pub fn prepare_http_message(
    algorithm: Algorithm,
    message_type: MessageType,
    components: &[Component],
    params: &SignatureParams,
) -> Result<SignatureBase, FormatRefusal> {
    let alg = algorithm_name(algorithm).ok_or_else(|| {
        invalid(format!(
            "no HTTP signature algorithm is registered for {}",
            algorithm.jose_name()
        ))
    })?;
    if components.is_empty() || components.len() > MAX_COMPONENTS {
        return Err(invalid("a signature covers 1 to 32 components"));
    }
    if !is_sf_key(&params.label) {
        return Err(invalid("label is a Structured Field key"));
    }
    if params.lifetime_secs == 0 || params.lifetime_secs > MAX_LIFETIME_SECS {
        return Err(invalid("lifetime is 1 to 86,400 seconds"));
    }
    if !is_plain_sf_string(&params.keyid, 512) {
        return Err(invalid(
            "keyid is printable ASCII without `\"` or `\\`, at most 512 characters",
        ));
    }
    for (member, value) in [("nonce", &params.nonce), ("tag", &params.tag)] {
        if let Some(v) = value
            && !is_plain_sf_string(v, 256)
        {
            return Err(invalid(format!(
                "{member} is printable ASCII without `\"` or `\\`, at most 256 characters"
            )));
        }
    }

    let mut identifiers: Vec<String> = Vec::with_capacity(components.len());
    for (index, c) in components.iter().enumerate() {
        check_component(c, message_type).map_err(|reason| invalid_component(index, reason))?;
        let id = c.identifier();
        if identifiers.contains(&id) {
            return Err(invalid_component(index, format!("{id} is covered twice")));
        }
        identifiers.push(id);
    }
    if !components
        .iter()
        .any(|c| c.name == "@authority" || c.name == "@target-uri")
    {
        return Err(FormatRefusal::OriginNotCovered);
    }

    let expires = params.expires();
    let mut list: Vec<(&str, ParamValue<'_>)> = vec![
        ("created", ParamValue::Integer(params.created)),
        ("expires", ParamValue::Integer(expires)),
    ];
    if let Some(nonce) = &params.nonce {
        list.push(("nonce", ParamValue::String(nonce)));
    }
    list.push(("alg", ParamValue::String(alg)));
    list.push(("keyid", ParamValue::String(&params.keyid)));
    if let Some(tag) = &params.tag {
        list.push(("tag", ParamValue::String(tag)));
    }
    let params_value = params_value(&identifiers, &list);
    let base = build_base(components, &params_value);
    if base.len() > MAX_SIGNATURE_BASE {
        return Err(invalid("the signature base would exceed 16,384 octets"));
    }
    Ok(SignatureBase {
        base,
        params_value,
        label: params.label.clone(),
        algorithm,
        created: params.created,
        expires,
    })
}

/// The `Signature-Input` and `Signature` members of `base` signed with
/// `signature`.
pub fn finish_http_message(base: &SignatureBase, signature: &[u8]) -> SignedHttpMessage {
    SignedHttpMessage {
        signature_input: format!("{}={}", base.label, base.params_value),
        signature: format!("{}=:{}:", base.label, STANDARD.encode(signature)),
        signature_base: base.base.clone(),
    }
}

/// An HTTP message signature made by `signer`.
pub fn sign_http_message(
    signer: &dyn Signer,
    message_type: MessageType,
    components: &[Component],
    params: &SignatureParams,
) -> Result<SignedHttpMessage, SignError> {
    let base = prepare_http_message(signer.algorithm(), message_type, components, params)?;
    let signature = signer.sign(base.bytes())?;
    Ok(finish_http_message(&base, &signature))
}

/// Verify a [`SignedHttpMessage`] against `key`: the `Signature-Input` member
/// is the base's `@signature-params` line, its `alg` is the key's, the two
/// members carry one label, and the signature verifies over the base.
///
/// This checks the signer's output, not a received message: a verifier of a
/// message rebuilds the base from the message itself.
pub fn verify_http_message(signed: &SignedHttpMessage, key: &PublicKey) -> Result<(), VerifyError> {
    let malformed = |m: &str| VerifyError::Malformed(m.to_string());
    let (label, input) = signed
        .signature_input
        .split_once('=')
        .ok_or_else(|| malformed("Signature-Input is `<label>=<inner list>`"))?;
    let (sig_label, sig_value) = signed
        .signature
        .split_once('=')
        .ok_or_else(|| malformed("Signature is `<label>=:<base64>:`"))?;
    if label != sig_label {
        return Err(malformed("the two members carry different labels"));
    }
    let expected_line = format!("\"@signature-params\": {input}");
    let last = signed
        .signature_base
        .rsplit('\n')
        .next()
        .unwrap_or_default();
    if last != expected_line {
        return Err(malformed(
            "the signature base does not end with Signature-Input's parameters",
        ));
    }
    let expected_alg = algorithm_name(key.algorithm()).ok_or_else(|| VerifyError::Algorithm {
        expected: key.algorithm(),
        got: "an HTTP signature algorithm".into(),
    })?;
    let got_alg = input
        .split(';')
        .find_map(|p| p.strip_prefix("alg="))
        .map(|a| a.trim_matches('"'))
        .ok_or_else(|| malformed("Signature-Input names no alg"))?;
    if got_alg != expected_alg {
        return Err(VerifyError::Algorithm {
            expected: key.algorithm(),
            got: got_alg.to_string(),
        });
    }
    let signature = sig_value
        .strip_prefix(':')
        .and_then(|s| s.strip_suffix(':'))
        .ok_or_else(|| malformed("Signature is an sf Byte Sequence"))?;
    let signature = STANDARD
        .decode(signature)
        .map_err(|_| malformed("Signature is not base64"))?;
    key.verify(signed.signature_base.as_bytes(), &signature)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SigningSecret;

    /// RFC 9421 Appendix B.1.4 `test-key-ed25519`: the JWK `d`.
    fn rfc_ed25519() -> SigningSecret {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let seed = URL_SAFE_NO_PAD
            .decode("n4Ni-HpISpVObnQMW0wOhCKROaIKqKtW_2ZYb2p9KcU")
            .unwrap();
        SigningSecret::ed25519_from_slice(&seed).unwrap()
    }

    /// RFC 9421 Appendix B.1.3 `test-key-ecc-p256`: the JWK `d`.
    fn rfc_p256() -> SigningSecret {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let scalar = URL_SAFE_NO_PAD
            .decode("UpuF81l-kOxbjf7T4mNSv0r5tN67Gim7rnf6EFpcYDs")
            .unwrap();
        SigningSecret::p256_from_slice(&scalar).unwrap()
    }

    const DIGEST_512: &str = "sha-512=:WZDPaVn/7XgHaAy8pmojAkGWoRx2UFChF41A2svX+TaPm+AbwAgBWnrIiYllu7BNNyealdVLvRwEmTHWXvJwew==:";

    fn request_components() -> Vec<Component> {
        vec![
            Component::new("@method", "POST"),
            Component::new("@authority", "example.com"),
            Component::new("@path", "/foo"),
            Component::new("content-type", "application/json"),
            Component::new("content-digest", DIGEST_512),
        ]
    }

    fn query_param(name: &str, value: &str) -> Component {
        Component::new("@query-param", value).with_params(ComponentParams {
            name: Some(name.into()),
            ..ComponentParams::default()
        })
    }

    /// RFC 9421 Appendix B.2.6: the signature base and the published Ed25519
    /// signature, reproduced byte for byte (Ed25519 is deterministic). The
    /// base builder is the one `prepare_http_message` uses; this vector writes
    /// only `created` and `keyid`, which the task never does alone.
    #[test]
    fn rfc_9421_b_2_6_is_reproduced() {
        let components = vec![
            Component::new("date", "Tue, 20 Apr 2021 02:07:55 GMT"),
            Component::new("@method", "POST"),
            Component::new("@path", "/foo"),
            Component::new("@authority", "example.com"),
            Component::new("content-type", "application/json"),
            Component::new("content-length", "18"),
        ];
        let ids: Vec<String> = components.iter().map(Component::identifier).collect();
        let value = params_value(
            &ids,
            &[
                ("created", ParamValue::Integer(1_618_884_473)),
                ("keyid", ParamValue::String("test-key-ed25519")),
            ],
        );
        let base = build_base(&components, &value);
        assert_eq!(
            base,
            "\"date\": Tue, 20 Apr 2021 02:07:55 GMT\n\
             \"@method\": POST\n\
             \"@path\": /foo\n\
             \"@authority\": example.com\n\
             \"content-type\": application/json\n\
             \"content-length\": 18\n\
             \"@signature-params\": (\"date\" \"@method\" \"@path\" \"@authority\" \"content-type\" \"content-length\");created=1618884473;keyid=\"test-key-ed25519\""
        );
        let signature = rfc_ed25519().sign_message(base.as_bytes());
        assert_eq!(
            STANDARD.encode(signature),
            "wqcAqbmYJ2ji2glfAMaRy4gruYYnx2nEFN2HN6jrnDnQCK1u02Gb04v9EDgwUPiu4A0w6vuQv5lIp5WPpBKRCw=="
        );
    }

    /// RFC 9421 Appendix B.2.4: the published ECDSA P-256 signature verifies
    /// over the base built here. ECDSA is not reproduced (RFC 9421 §7.3.5).
    #[test]
    fn rfc_9421_b_2_4_verifies() {
        let components = vec![
            Component::new("@status", "200"),
            Component::new("content-type", "application/json"),
            Component::new(
                "content-digest",
                "sha-512=:mEWXIS7MaLRuGgxOBdODa3xqM1XdEvxoYhvlCFJ41QJgJc4GTsPp29l5oGX69wWdXymyU0rjJuahq4l5aGgfLQ==:",
            ),
            Component::new("content-length", "23"),
        ];
        let ids: Vec<String> = components.iter().map(Component::identifier).collect();
        let value = params_value(
            &ids,
            &[
                ("created", ParamValue::Integer(1_618_884_473)),
                ("keyid", ParamValue::String("test-key-ecc-p256")),
            ],
        );
        let base = build_base(&components, &value);
        let signature = STANDARD
            .decode("wNmSUAhwb5LxtOtOpNa6W5xj067m5hFrj0XQ4fvpaCLx0NKocgPquLgyahnzDnDAUy5eCdlYUEkLIj+32oiasw==")
            .unwrap();
        rfc_p256()
            .public_key()
            .verify(base.as_bytes(), &signature)
            .expect("the RFC's signature verifies over the base built here");
    }

    /// The specification's worked example (`keys/sign-http-message/0.1`
    /// *Response*): RFC 9421's test key and test request, reproduced exactly.
    #[test]
    fn the_specification_example_is_reproduced() {
        let key = rfc_ed25519();
        let keyid = key.public_key().to_did_key_vm();
        assert_eq!(
            keyid,
            "did:key:z6Mkh4LmfP1ev9MNPGr7JbEbtD6BD4fsu1duEj83PMCs3xHG#z6Mkh4LmfP1ev9MNPGr7JbEbtD6BD4fsu1duEj83PMCs3xHG"
        );
        let signed = sign_http_message(
            &key,
            MessageType::Request,
            &request_components(),
            &SignatureParams::new(1_618_884_473, 300, keyid.clone()),
        )
        .unwrap();
        assert_eq!(
            signed.signature_input,
            format!(
                "sig1=(\"@method\" \"@authority\" \"@path\" \"content-type\" \"content-digest\");created=1618884473;expires=1618884773;alg=\"ed25519\";keyid=\"{keyid}\""
            )
        );
        assert_eq!(
            signed.signature,
            "sig1=:98p0K1J7WYdawr7CsBD16MKb+QgPGpGBDzxDT79IVoBBVp6H22E2d8pBwXQkwFBuz2wU+4ml8ZiNxfBB7n8TAA==:"
        );
        verify_http_message(&signed, &key.public_key()).unwrap();
    }

    /// The phases and the one call build the same thing, for both algorithms.
    #[test]
    fn phases_and_one_call_agree() {
        for key in [rfc_ed25519(), rfc_p256()] {
            let params = SignatureParams::new(1_700_000_000, 60, "k")
                .with_nonce("n-1")
                .with_tag("web-bot-auth")
                .with_label("sig-a");
            let base = prepare_http_message(
                key.algorithm(),
                MessageType::Request,
                &request_components(),
                &params,
            )
            .unwrap();
            let signed = finish_http_message(&base, &key.sign_message(base.bytes()));
            verify_http_message(&signed, &key.public_key()).unwrap();
            let one_call =
                sign_http_message(&key, MessageType::Request, &request_components(), &params)
                    .unwrap();
            assert_eq!(one_call.signature_input, signed.signature_input);
            assert_eq!(one_call.signature_base, signed.signature_base);
            if key.algorithm() == Algorithm::EdDsa {
                assert_eq!(one_call.signature, signed.signature);
            }
            assert!(signed.signature_input.ends_with(&format!(
                ";created=1700000000;expires=1700000060;nonce=\"n-1\";alg=\"{}\";keyid=\"k\";tag=\"web-bot-auth\"",
                base.algorithm_name()
            )));
        }
    }

    /// A P-256 signature is the 64-octet `r || s`, never DER.
    #[test]
    fn ecdsa_is_fixed_width() {
        let key = rfc_p256();
        let signed = sign_http_message(
            &key,
            MessageType::Request,
            &request_components(),
            &SignatureParams::new(1, 60, "k"),
        )
        .unwrap();
        let b64 = signed.signature.strip_prefix("sig1=:").unwrap();
        assert_eq!(
            STANDARD
                .decode(b64.strip_suffix(':').unwrap())
                .unwrap()
                .len(),
            64
        );
        assert!(signed.signature_input.contains("alg=\"ecdsa-p256-sha256\""));
    }

    fn refused(message_type: MessageType, components: Vec<Component>) -> FormatRefusal {
        prepare_http_message(
            Algorithm::EdDsa,
            message_type,
            &components,
            &SignatureParams::new(1, 60, "k"),
        )
        .unwrap_err()
    }

    fn component_index(refusal: FormatRefusal) -> usize {
        match refusal {
            FormatRefusal::ComponentInvalid { index, .. } => index,
            other => panic!("expected componentInvalid, got {other:?}"),
        }
    }

    #[test]
    fn a_line_break_cannot_add_a_line() {
        let r = refused(
            MessageType::Request,
            vec![
                Component::new("@authority", "example.com"),
                Component::new("x-note", "a\n\"@method\": GET"),
            ],
        );
        assert_eq!(component_index(r), 1);
    }

    #[test]
    fn every_signature_names_its_origin() {
        assert_eq!(
            refused(MessageType::Request, vec![Component::new("@method", "GET")]),
            FormatRefusal::OriginNotCovered
        );
        // `@target-uri` names it as well as `@authority`.
        prepare_http_message(
            Algorithm::EdDsa,
            MessageType::Request,
            &[Component::new("@target-uri", "https://example.com/foo?x=1")],
            &SignatureParams::new(1, 60, "k"),
        )
        .unwrap();
    }

    #[test]
    fn unknown_and_reserved_derived_components_are_refused() {
        for name in ["@signature-params", "@host", "@Method"] {
            let r = refused(
                MessageType::Request,
                vec![
                    Component::new("@authority", "example.com"),
                    Component::new(name, "x"),
                ],
            );
            assert_eq!(component_index(r), 1, "{name}");
        }
    }

    #[test]
    fn message_type_rules() {
        // @status in a request; req in a request.
        let status = Component::new("@status", "200");
        assert_eq!(
            component_index(refused(
                MessageType::Request,
                vec![Component::new("@authority", "example.com"), status.clone()]
            )),
            1
        );
        let req_authority =
            Component::new("@authority", "example.com").with_params(ComponentParams {
                req: true,
                ..ComponentParams::default()
            });
        assert_eq!(
            component_index(refused(MessageType::Request, vec![req_authority.clone()])),
            0
        );
        // A response covers request-derived components only with req.
        assert_eq!(
            component_index(refused(
                MessageType::Response,
                vec![Component::new("@authority", "example.com")]
            )),
            0
        );
        prepare_http_message(
            Algorithm::EdDsa,
            MessageType::Response,
            &[status, req_authority],
            &SignatureParams::new(1, 60, "k"),
        )
        .expect("a response signature bound to its request's origin");
    }

    #[test]
    fn parameter_rules() {
        let origin = || Component::new("@authority", "example.com");
        let with =
            |name: &str, params: ComponentParams| Component::new(name, "x").with_params(params);
        let cases = [
            // `@query-param` needs `name`; nothing else takes it.
            Component::new("@query-param", "dog"),
            with(
                "x-a",
                ComponentParams {
                    name: Some("p".into()),
                    ..ComponentParams::default()
                },
            ),
            // Field parameters on a derived component.
            with(
                "@method",
                ComponentParams {
                    sf: true,
                    ..ComponentParams::default()
                },
            ),
            // bs with sf, bs with key.
            with(
                "x-a",
                ComponentParams {
                    bs: true,
                    sf: true,
                    ..ComponentParams::default()
                },
            ),
            with(
                "x-a",
                ComponentParams {
                    bs: true,
                    key: Some("a".into()),
                    ..ComponentParams::default()
                },
            ),
            // A key that is not an sf key.
            with(
                "x-a",
                ComponentParams {
                    key: Some("A".into()),
                    ..ComponentParams::default()
                },
            ),
        ];
        for (i, c) in cases.into_iter().enumerate() {
            assert_eq!(
                component_index(refused(MessageType::Request, vec![origin(), c])),
                1,
                "case {i}"
            );
        }
        // The RFC's own `@query-param` example builds.
        let base = prepare_http_message(
            Algorithm::EdDsa,
            MessageType::Request,
            &[origin(), query_param("Pet", "dog")],
            &SignatureParams::new(1, 60, "k"),
        )
        .unwrap();
        assert!(
            base.as_str()
                .contains("\n\"@query-param\";name=\"Pet\": dog\n")
        );
    }

    #[test]
    fn duplicates_are_refused_and_parameters_distinguish() {
        let origin = Component::new("@authority", "example.com");
        assert_eq!(
            component_index(refused(
                MessageType::Request,
                vec![origin.clone(), origin.clone()]
            )),
            1
        );
        let sf = Component::new("x-a", "a=1").with_params(ComponentParams {
            sf: true,
            ..ComponentParams::default()
        });
        prepare_http_message(
            Algorithm::EdDsa,
            MessageType::Request,
            &[origin, Component::new("x-a", "a=1"), sf],
            &SignatureParams::new(1, 60, "k"),
        )
        .expect("a field and its sf form are two components");
    }

    #[test]
    fn values_must_be_canonical() {
        let origin = || Component::new("@authority", "example.com");
        for (name, value) in [
            ("x-a", " padded"),
            ("x-a", "trailing "),
            ("x-a", "Zoë"),
            ("@method", "GE T"),
            ("@path", "foo"),
            ("@query", "x=1"),
            ("@status", "20"),
            ("@scheme", "HTTPS"),
            ("@target-uri", "/relative"),
            ("@target-uri", "https://Example.com/"),
            ("@path", "/a\tb"),
            ("Content-Type", "text/plain"),
        ] {
            let r = refused(
                MessageType::Request,
                vec![origin(), Component::new(name, value)],
            );
            assert_eq!(component_index(r), 1, "{name}: {value:?}");
        }
        for authority in [
            "Example.com",
            "user@example.com",
            "example.com/x",
            "example.com:",
            "example.com:abc",
        ] {
            let r = refused(
                MessageType::Request,
                vec![Component::new("@authority", authority)],
            );
            assert_eq!(component_index(r), 0, "{authority}");
        }
        for authority in ["example.com", "example.com:8443", "[::1]:8080", "192.0.2.1"] {
            prepare_http_message(
                Algorithm::EdDsa,
                MessageType::Request,
                &[Component::new("@authority", authority)],
                &SignatureParams::new(1, 60, "k"),
            )
            .unwrap_or_else(|e| panic!("{authority}: {e:?}"));
        }
        // A tab inside a field value is canonical.
        prepare_http_message(
            Algorithm::EdDsa,
            MessageType::Request,
            &[origin(), Component::new("x-a", "a\tb")],
            &SignatureParams::new(1, 60, "k"),
        )
        .unwrap();
    }

    #[test]
    fn content_digest_is_checked() {
        let origin = || Component::new("@authority", "example.com");
        let digest = |v: &str| Component::new("content-digest", v);
        for bad in [
            "md5=:1B2M2Y8AsgTpgAmY7PhCfg==:",
            "sha-256=:AAAA:",
            "sha-512",
            "sha-256=AAAA",
            "",
        ] {
            let r = refused(MessageType::Request, vec![origin(), digest(bad)]);
            assert_eq!(component_index(r), 1, "{bad:?}");
        }
        let both = format!("sha-256=:{}:, {}", STANDARD.encode([0u8; 32]), DIGEST_512);
        let keyed = Component::new(
            "content-digest",
            format!(":{}:", STANDARD.encode([0u8; 32])),
        )
        .with_params(ComponentParams {
            key: Some("sha-256".into()),
            ..ComponentParams::default()
        });
        prepare_http_message(
            Algorithm::EdDsa,
            MessageType::Request,
            &[origin(), digest(&both), keyed],
            &SignatureParams::new(1, 60, "k"),
        )
        .unwrap();
    }

    #[test]
    fn parameters_are_bounded() {
        let components = request_components();
        let prepare = |p: SignatureParams| {
            prepare_http_message(Algorithm::EdDsa, MessageType::Request, &components, &p)
        };
        for p in [
            SignatureParams::new(1, 0, "k"),
            SignatureParams::new(1, MAX_LIFETIME_SECS + 1, "k"),
            SignatureParams::new(1, 60, "a\"b"),
            SignatureParams::new(1, 60, "k").with_label("Sig"),
            SignatureParams::new(1, 60, "k").with_tag("t\\"),
        ] {
            assert!(matches!(prepare(p), Err(FormatRefusal::InvalidArgument(_))));
        }
    }

    #[test]
    fn an_ml_dsa_key_signs_nothing_here() {
        assert!(algorithm_name(Algorithm::MlDsa65).is_none());
        assert!(matches!(
            prepare_http_message(
                Algorithm::MlDsa44,
                MessageType::Request,
                &request_components(),
                &SignatureParams::new(1, 60, "k"),
            ),
            Err(FormatRefusal::InvalidArgument(_))
        ));
    }

    #[test]
    fn verification_refuses_a_tampered_result() {
        let key = rfc_ed25519();
        let signed = sign_http_message(
            &key,
            MessageType::Request,
            &request_components(),
            &SignatureParams::new(1, 60, "k"),
        )
        .unwrap();
        let mut other = signed.clone();
        other.signature_base = other.signature_base.replacen("/foo", "/bar", 1);
        assert_eq!(
            verify_http_message(&other, &key.public_key()),
            Err(VerifyError::Signature)
        );
        let mut relabelled = signed.clone();
        relabelled.signature = relabelled.signature.replacen("sig1", "sig2", 1);
        assert!(matches!(
            verify_http_message(&relabelled, &key.public_key()),
            Err(VerifyError::Malformed(_))
        ));
        assert!(matches!(
            verify_http_message(&signed, &rfc_p256().public_key()),
            Err(VerifyError::Algorithm { .. })
        ));
    }
}
