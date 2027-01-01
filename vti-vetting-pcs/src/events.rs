//! Anonymous event registration on the PCS (VTI-EVT-210 – 218, 230, 295): class credentials,
//! an event's identity, and the one attestation a registration carries — on `pcreds` (PCS 0.2).
//!
//! **This is new protocol code and it is unaudited.** It composes the primitives of
//! `predicate-credential-system` — root issuance (a credential request with no attestations,
//! `request_credential` / `evaluate_request` / `respond` / `unblind`), the attestation proof of
//! `R_att` under an application context (`prove_attestation` / `check_attestation_proof`), the
//! key-insulated tag `Tag_DDH` and a Chaum–Pedersen proof over the `sigma` module — but the
//! composition is ours and has not been reviewed by a cryptographer. A community runs it only
//! behind `[events] anonymous`, off by default.
//!
//! # What is shown, and to whom
//!
//! - A **class** is a label every holder shares — `member/<period>` for the membership,
//!   `group/<groupId>/<period>` for a group (VTI-EVT-212), `feedback/<formId>` for an anonymous
//!   feedback form (VTI-EVT-295). Never one per member: a label that named a member would name
//!   the registrant.
//! - `pcreds` has no class labels: everything it issues and tags is a function of one helper key.
//!   So **each class is its own helper key** ([`ClassIssuer`]), derived from the community's
//!   secret and the label under this module's own domain, as hidden vetting has one key per
//!   vetter period and voting one per election.
//! - A member has **one events key `usk`** for life, derived from a seed ([`MemberEngine`]) and
//!   used under every class. The community binds the member, once, to the **member
//!   identifier** `m = Tag(usk, x_member)`, where `x_member` is a point of this deployment that
//!   no helper key enters ([`member_point`]).
//! - The community issues a class credential **blind**, as a root admission under the class
//!   key: it sees the member's identifier under that key, `c = Tag(usk, x_0(hvk_class))`, and a
//!   commitment, never the credential. The request carries a **linking proof** ([`LinkProof`]):
//!   a Chaum–Pedersen proof that `c` and the bound `m` are tags of the same `usk`, bound to the
//!   community, the class, `m`, the key and the issuance session. Without it a member could
//!   enrol each class with a different key and hold several tags at one event.
//! - An **event's identity** is a public value made for that event alone (VTI-EVT-213). A
//!   member's attestation *to* it carries the tag `Tag(usk, x_E)`, where `x_E` is a point of
//!   (community, event identity) that no helper key enters either ([`event_point`]). So the tag
//!   is the same for one member at one event **whatever class or period they attest under** —
//!   the registration's only identifier — and, under DDH, unrelated between events and to `m`
//!   and `c`.
//! - An attestation is **bound** to the operation that carries it — community, event identity,
//!   event, the Trust Task type, the carrying document's `id` and its signer (and at the door,
//!   the challenge) — so a captured attestation cannot be replayed into another operation
//!   (VTI-EVT-214). The community additionally refuses one it has seen before; that record is
//!   the caller's, not this module's.
//!
//! # Departures from the paper's protocol (flagged for cryptographic review)
//!
//! - **The tag point is class-independent.** The paper takes a recipient's tags at
//!   `x_Q = H_req(⟨pp, hvk, id_Q, j_Q⟩)`, a function of the helper key. Here `x_E` and `x_member`
//!   are outputs of their own random oracles (transcript domains `/VTI-EVENTS-XEVENT` and
//!   `/VTI-EVENTS-XMEMBER`, over the deployment's parameter digest), so that one member has one
//!   tag at an event across classes and periods (VTI-EVT-213). `R_att`'s soundness needs the
//!   point to differ from the key's identifier point `x_0 = H_id(⟨hvk⟩)` (domain `/PCREDS-HID`):
//!   the oracles are distinct, and both sides refuse a point equal to `x_0` all the same.
//! - **The linking proof** ties a class identifier to the member identifier. It is a standard
//!   two-base Schnorr (DLEQ) proof made non-interactive with the crate's Fiat–Shamir transform;
//!   it reveals that `c` and `m` share a key to the community, which issues to that member
//!   anyway.
//!
//! # Separate from hidden vetting
//!
//! The scheme instance has its own deployment label (`<community>#events-pcs`), the class keys
//! their own derivation info, and the member key its own, so nothing issued here verifies as a
//! vetting credential or the other way round. A member's agent derives this key for events alone
//! (VTI-EVT-212); see `vta-service`'s `operations::pcs_member`.

use std::sync::Mutex;

use predicate_credential_system::{
    Error as PcsError,
    curve::WireElement,
    hash::{HashToGroup, Transcript, bls12_381::G1Hasher},
    pcreds::{
        Attestation, AttestationStatement, Backend, Credential, CredentialRequest, Decision,
        Helper, HelperKey, IssuanceState, Policy, Reply, User,
    },
    serialization::{WireFormat, to_multibase},
    sigma::{FSProof, GroupRelation, LinearEquation, fiat_shamir},
};
use rand::{CryptoRng, RngCore, SeedableRng};
use rand_chacha::ChaCha20Rng;
use serde::Serialize;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::{
    ProtoError,
    scheme::{
        Bk, CanonicalDeserialize, CanonicalSerialize, Fr, G1, Hvk, Id, Pcreds, Usk, dec, enc,
        point_from_text, point_text,
    },
};

/// The suite an event attestation is made under: the same primitives as hidden vetting.
pub const SUITE: &str = crate::wire::SUITE;

/// Domain separator for [`ClassIssuer::derive`]. A change here is a key rotation for every
/// community, so it is versioned (v2: one key per class, on `pcreds`).
pub const KEY_DERIVATION_INFO: &[u8] = b"vtc-events-pcs-keys/v2\0";

/// Domain separator of one class's key under the community's events seed.
pub const CLASS_KEY_INFO: &[u8] = b"vtc-events-pcs-class/v2\0";

/// Domain separator for an event's identity ([`ClassIssuer::event_identity`]).
pub const IDENTITY_DERIVATION_INFO: &[u8] = b"vtc-events-pcs-identity/v2\0";

/// Domain separator of a member's events key ([`MemberEngine::from_seed`]).
pub const MEMBER_KEY_INFO: &[u8] = b"vtc-events-pcs-member/v1\0";

/// The transcript domain of `x_member` ([`member_point`]). Not `/PCREDS-HID` or `/PCREDS-HREQ`.
pub const MEMBER_POINT_DOMAIN: &[u8] = b"/VTI-EVENTS-XMEMBER";

/// The transcript domain of `x_E` ([`event_point`]). Not `/PCREDS-HID` or `/PCREDS-HREQ`.
pub const EVENT_POINT_DOMAIN: &[u8] = b"/VTI-EVENTS-XEVENT";

/// The hash-to-curve domain of an event's public identity ([`ClassIssuer::event_identity`]).
pub const EVENT_IDENTITY_DOMAIN: &[u8] = b"VTI-EVENTS-IDENTITY-V2";

/// Domain separator of the linking proof's Fiat–Shamir context ([`LinkProof`]).
pub const LINK_DOMAIN: &[u8] = b"vti-events-class-link/v1\0";

/// Domain separator of a class enrolment's `ssid`.
pub const ENROL_SSID_DOMAIN: &[u8] = b"vti-events-class-enrol/v1\0";

/// The most class keys one `verificationKey` list may carry.
const MAX_CLASS_KEYS: u64 = 256;

/// Domain separator of the bytes an attestation is bound to ([`Binding`]).
pub const BINDING_DOMAIN: &str = "vti-events-attestation/v1";

/// The deployment label of a community's events scheme — never hidden vetting's.
#[must_use]
pub fn deployment_label(community: &str) -> Vec<u8> {
    format!("{community}#events-pcs").into_bytes()
}

/// The membership's class label for `period` (VTI-EVT-212).
#[must_use]
pub fn member_class(period: &str) -> String {
    format!("member/{period}")
}

/// A group's class label for `period` (VTI-EVT-212).
#[must_use]
pub fn group_class(group_id: &str, period: &str) -> String {
    format!("group/{group_id}/{period}")
}

/// An `anonymous` feedback form's class label (VTI-EVT-295): `feedback/<formId>`, shared by
/// every respondent who obtained a credential for that form, never one per respondent.
#[must_use]
pub fn feedback_class(form_id: &str) -> String {
    format!("feedback/{form_id}")
}

/// Whether `label` is a feedback form's class label of the shape the specification gives
/// (`FeedbackClassLabel`: `feedback/fbk_` and 16 – 64 base64url characters).
#[must_use]
pub fn is_feedback_class(label: &str) -> bool {
    label.strip_prefix("feedback/fbk_").is_some_and(|rest| {
        (16..=64).contains(&rest.len())
            && rest
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
    })
}

/// A label the scheme issues and attests under: a class (VTI-EVT-212) or a feedback form's
/// (VTI-EVT-295).
fn label_issuable(label: &str) -> bool {
    ClassLabel::parse(label).is_some() || is_feedback_class(label)
}

/// What a class label names: the membership or a group, and its period.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClassLabel<'a> {
    Member { period: &'a str },
    Group { group_id: &'a str, period: &'a str },
}

impl<'a> ClassLabel<'a> {
    /// Read a label of the shape the specification gives (`EventClassLabel`), or `None`.
    #[must_use]
    pub fn parse(label: &'a str) -> Option<Self> {
        let period_ok = |p: &str| {
            let b = p.as_bytes();
            (b.len() == 7 || b.len() == 10)
                && b.iter().enumerate().all(|(i, c)| {
                    if i == 4 || i == 7 {
                        *c == b'-'
                    } else {
                        c.is_ascii_digit()
                    }
                })
        };
        if let Some(period) = label.strip_prefix("member/") {
            return period_ok(period).then_some(Self::Member { period });
        }
        let rest = label.strip_prefix("group/")?;
        let (group_id, period) = rest.rsplit_once('/')?;
        let id_ok = (4..=80).contains(&group_id.len())
            && group_id
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_');
        (id_ok && period_ok(period)).then_some(Self::Group { group_id, period })
    }

    #[must_use]
    pub fn period(&self) -> &'a str {
        match self {
            Self::Member { period } | Self::Group { period, .. } => period,
        }
    }
}

/// A point of the tag's domain (`Z_p`, the backend's `Point`).
pub type Point = <Bk as Backend>::Point;

/// The scheme instance of `community`'s events deployment.
fn open_for(community: &str) -> Result<Pcreds, ProtoError> {
    Ok(Pcreds::setup(&deployment_label(community))?)
}

/// Classes are root admissions: no request ever meets this policy.
fn class_policy() -> Policy {
    Policy::threshold(usize::MAX).expect("a nonzero threshold")
}

fn frame(out: &mut Vec<u8>, part: &[u8]) {
    out.extend((part.len() as u64).to_le_bytes());
    out.extend(part);
}

/// `x_member`: the point a member's bound identifier `m = Tag(usk, x_member)` is taken at. An
/// output of its own oracle over the deployment's parameters and the community; no helper key
/// enters it, so one `m` serves every class (module docs).
///
/// # Errors
/// [`ProtoError::Pcs`] never in practice (kept for symmetry with [`event_point`]).
pub fn member_point(open: &Pcreds, community: &str) -> Result<Point, ProtoError> {
    let mut t = Transcript::new(MEMBER_POINT_DOMAIN);
    t.append_bytes(b"pp", open.parameters_digest());
    t.append_bytes(b"community", community.as_bytes());
    Ok(predicate_credential_system::curve::WireScalar(
        t.challenge_scalar(),
    ))
}

/// `x_E`: the point every attestation to the event (or form) with public identity
/// `event_identity` is tagged at. An output of its own oracle over the deployment's parameters,
/// the community and the identity; no helper key enters it, so a member has one tag at an event
/// whatever class they attest under (module docs).
///
/// # Errors
/// [`ProtoError::Pcs`] never in practice.
pub fn event_point(
    open: &Pcreds,
    community: &str,
    event_identity: &str,
) -> Result<Point, ProtoError> {
    let mut t = Transcript::new(EVENT_POINT_DOMAIN);
    t.append_bytes(b"pp", open.parameters_digest());
    t.append_bytes(b"community", community.as_bytes());
    t.append_bytes(b"identity", event_identity.as_bytes());
    Ok(predicate_credential_system::curve::WireScalar(
        t.challenge_scalar(),
    ))
}

/// Refuse a tag point equal to the class key's identifier point `x_0 = H_id(⟨hvk⟩)`: a tag there
/// would be the member's class identifier, and `R_att` is sound only off `x_0`. The oracles are
/// distinct, so this never fires for an honest point; it is checked all the same.
fn off_identifier_point(hk: &HelperKey<Bk>, point: &Point) -> Result<(), ProtoError> {
    if hk.identifier_point() == point {
        return Err(ProtoError::Pcs(PcsError::InvalidTag));
    }
    Ok(())
}

/// The `ssid` of a class enrolment: the community, the class and the member identifier. The
/// community rebuilds it rather than taking it from the request, so a request made for one class
/// or member does not verify for another.
#[must_use]
pub fn enrol_ssid(community: &str, label: &str, member_id: &str) -> Vec<u8> {
    let mut ssid = ENROL_SSID_DOMAIN.to_vec();
    frame(&mut ssid, community.as_bytes());
    frame(&mut ssid, label.as_bytes());
    frame(&mut ssid, member_id.as_bytes());
    ssid
}

// -------------------------------------------------------------------------------------------
// The linking proof
// -------------------------------------------------------------------------------------------

/// The linking proof of a class enrolment: `PoK{ usk : c = htag(x_0)^usk ∧ m = htag(x_member)^usk }`
/// (Chaum–Pedersen), where `c` is the class identifier the request carries, `x_0` the class key's
/// identifier point and `m` the member identifier the community has bound.
pub type LinkProof = FSProof<Fr>;

/// The statement of [`LinkProof`] over the one variable `usk`.
fn link_relation(
    open: &Pcreds,
    hk: &HelperKey<Bk>,
    class_id: &Id,
    x_member: &Point,
    member_id: &Id,
) -> Result<GroupRelation<G1>, ProtoError> {
    let tag = &open.params().tag;
    let base_class = tag.htag(&hk.identifier_point().0);
    let base_member = tag.htag(&x_member.0);
    let mut rel = GroupRelation::new();
    let usk = rel.alloc_scalar();
    rel.add_equation(LinearEquation::new(vec![(usk, base_class)], class_id.0))?;
    rel.add_equation(LinearEquation::new(vec![(usk, base_member)], member_id.0))?;
    Ok(rel)
}

/// The Fiat–Shamir context of [`LinkProof`]: the community, the class, the member identifier,
/// the class key and the enrolment `ssid`. A proof made for one enrolment does not verify for
/// another community, class, member, key or session.
fn link_context(
    community: &str,
    label: &str,
    member_id: &str,
    hvk: &Hvk,
    ssid: &[u8],
) -> Result<Vec<u8>, ProtoError> {
    let mut ctx = LINK_DOMAIN.to_vec();
    frame(&mut ctx, community.as_bytes());
    frame(&mut ctx, label.as_bytes());
    frame(&mut ctx, member_id.as_bytes());
    frame(&mut ctx, &crate::scheme::key_text(hvk)?.into_bytes());
    frame(&mut ctx, ssid);
    Ok(ctx)
}

// -------------------------------------------------------------------------------------------
// The class keys as published
// -------------------------------------------------------------------------------------------

/// The class keys a community publishes: `verificationKey` of `vtc/events/classes/show` (one
/// per class it shows) and of an anonymous form (one). The encoding of a list of
/// `(label, hvk)` pairs, so the text names the class each key belongs to; the member's agent
/// keeps it whole and looks a class's key up by label.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClassKeys(Vec<(String, Hvk)>);

impl ClassKeys {
    /// The key of `label`, if the list has one.
    #[must_use]
    pub fn get(&self, label: &str) -> Option<&Hvk> {
        self.0.iter().find(|(l, _)| l == label).map(|(_, k)| k)
    }

    /// The labels, in order.
    pub fn labels(&self) -> impl Iterator<Item = &str> {
        self.0.iter().map(|(l, _)| l.as_str())
    }

    /// Multibase text.
    ///
    /// # Errors
    /// [`ProtoError::Pcs`] if a key cannot be encoded.
    pub fn to_text(&self) -> Result<String, ProtoError> {
        let mut out = Vec::new();
        (self.0.len() as u64)
            .serialize_compressed(&mut out)
            .map_err(PcsError::from)?;
        for (label, hvk) in &self.0 {
            label
                .as_bytes()
                .to_vec()
                .serialize_compressed(&mut out)
                .map_err(PcsError::from)?;
            hvk.serialize_compressed(&mut out).map_err(PcsError::from)?;
        }
        Ok(to_multibase(&out))
    }

    /// The inverse of [`Self::to_text`], with validated decoding.
    ///
    /// # Errors
    /// [`ProtoError::Pcs`] / [`ProtoError::Serialization`] if the text does not decode.
    pub fn from_text(text: &str) -> Result<Self, ProtoError> {
        let bytes = crate::scheme::bytes_from_text(text, crate::scheme::MAX_LIST_LEN)?;
        let mut reader = bytes.as_slice();
        let n = u64::deserialize_compressed(&mut reader).map_err(PcsError::from)?;
        if n > MAX_CLASS_KEYS {
            return Err(ProtoError::Serialization(format!(
                "{n} class keys is not a plausible list"
            )));
        }
        let mut keys = Vec::with_capacity(n as usize);
        for _ in 0..n {
            let label = Vec::<u8>::deserialize_compressed(&mut reader).map_err(PcsError::from)?;
            let label = String::from_utf8(label)
                .map_err(|_| ProtoError::Serialization("a class label is not UTF-8".into()))?;
            let hvk = Hvk::deserialize_compressed(&mut reader).map_err(PcsError::from)?;
            keys.push((label, hvk));
        }
        if !reader.is_empty() {
            return Err(ProtoError::Serialization(
                "trailing bytes after the class keys".into(),
            ));
        }
        Ok(Self(keys))
    }
}

/// The checked key of `label` in the published list `keys`.
fn class_key(open: &Pcreds, keys: &str, label: &str) -> Result<HelperKey<Bk>, ProtoError> {
    let keys = ClassKeys::from_text(keys)?;
    let hvk = keys
        .get(label)
        .ok_or_else(|| ProtoError::LabelNotLive(label.to_string()))?;
    Ok(open.helper_key(hvk)?)
}

/// What an attestation is bound to (VTI-EVT-214, 215): the operation, the event and the
/// document carrying it. Both sides build it from their own copy — the member's agent from the
/// document it signs, the community from the document it received — and an attestation made
/// under any other binding does not verify.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Binding {
    pub community: String,
    /// The event's identity, as the event shows it.
    pub event_identity: String,
    pub event_id: String,
    /// The Trust Task type of the carrying document, as its `type` member states it.
    pub operation: String,
    /// The carrying document's `id`.
    pub document_id: String,
    /// The carrying document's signer: a key made for that document alone.
    pub signer: String,
    /// The door's challenge, for a check-in (VTI-EVT-215).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub challenge: Option<String>,
}

impl Binding {
    /// The bytes the attestation's proof is bound to: canonical JSON under a domain tag.
    ///
    /// # Errors
    /// [`ProtoError::Serialization`] if the binding cannot be canonicalised.
    pub fn context_bytes(&self) -> Result<Vec<u8>, ProtoError> {
        #[derive(Serialize)]
        struct Framed<'a> {
            domain: &'static str,
            binding: &'a Binding,
        }
        serde_json_canonicalizer::to_vec(&Framed {
            domain: BINDING_DOMAIN,
            binding: self,
        })
        .map_err(|e| ProtoError::Serialization(e.to_string()))
    }
}

// -------------------------------------------------------------------------------------------
// The community's half
// -------------------------------------------------------------------------------------------

/// The community's class keys: it issues class credentials blind and verifies attestations.
///
/// It counts nothing and remembers nothing: who holds which class, whether a member already
/// has a credential for a class, which member identifier a member is bound to and which
/// attestations were carried before are facts for the community's store, checked durably
/// before [`Self::issue`] and after [`Self::verify`].
pub struct ClassIssuer {
    community: String,
    open: Pcreds,
    seed: Zeroizing<[u8; 32]>,
    identity_seed: Zeroizing<[u8; 32]>,
    lock: Mutex<()>,
}

impl std::fmt::Debug for ClassIssuer {
    /// Never the key.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClassIssuer")
            .field("community", &self.community)
            .finish_non_exhaustive()
    }
}

fn framed_seed(info: &[u8], community: &str, secret: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(info);
    h.update((community.len() as u64).to_le_bytes());
    h.update(community.as_bytes());
    h.update(secret);
    h.finalize().into()
}

impl ClassIssuer {
    /// The community's class keys from a 32-byte secret, deterministically: a restart finds the
    /// same keys. The community is framed into the seed, so two communities served from one
    /// secret have unrelated keys.
    ///
    /// # Errors
    /// [`ProtoError::Pcs`] if the scheme cannot be set up for `community`.
    pub fn derive(community: &str, secret: &[u8; 32]) -> Result<Self, ProtoError> {
        Ok(Self {
            community: community.to_string(),
            open: open_for(community)?,
            seed: Zeroizing::new(framed_seed(KEY_DERIVATION_INFO, community, secret)),
            identity_seed: Zeroizing::new(framed_seed(IDENTITY_DERIVATION_INFO, community, secret)),
            lock: Mutex::new(()),
        })
    }

    #[must_use]
    pub fn community(&self) -> &str {
        &self.community
    }

    /// The helper of class `label`: its own key, derived from the community's events seed and
    /// the label under [`CLASS_KEY_INFO`].
    fn helper(&self, label: &str) -> Helper<Bk> {
        let mut h = Sha256::new();
        h.update(CLASS_KEY_INFO);
        h.update((label.len() as u64).to_le_bytes());
        h.update(label.as_bytes());
        h.update(*self.seed);
        let seed = Zeroizing::new(<[u8; 32]>::from(h.finalize()));
        self.open
            .helper_keygen(class_policy(), &mut ChaCha20Rng::from_seed(*seed))
    }

    /// The verification key of class `label`.
    #[must_use]
    pub fn hvk(&self, label: &str) -> Hvk {
        self.helper(label).key().vk().clone()
    }

    /// The keys of `labels`, as `vtc/events/classes/show` (and an anonymous form) publish them
    /// as `verificationKey` ([`ClassKeys`]).
    ///
    /// # Errors
    /// [`ProtoError::Pcs`] if a key cannot be encoded.
    pub fn verification_key(&self, labels: &[String]) -> Result<String, ProtoError> {
        ClassKeys(labels.iter().map(|l| (l.clone(), self.hvk(l))).collect()).to_text()
    }

    /// The identity of event `event_id` (VTI-EVT-213): a public point made for that event alone,
    /// a function of the community's secret and the event (a hash to `G_1`, whose discrete
    /// logarithm nobody knows). Nothing is ever attested *by* an event, only *to* it.
    ///
    /// # Errors
    /// [`ProtoError::Pcs`] if the point cannot be derived or encoded.
    pub fn event_identity(&self, event_id: &str) -> Result<String, ProtoError> {
        let hasher = G1Hasher::new(EVENT_IDENTITY_DOMAIN)?;
        let mut msg = Vec::new();
        frame(&mut msg, &*self.identity_seed);
        frame(&mut msg, event_id.as_bytes());
        point_text(&WireElement(hasher.hash(b"event", &msg)))
    }

    /// The identity of an `anonymous` feedback form `form_id` (VTI-EVT-295): made for that form
    /// alone, as [`Self::event_identity`] is for an event. A form's identifier (`fbk_…`) never
    /// equals an event's (`evt_…`), so the two never share an identity.
    ///
    /// # Errors
    /// As [`Self::event_identity`].
    pub fn form_identity(&self, form_id: &str) -> Result<String, ProtoError> {
        self.event_identity(form_id)
    }

    /// Blind-sign one class credential for the member whose bound member identifier is
    /// `member_id`, on a request ([`MemberEngine::enrol_request`]) whose linking proof shows the
    /// class identifier it carries is a tag of the same key as `member_id`.
    ///
    /// **It checks nothing else about the member** — that they are an active member of the
    /// class now, that the period is current, that they hold no credential for this class, that
    /// `member_id` is the identifier they are bound to. The caller checks all of that, durably,
    /// first.
    ///
    /// # Errors
    /// [`ProtoError::LabelNotLive`] if the label is not a class label; [`ProtoError::Pcs`] /
    /// [`ProtoError::Serialization`] if the identifier or request cannot be decoded, the linking
    /// proof does not verify, or the request does not verify for that class.
    pub fn issue<R: RngCore + CryptoRng>(
        &self,
        label: &str,
        member_id: &str,
        request: &str,
        rng: &mut R,
    ) -> Result<String, ProtoError> {
        if !label_issuable(label) {
            return Err(ProtoError::LabelNotLive(label.to_string()));
        }
        let m: Id = point_from_text(member_id)?;
        let (req, link): (CredentialRequest<Bk>, LinkProof) = dec(request)?;
        let mut helper = self.helper(label);
        let hk = helper.key().clone();
        let x_member = member_point(&self.open, &self.community)?;
        off_identifier_point(&hk, &x_member)?;
        let ssid = enrol_ssid(&self.community, label, member_id);
        let rel = link_relation(&self.open, &hk, &req.id, &x_member, &m)?;
        let ctx = link_context(&self.community, label, member_id, hk.vk(), &ssid)?;
        if !fiat_shamir::verify(&rel, &ctx, &link) {
            return Err(ProtoError::Pcs(PcsError::InvalidProof));
        }
        let evaluated = self.open.evaluate_request(&helper, &req, &ssid)?;
        let _guard = self.lock.lock().expect("class signing lock");
        match self
            .open
            .respond(&mut helper, evaluated, Decision::Root, rng)?
        {
            Reply::PreCredential(pre) => enc(&pre),
            Reply::Issued | Reply::Fail => Err(ProtoError::Pcs(PcsError::IdentifierMismatch)),
        }
    }

    /// Check one attestation (VTI-EVT-213 – 215): made under `class_label`, which must be one of
    /// `live` (the event's live classes); carrying `tag`, the member's tag at the event's point
    /// `x_E`; under the class's own key; bound to `binding`.
    ///
    /// # Errors
    /// [`AttestationError::ClassNotLive`] if the class is not one of `live`;
    /// [`AttestationError::Invalid`] for everything else.
    pub fn verify(
        &self,
        binding: &Binding,
        att: &EventAttestation,
        live: &[String],
    ) -> Result<VerifiedEventAttestation, AttestationError> {
        let invalid = |why: &str| AttestationError::Invalid(why.to_string());
        if att.suite != SUITE {
            return Err(invalid("the suite is not this community's"));
        }
        if !live.iter().any(|l| l == &att.class_label) {
            return Err(AttestationError::ClassNotLive(att.class_label.clone()));
        }
        if !label_issuable(&att.class_label) {
            return Err(invalid("not a class label"));
        }
        if binding.community != self.community {
            return Err(invalid("the binding names another community"));
        }
        let parsed: Attestation<Bk> =
            dec(&att.attestation).map_err(|_| invalid("the attestation cannot be read"))?;
        let tag: Id = point_from_text(&att.tag).map_err(|_| invalid("the tag cannot be read"))?;
        if parsed.tag != tag {
            return Err(invalid("the tag is not the attestation's"));
        }
        point_from_text(&binding.event_identity)
            .map_err(|_| invalid("the event identity cannot be read"))?;
        let hk = self.helper(&att.class_label).key().clone();
        let point = event_point(&self.open, &self.community, &binding.event_identity)
            .map_err(|_| invalid("the event point cannot be derived"))?;
        off_identifier_point(&hk, &point).map_err(|_| invalid("the event point is x_0"))?;
        let pp = self.open.params();
        <Bk as Backend>::check_tag(pp, &parsed.tag, &point, "t")
            .map_err(|e| AttestationError::Invalid(e.to_string()))?;
        let app = binding
            .context_bytes()
            .map_err(|_| invalid("the binding cannot be encoded"))?;
        let ctx = self
            .open
            .attestation_context_in(hk.vk(), Some(&app))
            .map_err(|e| AttestationError::Invalid(e.to_string()))?;
        let statement = AttestationStatement {
            vk: hk.vk(),
            tag: &parsed.tag,
            point: &point,
        };
        <Bk as Backend>::check_attestation_proof(pp, &statement, &parsed.show, &ctx, &parsed.proof)
            .map_err(|e| AttestationError::Invalid(e.to_string()))?;
        Ok(VerifiedEventAttestation {
            tag: att.tag.clone(),
            class_label: att.class_label.clone(),
            digest: hex::encode(Sha256::digest(att.attestation.as_bytes())),
        })
    }
}

/// An attestation as a document carries it (`EventPcsAttestation`).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EventAttestation {
    pub suite: String,
    pub attestation: String,
    pub tag: String,
    pub class_label: String,
}

/// An attestation [`ClassIssuer::verify`] accepted. Only `verify` makes one, so code that takes
/// this type is looking at a checked attestation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedEventAttestation {
    tag: String,
    class_label: String,
    digest: String,
}

impl VerifiedEventAttestation {
    /// The registration's identifier at this event.
    #[must_use]
    pub fn tag(&self) -> &str {
        &self.tag
    }
    #[must_use]
    pub fn class_label(&self) -> &str {
        &self.class_label
    }
    /// SHA-256 of the attestation as carried, hex: what a replay record keeps (VTI-EVT-214).
    #[must_use]
    pub fn digest(&self) -> &str {
        &self.digest
    }
}

/// Why an attestation was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum AttestationError {
    #[error("class {0} is not a live class of the event's audience")]
    ClassNotLive(String),
    #[error("the attestation does not verify: {0}")]
    Invalid(String),
}

// -------------------------------------------------------------------------------------------
// The member's half
// -------------------------------------------------------------------------------------------

/// The blinding state of one class enrolment in flight. As secret as the key: a caller keeps
/// it wrapped and drops it once the community answers.
pub struct ClassBlinding(IssuanceState<Bk>);

impl ClassBlinding {
    /// The state's encoding, in a buffer wiped on drop.
    ///
    /// # Errors
    /// [`ProtoError::Pcs`] if it cannot be encoded.
    pub fn to_bytes(&self) -> Result<Zeroizing<Vec<u8>>, ProtoError> {
        Ok(self.0.to_bytes()?)
    }

    /// The inverse of [`Self::to_bytes`].
    ///
    /// # Errors
    /// [`ProtoError::Pcs`] if the bytes are not a state's encoding.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ProtoError> {
        Ok(Self(<IssuanceState<Bk> as WireFormat>::from_bytes(bytes)?))
    }
}

impl std::fmt::Debug for ClassBlinding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ClassBlinding(<redacted>)")
    }
}

/// A member's events engine: the key, rebuilt from a seed on every use, and the scheme
/// instance. Holds no credential; a caller passes the one it keeps.
pub struct MemberEngine {
    community: String,
    open: Pcreds,
    usk: Usk,
    id: Id,
}

impl Drop for MemberEngine {
    fn drop(&mut self) {
        self.usk.zeroize();
    }
}

impl std::fmt::Debug for MemberEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemberEngine")
            .field("community", &self.community)
            .finish_non_exhaustive()
    }
}

impl MemberEngine {
    /// The member's events key for `community`, from `seed`: the same seed gives the same key,
    /// so the key itself is never stored.
    ///
    /// # Errors
    /// [`ProtoError::Pcs`] if the scheme cannot be set up or the identifier is undefined.
    pub fn from_seed(community: &str, seed: &[u8; 32]) -> Result<Self, ProtoError> {
        let open = open_for(community)?;
        // Framed under this purpose's own info, so a seed handed to hidden vetting's engines
        // by mistake still gives an unrelated key (VTI-EVT-212).
        let seed = Zeroizing::new(framed_seed(MEMBER_KEY_INFO, community, seed));
        let usk = <Bk as Backend>::tag_keygen(open.params(), &mut crate::scheme::seeded_rng(&seed));
        let x_member = member_point(&open, community)?;
        let id =
            <Bk as Backend>::tag(open.params(), &usk, &x_member).ok_or(PcsError::UndefinedTag)?;
        Ok(Self {
            community: community.to_string(),
            open,
            usk,
            id,
        })
    }

    /// The member identifier `m = Tag(usk, x_member)`, multibase — what `vtc/events/classes/enrol`
    /// carries as `pcsIdentity` and the community binds for life.
    ///
    /// # Errors
    /// [`ProtoError::Pcs`] if it cannot be encoded.
    pub fn identity(&self) -> Result<String, ProtoError> {
        point_text(&self.id)
    }

    fn user(&self, hk: &HelperKey<Bk>) -> Result<User<Bk>, ProtoError> {
        Ok(self.open.user(hk, self.usk)?)
    }

    /// A blinded request for class `label` under its key in the published list
    /// `verification_key` ([`ClassKeys`]), with the linking proof, and the blinding state that
    /// unblinds the answer.
    ///
    /// # Errors
    /// [`ProtoError`] if the key or label is unusable or the request cannot be built.
    pub fn enrol_request<R: RngCore + CryptoRng>(
        &self,
        verification_key: &str,
        label: &str,
        rng: &mut R,
    ) -> Result<(String, ClassBlinding), ProtoError> {
        if !label_issuable(label) {
            return Err(ProtoError::LabelNotLive(label.to_string()));
        }
        let hk = class_key(&self.open, verification_key, label)?;
        let x_member = member_point(&self.open, &self.community)?;
        off_identifier_point(&hk, &x_member)?;
        let user = self.user(&hk)?;
        let member_id = self.identity()?;
        let ssid = enrol_ssid(&self.community, label, &member_id);
        let (request, state) = self
            .open
            .request_credential(&hk, &user, Vec::new(), &ssid, rng)?;
        let rel = link_relation(&self.open, &hk, &request.id, &x_member, &self.id)?;
        let ctx = link_context(&self.community, label, &member_id, hk.vk(), &ssid)?;
        let link = fiat_shamir::prove(&rel, &[self.usk.0], &ctx, rng)?;
        Ok((enc(&(request, link))?, ClassBlinding(state)))
    }

    /// Unblind the community's answer for `label` into a class credential, encoded for
    /// keeping (wrapped — it is the member's own).
    ///
    /// # Errors
    /// [`ProtoError`] if the answer does not unblind under the key: a wrong or swapped answer.
    pub fn accept(
        &self,
        verification_key: &str,
        label: &str,
        pre_credential: &str,
        blinding: ClassBlinding,
    ) -> Result<String, ProtoError> {
        let hk = class_key(&self.open, verification_key, label)?;
        let user = self.user(&hk)?;
        let pre: <Bk as Backend>::PreCredential = dec(pre_credential)?;
        let cred = self.open.unblind(&hk, &user, &pre, blinding.0)?;
        enc(&cred)
    }

    /// Attest to an event under a held class credential, bound to `binding`. A fresh
    /// re-randomisation every time; the tag, at the event's point `x_E`, is the same for this
    /// member at this event whatever class they attest under.
    ///
    /// # Errors
    /// [`ProtoError`] if the credential, key or identity cannot be read, the credential is not
    /// this member's under the class key, or the attestation cannot be made.
    pub fn attest<R: RngCore + CryptoRng>(
        &self,
        verification_key: &str,
        label: &str,
        credential: &str,
        binding: &Binding,
        rng: &mut R,
    ) -> Result<EventAttestation, ProtoError> {
        let hk = class_key(&self.open, verification_key, label)?;
        let user = self.user(&hk)?;
        let cred: Credential<Bk> = dec(credential)?;
        if !self.open.verify_credential(&hk, &user, &cred) {
            return Err(ProtoError::Pcs(PcsError::InvalidCredential));
        }
        point_from_text(&binding.event_identity)?;
        let point = event_point(&self.open, &self.community, &binding.event_identity)?;
        off_identifier_point(&hk, &point)?;
        let pp = self.open.params();
        let tag = <Bk as Backend>::tag(pp, &self.usk, &point).ok_or(PcsError::UndefinedTag)?;
        let ctx = self
            .open
            .attestation_context_in(hk.vk(), Some(&binding.context_bytes()?))?;
        let statement = AttestationStatement {
            vk: hk.vk(),
            tag: &tag,
            point: &point,
        };
        let (show, proof) = <Bk as Backend>::prove_attestation(
            pp,
            &statement,
            &self.usk,
            cred.as_inner(),
            &ctx,
            rng,
        )?;
        let att = Attestation::<Bk> { tag, show, proof };
        Ok(EventAttestation {
            suite: SUITE.to_string(),
            tag: point_text(&att.tag)?,
            attestation: enc(&att)?,
            class_label: label.to_string(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::StdRng;

    const COMMUNITY: &str = "did:example:community";

    fn binding(event: &str, identity: &str, doc: &str) -> Binding {
        Binding {
            community: COMMUNITY.into(),
            event_identity: identity.into(),
            event_id: event.into(),
            operation: "https://trusttasks.org/spec/vtc/events/anonymous/register/0.1".into(),
            document_id: doc.into(),
            signer: "did:key:z6MkOneTime".into(),
            challenge: None,
        }
    }

    fn keys(issuer: &ClassIssuer, labels: &[&str]) -> String {
        let labels: Vec<String> = labels.iter().map(|l| (*l).to_string()).collect();
        issuer.verification_key(&labels).unwrap()
    }

    fn enrol(
        issuer: &ClassIssuer,
        member: &MemberEngine,
        vk: &str,
        label: &str,
        rng: &mut StdRng,
    ) -> String {
        let (req, blinding) = member.enrol_request(vk, label, rng).unwrap();
        let pre = issuer
            .issue(label, &member.identity().unwrap(), &req, rng)
            .unwrap();
        member.accept(vk, label, &pre, blinding).unwrap()
    }

    fn enrolled(
        issuer: &ClassIssuer,
        seed: u8,
        label: &str,
        rng: &mut StdRng,
    ) -> (MemberEngine, String, String) {
        let member = MemberEngine::from_seed(COMMUNITY, &[seed; 32]).unwrap();
        let vk = keys(issuer, &[label]);
        let cred = enrol(issuer, &member, &vk, label, rng);
        (member, vk, cred)
    }

    #[test]
    fn class_labels_parse_as_the_specification_shapes_them() {
        assert_eq!(
            ClassLabel::parse("member/2026-11"),
            Some(ClassLabel::Member { period: "2026-11" })
        );
        assert_eq!(
            ClassLabel::parse("group/grp_abcd/2026-11-28"),
            Some(ClassLabel::Group {
                group_id: "grp_abcd",
                period: "2026-11-28"
            })
        );
        for bad in [
            "member/2026",
            "group/abc/2026-11",
            "member/2026-1x",
            "vetter/2026-11",
            "group//2026-11",
        ] {
            assert_eq!(ClassLabel::parse(bad), None, "{bad}");
        }
    }

    /// Each class is its own key, and the published list names the class of each key.
    #[test]
    fn each_class_has_its_own_key_and_the_list_round_trips() {
        let issuer = ClassIssuer::derive(COMMUNITY, &[9; 32]).unwrap();
        let member = member_class("2026-11");
        let group = group_class("grp_abcd", "2026-11");
        assert_ne!(issuer.hvk(&member), issuer.hvk(&group));
        assert_eq!(
            issuer.hvk(&member),
            issuer.hvk(&member),
            "derived, not drawn"
        );
        let text = issuer
            .verification_key(&[member.clone(), group.clone()])
            .unwrap();
        let list = ClassKeys::from_text(&text).unwrap();
        assert_eq!(list.get(&member), Some(&issuer.hvk(&member)));
        assert_eq!(list.get(&group), Some(&issuer.hvk(&group)));
        assert_eq!(list.labels().collect::<Vec<_>>(), [&member, &group]);
        assert!(list.get(&member_class("2026-12")).is_none());
        assert_eq!(
            ClassKeys::from_text(&list.to_text().unwrap()).unwrap(),
            list
        );
        assert!(ClassKeys::from_text("zBad").is_err());
    }

    /// VTI-EVT-212, 213: blind issuance, an attestation that verifies, one tag per member per
    /// event, unrelated tags between events and between members.
    #[test]
    fn vti_evt_213_tag_is_stable_per_event_and_unlinkable_between_events() {
        let mut rng = StdRng::seed_from_u64(7);
        let issuer = ClassIssuer::derive(COMMUNITY, &[9; 32]).unwrap();
        let label = member_class("2026-11");
        let live = vec![label.clone()];
        let (alice, vk, cred_a) = enrolled(&issuer, 1, &label, &mut rng);
        let (bob, _, cred_b) = enrolled(&issuer, 2, &label, &mut rng);
        let ev1 = issuer.event_identity("evt_one").unwrap();
        let ev2 = issuer.event_identity("evt_two").unwrap();
        assert_ne!(ev1, ev2);
        assert_eq!(
            ev1,
            issuer.event_identity("evt_one").unwrap(),
            "derived, not drawn"
        );

        let a1 = alice
            .attest(
                &vk,
                &label,
                &cred_a,
                &binding("evt_one", &ev1, "d1"),
                &mut rng,
            )
            .unwrap();
        let a1b = alice
            .attest(
                &vk,
                &label,
                &cred_a,
                &binding("evt_one", &ev1, "d2"),
                &mut rng,
            )
            .unwrap();
        let a2 = alice
            .attest(
                &vk,
                &label,
                &cred_a,
                &binding("evt_two", &ev2, "d3"),
                &mut rng,
            )
            .unwrap();
        let b1 = bob
            .attest(
                &vk,
                &label,
                &cred_b,
                &binding("evt_one", &ev1, "d4"),
                &mut rng,
            )
            .unwrap();

        let v1 = issuer
            .verify(&binding("evt_one", &ev1, "d1"), &a1, &live)
            .unwrap();
        let v1b = issuer
            .verify(&binding("evt_one", &ev1, "d2"), &a1b, &live)
            .unwrap();
        issuer
            .verify(&binding("evt_two", &ev2, "d3"), &a2, &live)
            .unwrap();
        issuer
            .verify(&binding("evt_one", &ev1, "d4"), &b1, &live)
            .unwrap();
        assert_eq!(v1.tag(), v1b.tag(), "one member, one event, one tag");
        assert_ne!(a1.attestation, a1b.attestation, "re-randomised every time");
        assert_ne!(a1.tag, a2.tag, "unrelated between events");
        assert_ne!(a1.tag, b1.tag, "unrelated between members");
        assert_ne!(v1.digest(), v1b.digest());
        // The tag is neither the member identifier the community bound nor a class identifier.
        assert_ne!(a1.tag, alice.identity().unwrap());
    }

    /// VTI-EVT-213 across classes: a member holding `member/<p>` AND `group/<g>/<p>` has the
    /// SAME tag at one event whichever class they attest under, so a second registration
    /// through the other class carries a tag the community has already recorded.
    #[test]
    fn vti_evt_213_one_tag_at_an_event_across_classes() {
        let mut rng = StdRng::seed_from_u64(21);
        let issuer = ClassIssuer::derive(COMMUNITY, &[9; 32]).unwrap();
        let member = member_class("2026-11");
        let group = group_class("grp_abcd", "2026-11");
        let live = vec![member.clone(), group.clone()];
        let vk = keys(&issuer, &[&member, &group]);
        let alice = MemberEngine::from_seed(COMMUNITY, &[1; 32]).unwrap();
        let cred_m = enrol(&issuer, &alice, &vk, &member, &mut rng);
        let cred_g = enrol(&issuer, &alice, &vk, &group, &mut rng);
        let ev = issuer.event_identity("evt_one").unwrap();
        let via_member = alice
            .attest(
                &vk,
                &member,
                &cred_m,
                &binding("evt_one", &ev, "d1"),
                &mut rng,
            )
            .unwrap();
        let via_group = alice
            .attest(
                &vk,
                &group,
                &cred_g,
                &binding("evt_one", &ev, "d2"),
                &mut rng,
            )
            .unwrap();
        let first = issuer
            .verify(&binding("evt_one", &ev, "d1"), &via_member, &live)
            .unwrap();
        let second = issuer
            .verify(&binding("evt_one", &ev, "d2"), &via_group, &live)
            .unwrap();
        assert_eq!(
            first.tag(),
            second.tag(),
            "one member, one event, one tag, whatever the class"
        );
        assert_ne!(first.class_label(), second.class_label());
    }

    /// VTI-EVT-213 across periods: credentials of two periods give the same tag at one event.
    #[test]
    fn vti_evt_213_one_tag_at_an_event_across_periods() {
        let mut rng = StdRng::seed_from_u64(22);
        let issuer = ClassIssuer::derive(COMMUNITY, &[9; 32]).unwrap();
        let nov = member_class("2026-11");
        let dec_ = member_class("2026-12");
        let vk = keys(&issuer, &[&nov, &dec_]);
        let alice = MemberEngine::from_seed(COMMUNITY, &[1; 32]).unwrap();
        let cred_nov = enrol(&issuer, &alice, &vk, &nov, &mut rng);
        let cred_dec = enrol(&issuer, &alice, &vk, &dec_, &mut rng);
        let ev = issuer.event_identity("evt_one").unwrap();
        let a = alice
            .attest(
                &vk,
                &nov,
                &cred_nov,
                &binding("evt_one", &ev, "d1"),
                &mut rng,
            )
            .unwrap();
        let b = alice
            .attest(
                &vk,
                &dec_,
                &cred_dec,
                &binding("evt_one", &ev, "d2"),
                &mut rng,
            )
            .unwrap();
        issuer
            .verify(
                &binding("evt_one", &ev, "d1"),
                &a,
                std::slice::from_ref(&nov),
            )
            .unwrap();
        issuer
            .verify(
                &binding("evt_one", &ev, "d2"),
                &b,
                std::slice::from_ref(&dec_),
            )
            .unwrap();
        assert_eq!(a.tag, b.tag, "one tag at one event across periods");
    }

    /// VTI-EVT-214: an attestation verifies only under the binding it was made for.
    #[test]
    fn vti_evt_214_attestation_is_bound_to_its_document() {
        let mut rng = StdRng::seed_from_u64(8);
        let issuer = ClassIssuer::derive(COMMUNITY, &[9; 32]).unwrap();
        let label = member_class("2026-11");
        let live = vec![label.clone()];
        let (alice, vk, cred) = enrolled(&issuer, 1, &label, &mut rng);
        let ev = issuer.event_identity("evt_one").unwrap();
        let made = binding("evt_one", &ev, "d1");
        let att = alice.attest(&vk, &label, &cred, &made, &mut rng).unwrap();
        let other_event = issuer.event_identity("evt_two").unwrap();
        let tamper: Vec<Box<dyn Fn(&mut Binding)>> = vec![
            Box::new(|b| b.document_id = "other".into()),
            Box::new(|b| b.signer = "did:key:z6MkOther".into()),
            Box::new(|b| {
                b.operation = "https://trusttasks.org/spec/vtc/events/anonymous/withdraw/0.1".into()
            }),
            Box::new(|b| b.event_id = "evt_two".into()),
            Box::new(|b| b.challenge = Some("abc".into())),
            Box::new(|b| b.event_identity = "zBad".into()),
            Box::new(move |b| b.event_identity = other_event.clone()),
        ];
        for t in tamper {
            let mut b = made.clone();
            t(&mut b);
            assert!(matches!(
                issuer.verify(&b, &att, &live),
                Err(AttestationError::Invalid(_))
            ));
        }
        issuer.verify(&made, &att, &live).unwrap();
    }

    /// VTI-EVT-213: the class must be live for the event, the attestation made under it, the
    /// tag the attestation's, and the key the community's own.
    #[test]
    fn vti_evt_213_class_tag_and_key_are_checked() {
        let mut rng = StdRng::seed_from_u64(9);
        let issuer = ClassIssuer::derive(COMMUNITY, &[9; 32]).unwrap();
        let member = member_class("2026-11");
        let group = group_class("grp_abcd", "2026-11");
        let (alice, vk, cred) = enrolled(&issuer, 1, &member, &mut rng);
        let ev = issuer.event_identity("evt_one").unwrap();
        let b = binding("evt_one", &ev, "d1");
        let att = alice.attest(&vk, &member, &cred, &b, &mut rng).unwrap();

        assert!(matches!(
            issuer.verify(&b, &att, std::slice::from_ref(&group)),
            Err(AttestationError::ClassNotLive(_))
        ));
        // Claiming another live class than the one it was made under.
        let mut relabelled = att.clone();
        relabelled.class_label = group.clone();
        assert!(matches!(
            issuer.verify(&b, &relabelled, &[member.clone(), group.clone()]),
            Err(AttestationError::Invalid(_))
        ));
        // Claiming another member's tag.
        let (bob, _, cred_b) = enrolled(&issuer, 2, &member, &mut rng);
        let other = bob.attest(&vk, &member, &cred_b, &b, &mut rng).unwrap();
        let mut swapped = att.clone();
        swapped.tag = other.tag;
        assert!(
            issuer
                .verify(&b, &swapped, std::slice::from_ref(&member))
                .is_err()
        );
        // Another community's key.
        let stranger = ClassIssuer::derive(COMMUNITY, &[8; 32]).unwrap();
        assert!(
            stranger
                .verify(&b, &att, std::slice::from_ref(&member))
                .is_err()
        );
        // Another suite.
        let mut suite = att.clone();
        suite.suite = "other".into();
        assert!(
            issuer
                .verify(&b, &suite, std::slice::from_ref(&member))
                .is_err()
        );
        // A credential of one class does not attest under another class's key.
        let vk_both = keys(&issuer, &[&member, &group]);
        assert!(alice.attest(&vk_both, &group, &cred, &b, &mut rng).is_err());
    }

    /// VTI-EVT-212: the events key is not the vetting key — the deployments differ, and one
    /// seed gives unrelated identifiers in the two schemes.
    #[test]
    fn vti_evt_212_events_scheme_is_not_hidden_vettings() {
        assert_ne!(
            deployment_label(COMMUNITY),
            crate::scheme::deployment_label(COMMUNITY)
        );
        assert_ne!(
            open_for(COMMUNITY).unwrap().parameters_digest(),
            crate::scheme::pcreds(COMMUNITY)
                .unwrap()
                .parameters_digest()
        );
        let seed = [3u8; 32];
        let ev = MemberEngine::from_seed(COMMUNITY, &seed).unwrap();
        let vet = crate::scheme::pcreds(COMMUNITY).unwrap();
        let helper = vet.helper_keygen(class_policy(), &mut StdRng::seed_from_u64(1));
        let vet_usk = crate::scheme::member_key_from_seed(COMMUNITY, &seed).unwrap();
        let vet_id = crate::scheme::member_id(&vet, helper.key(), &vet_usk).unwrap();
        assert_ne!(ev.identity().unwrap(), point_text(&vet_id).unwrap());
        assert_ne!(
            ev.usk, vet_usk,
            "the events key is framed under its own info"
        );
        // A vetting helper key, checked under the vetting deployment, is refused by the events
        // deployment (the parameter digests differ).
        let events = open_for(COMMUNITY).unwrap();
        assert!(events.user(helper.key(), ev.usk).is_err());
    }

    /// The tag points are outputs of their own oracles, never a class key's identifier point
    /// `x_0 = H_id(⟨hvk⟩)` (`/PCREDS-HID`) — `R_att` is sound only off `x_0` — and a point equal
    /// to `x_0` is refused all the same.
    #[test]
    fn tag_points_are_not_identifier_points() {
        assert_ne!(MEMBER_POINT_DOMAIN, EVENT_POINT_DOMAIN);
        for d in [MEMBER_POINT_DOMAIN, EVENT_POINT_DOMAIN] {
            assert_ne!(d, b"/PCREDS-HID");
            assert_ne!(d, b"/PCREDS-HREQ");
        }
        let issuer = ClassIssuer::derive(COMMUNITY, &[9; 32]).unwrap();
        let open = open_for(COMMUNITY).unwrap();
        let x_member = member_point(&open, COMMUNITY).unwrap();
        let labels = [
            member_class("2026-11"),
            member_class("2026-12"),
            group_class("grp_abcd", "2026-11"),
            feedback_class("fbk_BuildNightDec10Form01"),
        ];
        let events: Vec<Point> = ["evt_one", "evt_two", "fbk_BuildNightDec10Form01"]
            .iter()
            .map(|e| event_point(&open, COMMUNITY, &issuer.event_identity(e).unwrap()).unwrap())
            .collect();
        for label in &labels {
            let hk = open.helper_key(&issuer.hvk(label)).unwrap();
            assert_ne!(hk.identifier_point(), &x_member, "{label}");
            for x in &events {
                assert_ne!(hk.identifier_point(), x, "{label}");
            }
            // The guard refuses x_0 itself.
            assert!(off_identifier_point(&hk, hk.identifier_point()).is_err());
        }
        assert!(!events.contains(&x_member));
    }

    /// The linking proof: class issuance is refused for a request made with another key, under
    /// another member's identifier, for another class, replayed from another context, or with a
    /// tampered proof.
    #[test]
    fn the_linking_proof_ties_a_class_to_the_bound_member() {
        let mut rng = StdRng::seed_from_u64(23);
        let issuer = ClassIssuer::derive(COMMUNITY, &[9; 32]).unwrap();
        let label = member_class("2026-11");
        let group = group_class("grp_abcd", "2026-11");
        let vk = keys(&issuer, &[&label, &group]);
        let alice = MemberEngine::from_seed(COMMUNITY, &[1; 32]).unwrap();
        let mallory = MemberEngine::from_seed(COMMUNITY, &[5; 32]).unwrap();
        let alice_id = alice.identity().unwrap();
        let (req, _) = alice.enrol_request(&vk, &label, &mut rng).unwrap();
        issuer.issue(&label, &alice_id, &req, &mut rng).unwrap();

        // A different usk: mallory's request presented under alice's bound identifier.
        let (req_m, _) = mallory.enrol_request(&vk, &label, &mut rng).unwrap();
        assert!(issuer.issue(&label, &alice_id, &req_m, &mut rng).is_err());

        // A wrong member: alice's request presented under mallory's bound identifier.
        assert!(
            issuer
                .issue(&label, &mallory.identity().unwrap(), &req, &mut rng)
                .is_err()
        );

        // A wrong class: alice's request for one class presented for another.
        assert!(issuer.issue(&group, &alice_id, &req, &mut rng).is_err());

        // A replayed context: a request made at another community (another deployment and key).
        let other = ClassIssuer::derive("did:example:other", &[9; 32]).unwrap();
        let other_alice = MemberEngine::from_seed("did:example:other", &[1; 32]).unwrap();
        let other_vk = keys(&other, &[&label]);
        let (req_o, _) = other_alice
            .enrol_request(&other_vk, &label, &mut rng)
            .unwrap();
        assert!(issuer.issue(&label, &alice_id, &req_o, &mut rng).is_err());
        assert!(
            issuer
                .issue(&label, &other_alice.identity().unwrap(), &req_o, &mut rng)
                .is_err()
        );

        // A linking proof lifted onto another request: alice's credential request for one
        // class with the proof of her request for another class.
        let (req_g, _) = alice.enrol_request(&vk, &group, &mut rng).unwrap();
        let (r_label, _): (CredentialRequest<Bk>, LinkProof) = dec(&req).unwrap();
        let (_, link_g): (CredentialRequest<Bk>, LinkProof) = dec(&req_g).unwrap();
        let spliced = enc(&(r_label.clone(), link_g)).unwrap();
        assert!(issuer.issue(&label, &alice_id, &spliced, &mut rng).is_err());

        // A tampered proof: one response changed.
        let (_, link) = (r_label.clone(), {
            let (_, l): (CredentialRequest<Bk>, LinkProof) = dec(&req).unwrap();
            l
        });
        let mut narg = link.to_narg();
        let last = narg.len() - 1;
        narg[last] ^= 1;
        // The low bit of the last (big-endian) response byte: still a canonical scalar.
        let bad = LinkProof::from_narg(&narg, 1).expect("a canonical response");
        let tampered = enc(&(r_label.clone(), bad)).unwrap();
        assert!(
            issuer
                .issue(&label, &alice_id, &tampered, &mut rng)
                .is_err()
        );
        let mut narg = link.to_narg();
        narg[0] ^= 1;
        if let Ok(bad) = LinkProof::from_narg(&narg, 1) {
            let tampered = enc(&(r_label, bad)).unwrap();
            assert!(
                issuer
                    .issue(&label, &alice_id, &tampered, &mut rng)
                    .is_err()
            );
        }

        // The honest request still issues.
        issuer.issue(&label, &alice_id, &req, &mut rng).unwrap();
    }

    /// VTI-EVT-295: an `anonymous` form has its own class and identity; an answer's attestation
    /// to it verifies only under the form's class, and its tag is unrelated to the respondent's
    /// tag at the event the form follows.
    #[test]
    fn vti_evt_295_a_form_has_its_own_class_and_identity() {
        let mut rng = StdRng::seed_from_u64(11);
        let issuer = ClassIssuer::derive(COMMUNITY, &[9; 32]).unwrap();
        let form = "fbk_BuildNightDec10Form01";
        let label = feedback_class(form);
        assert!(is_feedback_class(&label));
        assert!(!is_feedback_class("feedback/fbk_short"));
        assert!(!is_feedback_class("feedback/evt_BuildNightDec10Form01"));
        assert_eq!(ClassLabel::parse(&label), None, "no period: not a class");
        let (alice, vk, cred) = enrolled(&issuer, 1, &label, &mut rng);
        let form_id = issuer.form_identity(form).unwrap();
        let event_id = issuer.event_identity("evt_BuildNightDec10").unwrap();
        assert_ne!(form_id, event_id);
        let b = Binding {
            community: COMMUNITY.into(),
            event_identity: form_id,
            event_id: form.into(),
            operation: "https://trusttasks.org/spec/vtc/events/feedback/anonymous/answer/0.1"
                .into(),
            document_id: "d1".into(),
            signer: "did:key:z6MkOneTime".into(),
            challenge: None,
        };
        let att = alice.attest(&vk, &label, &cred, &b, &mut rng).unwrap();
        issuer
            .verify(&b, &att, std::slice::from_ref(&label))
            .unwrap();
        // A member class is not this form's.
        assert!(matches!(
            issuer.verify(&b, &att, &[member_class("2026-12")]),
            Err(AttestationError::ClassNotLive(_))
        ));
        // The answer's tag is unrelated to the respondent's tag at the event the form follows.
        let at_event = alice
            .attest(
                &vk,
                &label,
                &cred,
                &binding("evt_BuildNightDec10", &event_id, "d2"),
                &mut rng,
            )
            .unwrap();
        assert_ne!(att.tag, at_event.tag);
        // Another form's class does not issue under this one's label.
        assert!(
            issuer
                .issue("feedback/evt_x", "z1", "z1", &mut rng)
                .is_err()
        );
    }

    /// The pre-credential unblinds only for the member who asked.
    #[test]
    fn an_answer_for_another_member_does_not_unblind() {
        let mut rng = StdRng::seed_from_u64(10);
        let issuer = ClassIssuer::derive(COMMUNITY, &[9; 32]).unwrap();
        let label = member_class("2026-11");
        let vk = keys(&issuer, &[&label]);
        let alice = MemberEngine::from_seed(COMMUNITY, &[1; 32]).unwrap();
        let bob = MemberEngine::from_seed(COMMUNITY, &[2; 32]).unwrap();
        let (req_a, blind_a) = alice.enrol_request(&vk, &label, &mut rng).unwrap();
        let (_req_b, blind_b) = bob.enrol_request(&vk, &label, &mut rng).unwrap();
        // A request presented under someone else's identifier is refused.
        assert!(
            issuer
                .issue(&label, &bob.identity().unwrap(), &req_a, &mut rng)
                .is_err()
        );
        let pre = issuer
            .issue(&label, &alice.identity().unwrap(), &req_a, &mut rng)
            .unwrap();
        assert!(bob.accept(&vk, &label, &pre, blind_b).is_err());
        alice.accept(&vk, &label, &pre, blind_a).unwrap();
    }

    /// The blinding state survives storage, as the member's agent keeps it between messages.
    #[test]
    fn a_stored_blinding_still_unblinds() {
        let mut rng = StdRng::seed_from_u64(12);
        let issuer = ClassIssuer::derive(COMMUNITY, &[9; 32]).unwrap();
        let label = member_class("2026-11");
        let vk = keys(&issuer, &[&label]);
        let alice = MemberEngine::from_seed(COMMUNITY, &[1; 32]).unwrap();
        let (req, blinding) = alice.enrol_request(&vk, &label, &mut rng).unwrap();
        let stored = blinding.to_bytes().unwrap();
        drop(blinding);
        let pre = issuer
            .issue(&label, &alice.identity().unwrap(), &req, &mut rng)
            .unwrap();
        let back = ClassBlinding::from_bytes(&stored).unwrap();
        alice.accept(&vk, &label, &pre, back).unwrap();
    }
}
