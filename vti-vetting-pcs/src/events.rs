//! Anonymous event registration on the PCS (VTI-EVT-210 – 218, 230): class credentials, an
//! event's identity, and the one attestation a registration carries.
//!
//! **This is new protocol code and it is unaudited.** It composes the audited primitives of
//! `predicate-credential-system` — blind root issuance (`root_request` / `issue_root` /
//! `unblind`), re-randomised attestations under an application context (`attest_in_context` /
//! `check_attestation_in_context`) and the key-insulated tag — exactly as hidden vetting does,
//! but the composition (which predicate a class is, what an attestation is bound to, what the
//! community checks before it keeps a registration) is ours and has not been reviewed by a
//! cryptographer. A community runs it only behind `[events] anonymous`, off by default.
//!
//! # What is shown, and to whom
//!
//! - A **class** is a root predicate whose label every holder shares — `member/<period>` for
//!   the membership, `group/<groupId>/<period>` for a group (VTI-EVT-212). Never one per member:
//!   a label that named a member would name the registrant.
//! - The community issues a class credential **blind**: it sees the member's PCS identifier and
//!   a commitment, never the credential it signed, so it cannot recognise the credential later.
//! - An **event's identity** is a PCS identifier made for that event alone (VTI-EVT-213). A
//!   member's attestation *to* it carries a tag `Tag(usk, H₀(id))` — the same for one member at
//!   one event whatever they do, unrelated between events. The tag is the registration's only
//!   identifier.
//! - An attestation is **bound** to the operation that carries it — community, event identity,
//!   event, the Trust Task type, the carrying document's `id` and its signer (and at the door,
//!   the challenge) — so a captured attestation cannot be replayed into another operation
//!   (VTI-EVT-214). The community additionally refuses one it has seen before; that record is
//!   the caller's, not this module's.
//!
//! # Separate from hidden vetting
//!
//! The scheme instance has its own deployment label (`<community>#events-pcs`) and the
//! community's key its own derivation info, so nothing issued here verifies as a vetting
//! credential or the other way round. A member's agent derives this key for events alone
//! (VTI-EVT-212); see `vta-service`'s `operations::pcs_member`.

use std::sync::Mutex;

use predicate_credential_system::pcs::{
    Credential, HelperSecretKey, IssuanceState, Predicate, PredicateCredentialSystem, RootRequest,
    SetupParams, UserSecretKey,
};
use rand::{CryptoRng, RngCore, SeedableRng};
use rand_chacha::ChaCha20Rng;
use serde::Serialize;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{
    ProtoError,
    scheme::{Base, E, Hvk, Id, Open, dec, enc, key_text, point_from_text, point_text},
};

/// The suite an event attestation is made under: the same primitives as hidden vetting.
pub const SUITE: &str = crate::wire::SUITE;

/// Domain separator for [`ClassIssuer::derive`]. A change here is a key rotation for every
/// community, so it is versioned.
pub const KEY_DERIVATION_INFO: &[u8] = b"vtc-events-pcs-keys/v1\0";

/// Domain separator for an event's identity ([`ClassIssuer::event_identity`]).
pub const IDENTITY_DERIVATION_INFO: &[u8] = b"vtc-events-pcs-identity/v1\0";

/// Domain separator of a member's events key ([`MemberEngine::from_seed`]).
pub const MEMBER_KEY_INFO: &[u8] = b"vtc-events-pcs-member/v1\0";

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

fn class_predicate(label: &str) -> Predicate {
    Predicate::root(label.as_bytes().to_vec())
}

fn open_for(community: &str) -> Result<Open, ProtoError> {
    Ok(Open::setup(SetupParams::new(deployment_label(community)))?)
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

/// The community's class key: it issues class credentials blind and verifies attestations.
///
/// It counts nothing and remembers nothing: who holds which class, whether a member already
/// has a credential for a period, which identifier a member is bound to and which
/// attestations were carried before are facts for the community's store, checked durably
/// before [`Self::issue`] and after [`Self::verify`].
pub struct ClassIssuer {
    community: String,
    open: Open,
    hvk: Hvk,
    hsk: HelperSecretKey<Base>,
    identity_seed: [u8; 32],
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
    /// The community's class key from a 32-byte secret, deterministically: a restart finds the
    /// same key. The community is framed into the seed, so two communities served from one
    /// secret have unrelated keys.
    ///
    /// # Errors
    /// [`ProtoError::Pcs`] if the scheme cannot be set up for `community`.
    pub fn derive(community: &str, secret: &[u8; 32]) -> Result<Self, ProtoError> {
        let open = open_for(community)?;
        let mut rng = ChaCha20Rng::from_seed(framed_seed(KEY_DERIVATION_INFO, community, secret));
        let (hvk, hsk) = open.helper_keygen(&mut rng);
        Ok(Self {
            community: community.to_string(),
            open,
            hvk,
            hsk,
            identity_seed: framed_seed(IDENTITY_DERIVATION_INFO, community, secret),
            lock: Mutex::new(()),
        })
    }

    #[must_use]
    pub fn community(&self) -> &str {
        &self.community
    }

    /// The verification key a member's agent unblinds and attests under, multibase — what
    /// `vtc/events/classes/show` answers as `verificationKey`.
    ///
    /// # Errors
    /// [`ProtoError::Pcs`] if the key cannot be encoded.
    pub fn verification_key(&self) -> Result<String, ProtoError> {
        key_text(&self.hvk)
    }

    /// The identity of event `event_id` (VTI-EVT-213): a PCS identifier made for that event
    /// alone, a function of the community's secret and the event. The secret half is dropped
    /// at once; nothing is ever attested *by* an event, only *to* it.
    ///
    /// # Errors
    /// [`ProtoError::Pcs`] if the identifier cannot be generated or encoded.
    pub fn event_identity(&self, event_id: &str) -> Result<String, ProtoError> {
        let mut h = Sha256::new();
        h.update(self.identity_seed);
        h.update(event_id.as_bytes());
        let seed: [u8; 32] = h.finalize().into();
        let (id, _usk) = self.open.user_keygen(&mut ChaCha20Rng::from_seed(seed))?;
        point_text(&id)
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

    /// Blind-sign one class credential for the member whose PCS identifier is `member_id`.
    ///
    /// **It checks nothing about the member** — that they are an active member of the class
    /// now, that the period is current, that they hold no credential for this class and period,
    /// that `member_id` is the identifier they are bound to. The caller checks all of that,
    /// durably, first.
    ///
    /// # Errors
    /// [`ProtoError::Pcs`] / [`ProtoError::Serialization`] if the label is not a class label,
    /// the identifier or request cannot be decoded, or the request does not verify for that
    /// identifier.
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
        let id: Id = point_from_text(member_id)?;
        let request: RootRequest<E, Base> = dec(request)?;
        let _guard = self.lock.lock().expect("class signing lock");
        let pre = self.open.issue_root(
            &self.hvk,
            &self.hsk,
            &class_predicate(label),
            &id,
            &request,
            rng,
        )?;
        enc(&pre)
    }

    /// Check one attestation (VTI-EVT-213 – 215): made under `class_label`, which must be one of
    /// `live` (the event's live classes); carrying `tag`; to the event's identity; under the
    /// community's own key; bound to `binding`.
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
        if binding.community != self.community {
            return Err(invalid("the binding names another community"));
        }
        let parsed: predicate_credential_system::pcs::Attestation<E, Base> =
            dec(&att.attestation).map_err(|_| invalid("the attestation cannot be read"))?;
        let tag: Id = point_from_text(&att.tag).map_err(|_| invalid("the tag cannot be read"))?;
        if parsed.tag != tag {
            return Err(invalid("the tag is not the attestation's"));
        }
        let phi = self
            .open
            .enc_pred(&class_predicate(&att.class_label))
            .map_err(|_| invalid("the class cannot be encoded"))?;
        if parsed.phi != phi {
            return Err(invalid("the attestation was not made under its class"));
        }
        let id: Id = point_from_text(&binding.event_identity)
            .map_err(|_| invalid("the event identity cannot be read"))?;
        let app = binding
            .context_bytes()
            .map_err(|_| invalid("the binding cannot be encoded"))?;
        self.open
            .check_attestation_in_context(&self.hvk, &id, &parsed, &app)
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
pub type ClassBlinding = IssuanceState<E, Base>;

/// A member's events engine: the key, rebuilt from a seed on every use, and the scheme
/// instance. Holds no credential; a caller passes the one it keeps.
pub struct MemberEngine {
    open: Open,
    usk: UserSecretKey<E>,
    id: Id,
}

impl MemberEngine {
    /// The member's events key for `community`, from `seed`: the same seed gives the same key,
    /// so the key itself is never stored.
    ///
    /// # Errors
    /// [`ProtoError::Pcs`] if the scheme cannot be set up or the key generated.
    pub fn from_seed(community: &str, seed: &[u8; 32]) -> Result<Self, ProtoError> {
        let open = open_for(community)?;
        // Framed under this purpose's own info, so a seed handed to hidden vetting's engines
        // by mistake still gives an unrelated key (VTI-EVT-212).
        let seed = Zeroizing::new(framed_seed(MEMBER_KEY_INFO, community, seed));
        let (id, usk) = open.user_keygen(&mut crate::scheme::seeded_rng(&seed))?;
        Ok(Self { open, usk, id })
    }

    /// The member's PCS identifier, multibase — what `vtc/events/classes/enrol` carries as
    /// `pcsIdentity`.
    ///
    /// # Errors
    /// [`ProtoError::Pcs`] if it cannot be encoded.
    pub fn identity(&self) -> Result<String, ProtoError> {
        point_text(&self.id)
    }

    /// A blinded request for `label`, and the blinding state that unblinds the answer.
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
        let hvk: Hvk = dec(verification_key)?;
        let (request, state) =
            self.open
                .root_request(&hvk, &class_predicate(label), &self.id, &self.usk, rng)?;
        Ok((enc(&request)?, state))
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
        blinding: &ClassBlinding,
    ) -> Result<String, ProtoError> {
        let hvk: Hvk = dec(verification_key)?;
        let pre = dec(pre_credential)?;
        let cred = self
            .open
            .unblind(&hvk, &self.usk, &class_predicate(label), &pre, blinding)?;
        enc(&cred)
    }

    /// Attest to an event under a held class credential, bound to `binding`. A fresh
    /// re-randomisation every time; the tag is the same for this member at this event.
    ///
    /// # Errors
    /// [`ProtoError`] if the credential, key or identity cannot be read or the attestation made.
    pub fn attest<R: RngCore + CryptoRng>(
        &self,
        verification_key: &str,
        label: &str,
        credential: &str,
        binding: &Binding,
        rng: &mut R,
    ) -> Result<EventAttestation, ProtoError> {
        let hvk: Hvk = dec(verification_key)?;
        let cred: Credential<E, Base> = dec(credential)?;
        let id: Id = point_from_text(&binding.event_identity)?;
        let att = self.open.attest_in_context(
            &hvk,
            &self.usk,
            &class_predicate(label),
            &cred,
            &id,
            &binding.context_bytes()?,
            rng,
        )?;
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

    fn enrolled(
        issuer: &ClassIssuer,
        seed: u8,
        label: &str,
        rng: &mut StdRng,
    ) -> (MemberEngine, String) {
        let member = MemberEngine::from_seed(COMMUNITY, &[seed; 32]).unwrap();
        let vk = issuer.verification_key().unwrap();
        let (req, blinding) = member.enrol_request(&vk, label, rng).unwrap();
        let pre = issuer
            .issue(label, &member.identity().unwrap(), &req, rng)
            .unwrap();
        let cred = member.accept(&vk, label, &pre, &blinding).unwrap();
        (member, cred)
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

    /// VTI-EVT-212, 213: blind issuance, an attestation that verifies, one tag per member per
    /// event, unrelated tags between events and between members.
    #[test]
    fn vti_evt_213_tag_is_stable_per_event_and_unlinkable_between_events() {
        let mut rng = StdRng::seed_from_u64(7);
        let issuer = ClassIssuer::derive(COMMUNITY, &[9; 32]).unwrap();
        let vk = issuer.verification_key().unwrap();
        let label = member_class("2026-11");
        let live = vec![label.clone()];
        let (alice, cred_a) = enrolled(&issuer, 1, &label, &mut rng);
        let (bob, cred_b) = enrolled(&issuer, 2, &label, &mut rng);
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
    }

    /// VTI-EVT-214: an attestation verifies only under the binding it was made for.
    #[test]
    fn vti_evt_214_attestation_is_bound_to_its_document() {
        let mut rng = StdRng::seed_from_u64(8);
        let issuer = ClassIssuer::derive(COMMUNITY, &[9; 32]).unwrap();
        let vk = issuer.verification_key().unwrap();
        let label = member_class("2026-11");
        let live = vec![label.clone()];
        let (alice, cred) = enrolled(&issuer, 1, &label, &mut rng);
        let ev = issuer.event_identity("evt_one").unwrap();
        let made = binding("evt_one", &ev, "d1");
        let att = alice.attest(&vk, &label, &cred, &made, &mut rng).unwrap();
        let tamper: [fn(&mut Binding); 6] = [
            |b| b.document_id = "other".into(),
            |b| b.signer = "did:key:z6MkOther".into(),
            |b| {
                b.operation = "https://trusttasks.org/spec/vtc/events/anonymous/withdraw/0.1".into()
            },
            |b| b.event_id = "evt_two".into(),
            |b| b.challenge = Some("abc".into()),
            |b| b.event_identity = "zBad".into(),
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
        let vk = issuer.verification_key().unwrap();
        let member = member_class("2026-11");
        let group = group_class("grp_abcd", "2026-11");
        let (alice, cred) = enrolled(&issuer, 1, &member, &mut rng);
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
        let (bob, cred_b) = enrolled(&issuer, 2, &member, &mut rng);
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
    }

    /// VTI-EVT-212: the events key is not the vetting key — a credential of one is refused by
    /// the other's scheme, and the two deployments differ.
    #[test]
    fn vti_evt_212_events_scheme_is_not_hidden_vettings() {
        assert_ne!(
            deployment_label(COMMUNITY),
            crate::scheme::deployment_label(COMMUNITY)
        );
        let seed = [3u8; 32];
        let ev = MemberEngine::from_seed(COMMUNITY, &seed).unwrap();
        let (vet_id, _) = crate::scheme::member_key_from_seed(COMMUNITY, &seed).unwrap();
        assert_ne!(ev.identity().unwrap(), point_text(&vet_id).unwrap());
    }

    /// VTI-EVT-295: an `anonymous` form has its own class and identity; an answer's attestation
    /// to it verifies only under the form's class, and its tag is unrelated to the respondent's
    /// tag at the event the form follows.
    #[test]
    fn vti_evt_295_a_form_has_its_own_class_and_identity() {
        let mut rng = StdRng::seed_from_u64(11);
        let issuer = ClassIssuer::derive(COMMUNITY, &[9; 32]).unwrap();
        let vk = issuer.verification_key().unwrap();
        let form = "fbk_BuildNightDec10Form01";
        let label = feedback_class(form);
        assert!(is_feedback_class(&label));
        assert!(!is_feedback_class("feedback/fbk_short"));
        assert!(!is_feedback_class("feedback/evt_BuildNightDec10Form01"));
        assert_eq!(ClassLabel::parse(&label), None, "no period: not a class");
        let (alice, cred) = enrolled(&issuer, 1, &label, &mut rng);
        let form_id = issuer.form_identity(form).unwrap();
        assert_ne!(
            form_id,
            issuer.event_identity("evt_BuildNightDec10").unwrap()
        );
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
        let vk = issuer.verification_key().unwrap();
        let label = member_class("2026-11");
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
        assert!(bob.accept(&vk, &label, &pre, &blind_b).is_err());
        alice.accept(&vk, &label, &pre, &blind_a).unwrap();
    }
}
