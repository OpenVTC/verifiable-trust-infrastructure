//! Which signing door may sign which document type: one classification, read
//! by every door (VTI-KEY-089, `vault/sign-trust-task/0.4` item 7a).
//!
//! A key the VTA holds can be asked to sign a caller's JSON document through
//! `vault/sign-trust-task`, `keys/sign-document` and
//! `keys/derive-and-sign-document`. Some document types carry a person's
//! decision — an approver's consent, a step-up approval, a wallet sign-in — and
//! a receiver cannot tell one signed by a general signing door from one the
//! person made. So each type a member's key may be asked to sign is classified
//! **once**, here, and every door reads this table rather than keeping a list
//! of its own:
//!
//! - [`SigningClass::Free`]: any holder of the signing capability over the key
//!   may sign it.
//! - [`SigningClass::UserVerified`]: signed only through
//!   `vault/sign-trust-task`, on item 7a user verification
//!   ([`crate::operations::vault::user_verification`]).
//! - [`SigningClass::MemberOnly`]: never signed by `keys/sign-*` or
//!   `keys/derive-and-sign-document`, and in `vault/sign-trust-task` only under the
//!   row's [`MemberGate`]: [`MemberGate::WalletSignIn`] is the wallet sign-in
//!   gate ([`crate::operations::vault::oob_sign_in`]: an enrolled device, the
//!   entry's own principal and target, the device's UV decision for a grant or
//!   a key authorization); [`MemberGate::OwnDevice`] has no path through this
//!   VTA at all — the member signs it with a key on their own device.
//!
//! # Every door reads it
//!
//! - `keys/sign-document`, `keys/derive-and-sign-document`:
//!   [`general_signer_refusal`].
//! - `vault/sign-trust-task`: [`vault_gate`], in the signer itself
//!   (`operations::vault::sign_trust_task::sign_envelope_with_uv`), so no
//!   caller of it signs around the rule, and item 7a's coverage
//!   (`user_verification::declining_value`).
//!
//! - `rooms/keys/act` and `rooms/keys/seal`, which sign a caller's room
//!   request or record body as a held persona: [`general_signer_refusal`]
//!   (`operations::room_act::sign_as`, `trust_tasks::room_act::sign_body`).
//!
//! `Free` says any holder of the capability may have one signed; **as whom** is
//! a second question. A document addressed to this VTA acts here as its signer,
//! so every door also asks [`standing_documents`](super::standing_documents),
//! which reads [`acts_here`]: a task acts with its signer's standing unless
//! [`COUNTERPARTY_TASKS`] says why it does not, and the census
//! `every_served_task_is_placed` holds each served task to one or the other.
//!
//! `operations::signing_door_census` pins every function that makes a
//! signature with a held key, here and in `vta-mcp`, to a door that consults
//! this table or to a reason it is not one.
//!
//! # Matching
//!
//! By **slug**, in every version, with or without a `#request` / `#response`
//! fragment, so a new version of a gated task is gated the day it is pinned. A
//! gated slug is refused under **any** authority (a private registry's reuse of
//! the slug included), so no spelling of one reaches a general signer.
//!
//! # Refuse what is unclassified
//!
//! Both [`general_signer_refusal`] and [`vault_gate`], besides every gated
//! slug, refuse a
//! document whose `type` is on the `https://trusttasks.org` registry but is not
//! classified: a slug this build does not pin (`vti_specs::schema_index`), a
//! framework specification, or a `type` that names the registry and does not
//! parse. **A pinned slug the table does not name is `Free`**: that default is
//! safe only because the two censuses below make someone decide each newly
//! pinned type. A document that is not a Trust Task at all (a
//! credential, whose `type` is an array; a document of a private registry) is
//! outside this classification and is not refused here.
//!
//! # The censuses
//!
//! **Every newly pinned type is decided.** `operations::signing_decision_census`
//! fails on a pinned type, by slug and version, that is not gated here, not
//! called ordinary with a reason in `signing_decisions.txt`, and not in that
//! file's frozen baseline of types pinned before the check. A `Free` row here
//! does not cover a new version there: its payload may have become an approval.
//!
//! **Every approval-shaped slug has a row.**
//! `every_approval_shaped_pinned_type_is_classified` (below) walks every pinned
//! Type URI, the baseline included, and fails, listing them, on any slug that
//! is **approval-shaped** and not named in [`REGISTRY`]: a slug whose last
//! segment is an approval verb ([`APPROVAL_VERBS`]), or starts or ends with one
//! (`enrol-accept`, `cast-encrypted`), or whose payload schema has a top-level
//! `decision` or `evidence` member, or which `vta_sdk`'s proof-purpose rule
//! treats as an approval document. An ordinary line does not satisfy it, so a
//! type that looks like an approval is freed only by a row in this file.

use serde_json::Value;
use trust_tasks_rs::TypeUri;

/// Which signing door may sign a document type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SigningClass {
    /// Any holder of the signing capability over the key may sign it.
    Free,
    /// Only through `vault/sign-trust-task`, on item 7a user verification.
    /// `declining` is the `payload.decision` value that declines, which item
    /// 7a signs without user verification.
    UserVerified { declining: &'static str },
    /// Never by a general signing door; in the vault only under `gate`.
    /// `declining` is `Some` when item 7a also covers the type inside the
    /// vault (`auth/oob/grant`), with its declining `decision` value.
    MemberOnly {
        declining: Option<&'static str>,
        gate: MemberGate,
    },
}

/// What "member only" means for a `MemberOnly` row inside
/// `vault/sign-trust-task`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum MemberGate {
    /// The wallet sign-in gate (`oob_sign_in::authorize`, run by the handler
    /// before the signer): an enrolled device, the entry's own principal and
    /// target, and for a grant or a key authorization the device's UV
    /// decision and a never-reused id. Only for a registry Type URI.
    WalletSignIn,
    /// No path through this VTA: the member signs it with a key on their own
    /// device (a step-up approver's `did:key`, a Management Client, a second
    /// administrator). The vault refuses it.
    OwnDevice,
}

impl SigningClass {
    /// Whether a general signing door (`keys/sign-document`,
    /// `keys/derive-and-sign-document`) must refuse the type.
    #[must_use]
    pub fn refused_by_general_signers(self) -> bool {
        !matches!(self, SigningClass::Free)
    }

    /// The declining `decision` value when item 7a covers the type.
    #[must_use]
    pub fn item_7a_declining(self) -> Option<&'static str> {
        match self {
            SigningClass::Free => None,
            SigningClass::UserVerified { declining } => Some(declining),
            SigningClass::MemberOnly { declining, .. } => declining,
        }
    }
}

/// One row of the classification.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct Classified {
    /// The registry slug, e.g. `task-consent/decision`.
    pub slug: &'static str,
    /// Which door may sign it.
    pub class: SigningClass,
    /// Why — read by reviewers and by the census tests, not by the doors.
    #[cfg_attr(not(test), allow(dead_code))]
    pub why: &'static str,
}

const fn row(slug: &'static str, class: SigningClass, why: &'static str) -> Classified {
    Classified { slug, class, why }
}

const FREE: SigningClass = SigningClass::Free;
const SIGN_IN: SigningClass = SigningClass::MemberOnly {
    declining: None,
    gate: MemberGate::WalletSignIn,
};
const OWN_DEVICE: SigningClass = SigningClass::MemberOnly {
    declining: None,
    gate: MemberGate::OwnDevice,
};

/// A request the receiver authorizes by the signer's own standing (its ACL
/// entry, its membership, its role at the receiver); not an approver's
/// decision VTI-KEY-089 names.
const OWN_REQUEST: &str = "a request in the signer's own name, authorized by the receiver from \
                           the signer's standing; not an approval VTI-KEY-089 names";

/// Every classified slug. Exactly one row per slug (a test holds it).
pub const REGISTRY: &[Classified] = &[
    // ── UserVerified: VTI-KEY-089, vault/sign-trust-task/0.4 item 7a ────────
    row(
        "auth/step-up/approve-response",
        SigningClass::UserVerified {
            declining: "denied",
        },
        "an approver's decision on a step-up (VTI-KEY-089, item 7a)",
    ),
    row(
        "task-consent/decision",
        SigningClass::UserVerified { declining: "deny" },
        "an approver's decision on a parked task (VTI-KEY-089, item 7a)",
    ),
    // ── MemberOnly: vault/sign-trust-task only ──────────────────────────────
    row(
        "auth/oob/grant",
        SigningClass::MemberOnly {
            declining: Some("decline"),
            gate: MemberGate::WalletSignIn,
        },
        "the member's decision on a wallet sign-in; the vault's sign-in gate, and item 7a for 0.5",
    ),
    row(
        "auth/oob/identify",
        SIGN_IN,
        "proves who is signing in; the vault's sign-in gate",
    ),
    row(
        "auth/signing-key/authorize",
        SIGN_IN,
        "lets a key sign as the identity at a community; the vault's UV approval",
    ),
    row(
        "auth/step-up/approver/attest",
        OWN_DEVICE,
        "an approver's signed statement backing a step-up or a consent decision; issued by the \
         approver's own did:key on its device",
    ),
    row(
        "consent/decision",
        OWN_DEVICE,
        "an approver allows or denies an agent's access to a conversation; answered from the \
         approver's own device, no vault path",
    ),
    row(
        "confirm/response",
        OWN_DEVICE,
        "a subject's signed confirmation, an approval document to vta-sdk (retired)",
    ),
    row(
        "git-ns/right/ratify",
        OWN_DEVICE,
        "a second administrator's decision turning a break-glass record into a grant; the \
         ratifier signs with its own key",
    ),
    row(
        "hcp/entries/confirm",
        OWN_DEVICE,
        "the person's confirmation of an entry, by a Management Client key, which any DID may \
         be, a VTA-held one included",
    ),
    row(
        "hcp/grants/elect",
        OWN_DEVICE,
        "the person's election on a grant they confirmed, by a Management Client key, which any \
         DID may be, a VTA-held one included",
    ),
    row(
        "hcp/grants/vta-answer",
        OWN_DEVICE,
        "the VTA's word that the person said yes to a site's code, which starts a grant request: \
         a caller of a signing door must not be able to say it for them, and nothing here sends \
         one yet",
    ),
    // ── Free: approval-shaped by name or schema, decided free ───────────────
    row(
        "auth/oob/respond",
        FREE,
        "signed by the wallet's throwaway lock key; the grant it carries is MemberOnly",
    ),
    row("acl/grant", FREE, OWN_REQUEST),
    row(
        "credential-exchange/pending/approve",
        FREE,
        "the holder's client asks its own VTA to answer a deferred request; authorized by the \
         caller's session, not by a proof a third party relies on",
    ),
    row("external/accounts/bindings/grant", FREE, OWN_REQUEST),
    row("git-ns/right/grant", FREE, OWN_REQUEST),
    row("git-trust/grant", FREE, OWN_REQUEST),
    row(
        "hcp/entries/create",
        FREE,
        "an HCP client's write under the grant its token evidences",
    ),
    row(
        "hcp/entries/revise",
        FREE,
        "an HCP client's write under the grant its token evidences",
    ),
    row("voting/trustees/authorize", FREE, OWN_REQUEST),
    row("voting/trustees/confirm", FREE, OWN_REQUEST),
    row(
        "vta/dids/attest",
        FREE,
        "a request to the VTA, which signs the attestation itself under its own gates",
    ),
    row("vta/events/invited/respond", FREE, OWN_REQUEST),
    row("vta/events/registrations/decide", FREE, OWN_REQUEST),
    row(
        "vta/pcs/attest",
        FREE,
        "a client's request to its own VTA, which makes the attestation",
    ),
    row(
        "vta/pcs/member/attest",
        FREE,
        "a client's request to its own VTA, which makes the document",
    ),
    row("vta/pcs/tokens/accept", FREE, OWN_REQUEST),
    row("vta/pcs/voter/accept", FREE, OWN_REQUEST),
    row("vta/witness/accept", FREE, OWN_REQUEST),
    row("vtc/badges/mine/accept", FREE, OWN_REQUEST),
    row("vtc/boards/ideas/decide", FREE, OWN_REQUEST),
    row("vtc/boards/ideas/select", FREE, OWN_REQUEST),
    row("vtc/booking/pages/hosts/accept", FREE, OWN_REQUEST),
    row("vtc/events/invitations/respond", FREE, OWN_REQUEST),
    row("vtc/events/meeting/minutes/approve", FREE, OWN_REQUEST),
    row("vtc/events/registrations/decide", FREE, OWN_REQUEST),
    row("vtc/events/speakers/accept", FREE, OWN_REQUEST),
    row("vtc/groups/requests/decide", FREE, OWN_REQUEST),
    row("vtc/join-requests/decide", FREE, OWN_REQUEST),
    row("vtc/resources/bookings/decide", FREE, OWN_REQUEST),
    row("vtc/rooms/offers/accept", FREE, OWN_REQUEST),
    row("vtc/vetting/vetters/grant", FREE, OWN_REQUEST),
    row(
        "auth/step-up/approve-request",
        FREE,
        "a relying party's prompt asking for a decision; it carries none",
    ),
    row(
        "consent/approve-request",
        FREE,
        "an agent's home service's prompt asking for a decision; it carries none",
    ),
    row(
        "credential-exchange/pending/deny",
        FREE,
        "a refusal to present; it discloses and authorizes nothing",
    ),
    row(
        "vetting/decline",
        FREE,
        "a vetter declining to issue; it authorizes nothing",
    ),
    row(
        "voting/ballot/cast",
        FREE,
        "signed by a did:key made for one cast; admitted by its PCS attestation, not its signer",
    ),
    row(
        "voting/ballot/cast-encrypted",
        FREE,
        "signed by a did:key made for one cast; admitted by its PCS attestation, not its signer",
    ),
    row("vta/findtime/invited/answer", FREE, OWN_REQUEST),
    row("vta/findtime/invitee/answer", FREE, OWN_REQUEST),
    row("vta/pcs/member/enrol-accept", FREE, OWN_REQUEST),
    row("vta/pcs/root-accept", FREE, OWN_REQUEST),
    row(
        "vta/pcs/vote",
        FREE,
        "a client's request to its own VTA, which makes the ballot's attestation",
    ),
    row(
        "vta/pcs/vote-encrypted",
        FREE,
        "a client's request to its own VTA, which makes the ballot's attestation",
    ),
    row("vtc/admin/actions/acknowledge", FREE, OWN_REQUEST),
    row("vtc/badges/mine/decline", FREE, OWN_REQUEST),
    row("vtc/elections/certify", FREE, OWN_REQUEST),
    row("vtc/events/feedback/anonymous/answer", FREE, OWN_REQUEST),
    row("vtc/events/feedback/answer", FREE, OWN_REQUEST),
    row("vtc/events/polls/answer", FREE, OWN_REQUEST),
    row("vtc/events/speakers/decline", FREE, OWN_REQUEST),
    row("vtc/members/admit", FREE, OWN_REQUEST),
    row("vtn/membership/acknowledge", FREE, OWN_REQUEST),
];

/// Last slug segments that make a pinned type approval-shaped, so the census
/// requires a row for it.
#[cfg_attr(not(test), allow(dead_code))]
pub const APPROVAL_VERBS: &[&str] = &[
    "approve",
    "approve-response",
    "decision",
    "decide",
    "grant",
    "authorize",
    "attest",
    "confirm",
    "elect",
    "respond",
    "accept",
    "select",
    "identify",
    "ratify",
    "certify",
    "admit",
    "acknowledge",
    "answer",
    "deny",
    "decline",
    "vote",
    "cast",
    "endorse",
];

/// Whether `slug` is approval-shaped by name: its last segment is one of
/// [`APPROVAL_VERBS`], or starts or ends with one joined by `-`.
#[must_use]
#[cfg_attr(not(test), allow(dead_code))]
pub fn approval_shaped_name(slug: &str) -> bool {
    let last = slug.rsplit('/').next().unwrap_or(slug);
    APPROVAL_VERBS.iter().any(|v| {
        last == *v
            || last.strip_suffix(v).is_some_and(|rest| rest.ends_with('-'))
            || last
                .strip_prefix(v)
                .is_some_and(|rest| rest.starts_with('-'))
    })
}

/// The registry's own authority.
const REGISTRY_PREFIX: &str = "https://trusttasks.org/";

/// The class of `slug`, when [`REGISTRY`] names it.
#[must_use]
pub fn class_of_slug(slug: &str) -> Option<SigningClass> {
    REGISTRY.iter().find(|r| r.slug == slug).map(|r| r.class)
}

/// The slugs item 7a covers, each with its declining `decision` value: every
/// row whose class names one.
#[cfg_attr(not(test), allow(dead_code))]
pub fn item_7a_covered() -> impl Iterator<Item = (&'static str, &'static str)> {
    REGISTRY
        .iter()
        .filter_map(|r| r.class.item_7a_declining().map(|d| (r.slug, d)))
}

/// Whether `type_uri` is exactly the registry's own spelling of its type.
/// Only this opens a gate (item 7a, the wallet sign-in gate), because the
/// gates behind it match exactly: a case variant of the authority
/// (`HTTPS://TRUSTTASKS.ORG/…`) is not handed to a gate that would not
/// recognise it, and so falls to a refusal.
fn exactly_on_registry(type_uri: &TypeUri) -> bool {
    TypeUri::canonical(type_uri.slug(), type_uri.major(), type_uri.minor())
        .is_ok_and(|canonical| canonical == type_uri.bare())
}

/// Whether `type_uri` names the registry in any case. Used only to refuse
/// (an unpinned registry type), where the wider reading fails closed.
fn names_registry(type_uri: &TypeUri) -> bool {
    TypeUri::canonical(type_uri.slug(), type_uri.major(), type_uri.minor()).is_ok_and(|canonical| {
        canonical
            .to_string()
            .eq_ignore_ascii_case(&type_uri.bare().to_string())
    })
}

/// Whether some pinned version has `slug`, or it is a framework
/// specification (`trust-task-error`, `trust-task-discovery`, …), which
/// cannot be pinned and stays in `trust_tasks_rs` — none carries a decision.
fn slug_is_pinned(slug: &str) -> bool {
    if slug.starts_with("trust-task-") {
        return true;
    }
    static PINNED: std::sync::LazyLock<std::collections::HashSet<String>> =
        std::sync::LazyLock::new(|| {
            vti_specs::schema_index::type_uris()
                .filter_map(|u| u.parse::<TypeUri>().ok())
                .map(|u| u.slug().to_string())
                .collect()
        });
    PINNED.contains(slug)
}

/// Why a general signing door refuses `document`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum GeneralSignerRefusal {
    /// The type is classified `UserVerified` or `MemberOnly`.
    Gated { slug: String, class: SigningClass },
    /// The type names the registry and is not classified.
    Unclassified { type_value: String },
}

impl GeneralSignerRefusal {
    /// The refusal text, naming the door that refused.
    #[must_use]
    pub fn message(&self, door: &str) -> String {
        match self {
            GeneralSignerRefusal::Gated {
                slug,
                class: SigningClass::UserVerified { .. },
            } => format!(
                "{door} does not sign {slug} documents; a persona signs them through \
                 vault/sign-trust-task, on the principal's user verification (VTI-KEY-089)"
            ),
            GeneralSignerRefusal::Gated {
                slug,
                class:
                    SigningClass::MemberOnly {
                        gate: MemberGate::WalletSignIn,
                        ..
                    },
            } => format!(
                "{door} does not sign {slug} documents; a persona signs them through \
                 vault/sign-trust-task, with the member's approval"
            ),
            GeneralSignerRefusal::Gated { slug, .. } => format!(
                "{door} does not sign {slug} documents; the member signs them with their \
                 own device's key"
            ),
            GeneralSignerRefusal::Unclassified { type_value } => format!(
                "{door} does not sign {type_value} documents: the type is not one this VTA \
                 classifies for signing"
            ),
        }
    }
}

/// The families of task that open, raise or hand over standing at the VTA they
/// are addressed to: a sign-in, a change of an access-control entry, an
/// enrolment of a device or a key, a release of an identity's keys. Matched by
/// slug prefix, so a new task of a family is in it the day it is pinned.
///
/// Every task served here acts with its signer's standing unless
/// [`COUNTERPARTY_TASKS`] names it. These are held to that whether or not this
/// build serves the version, or the task, in question. `(prefix, why)`.
pub const STANDING_FAMILIES: &[(&str, &str)] = &[
    (
        "auth/",
        "sign-in, sessions, passkeys, signing keys, step-up",
    ),
    (
        "acl/",
        "the access-control entries, a rotation of one included",
    ),
    ("device/", "a device's enrolment under its holder's entry"),
    (
        "provision/",
        "makes an integration's identities and entries",
    ),
    (
        "vta/passkey-vms/",
        "a passkey that signs in as the DID it is added to",
    ),
    (
        "vta/collection/",
        "a claim to hold, or a release of, an identity's keys",
    ),
    ("vta/contexts/secrets", "releases an identity's keys"),
    ("keys/export-secret", "releases a key"),
    ("consent/approver-", "names who may approve for the signer"),
    ("backup/", "releases or replaces the VTA's whole state"),
    ("vta/backup/", "releases or replaces the VTA's whole state"),
    ("vta/attestation/mnemonic-export", "releases the VTA's seed"),
];

/// The tasks this VTA serves to a sender with no access-control entry: a
/// counterparty's step, or a request whose authority is what it carries.
/// `(slug, why)`.
///
/// Its handler reads the signer as the party to answer, never as one of this
/// VTA's subjects, so a DID with no entry here may have one signed by whoever
/// holds its key. Every other served task acts with its signer's standing.
pub const COUNTERPARTY_TASKS: &[(&str, &str)] = &[
    (
        "credential-exchange/offer",
        "an issuer's step; answered to the issuer",
    ),
    (
        "credential-exchange/issue",
        "an issuer's step; the credential is judged by its own proof",
    ),
    (
        "credential-exchange/query",
        "a verifier's step; answered to the verifier under the holder's policy",
    ),
    (
        "notifications/notify",
        "an originator's notice; the acceptance policy decides",
    ),
    (
        "notifications/relay",
        "a relayed notice; the acceptance policy decides",
    ),
    ("rooms/changed", "a room host's signal for a watch held"),
    (
        "did-management/account/expiry-notice",
        "the DID host's notice; kept only from the host registered with",
    ),
    ("vta/health/details", "a public task"),
    ("vta/attestation/status", "a public task"),
    ("vta/attestation/report", "a public task"),
    ("vta/attestation/config-report", "a public task"),
    (
        "trust-task-discovery",
        "what the sender may invoke, no more than it could try",
    ),
    (
        "hcp/grants/request",
        "an agent client's request; the person decides",
    ),
    (
        "hcp/grants/renew",
        "an agent client's own grant, by its token",
    ),
    (
        "hcp/grants/read-own",
        "an agent client's own grant, by its token",
    ),
    (
        "hcp/grants/relinquish",
        "an agent client's own grant, by its token",
    ),
    (
        "hcp/entries/query",
        "under the grant token the request carries",
    ),
    (
        "hcp/shares/report",
        "under the grant token the request carries",
    ),
    (
        "hcp/grants/list",
        "an agent client's, by its token; without one, only for a DID with an entry",
    ),
    (
        "hcp/entries/create",
        "an agent client's, by its token; without one, only for a DID with an entry",
    ),
    (
        "hcp/entries/get",
        "an agent client's, by its token; without one, only for a DID with an entry",
    ),
    (
        "hcp/entries/revise",
        "an agent client's, by its token; without one, only for a DID with an entry",
    ),
    (
        "hcp/entries/withdraw",
        "an agent client's, by its token; without one, only for a DID with an entry",
    ),
];

/// How a document of a task acts at this VTA when it is addressed here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActsHere {
    /// With its signer's standing: the default of every task served here.
    AsSigner,
    /// As a party with no standing here: one of [`COUNTERPARTY_TASKS`], or an
    /// answer to a request this VTA made.
    Counterparty,
    /// Not served here: at most evidence another request carries.
    NotServed,
}

/// How a document of `type_uri` acts at this VTA. By slug, in every version
/// and under any authority. A type held to its member's own decision acts as
/// its signer: its gate says who decided, not as whom.
#[must_use]
pub fn acts_here(type_uri: &TypeUri) -> ActsHere {
    let slug = type_uri.slug();
    if class_of_slug(slug).is_some_and(SigningClass::refused_by_general_signers) {
        ActsHere::AsSigner
    } else if type_uri.is_response() || COUNTERPARTY_TASKS.iter().any(|(s, _)| *s == slug) {
        ActsHere::Counterparty
    } else if is_served(slug) || STANDING_FAMILIES.iter().any(|(p, _)| slug.starts_with(p)) {
        ActsHere::AsSigner
    } else {
        ActsHere::NotServed
    }
}

/// Whether this VTA serves `slug`, in any version, on any transport.
fn is_served(slug: &str) -> bool {
    static SERVED: std::sync::LazyLock<std::collections::BTreeSet<String>> =
        std::sync::LazyLock::new(served_slugs);
    SERVED.contains(slug)
}

/// The slugs of every task this build serves: the dispatch table's, and the
/// sign-in tasks answered before a session.
fn served_slugs() -> std::collections::BTreeSet<String> {
    crate::trust_tasks::dispatched_uris()
        .into_iter()
        .chain(crate::trust_tasks::auth::PRE_SESSION_URIS.iter().copied())
        .filter_map(|u| u.parse::<TypeUri>().ok())
        .map(|u| u.slug().to_string())
        .collect()
}

/// Whether a general signing door (`keys/sign-document`,
/// `keys/derive-and-sign-document`) must refuse `document`, read from its
/// `type` alone. See the module docs.
#[must_use]
pub fn general_signer_refusal(document: &Value) -> Option<GeneralSignerRefusal> {
    // A `type` that is not a string (a credential's array) is not a Trust Task.
    let type_value = document.get("type").and_then(Value::as_str)?;
    let Ok(type_uri) = type_value.parse::<TypeUri>() else {
        // Names the registry and does not parse: no receiver reads it as a
        // Trust Task either, but nothing here can say what it is.
        return type_value
            .get(..REGISTRY_PREFIX.len())
            .is_some_and(|p| p.eq_ignore_ascii_case(REGISTRY_PREFIX))
            .then(|| GeneralSignerRefusal::Unclassified {
                type_value: type_value.to_string(),
            });
    };
    match class_of_slug(type_uri.slug()) {
        Some(class) if class.refused_by_general_signers() => Some(GeneralSignerRefusal::Gated {
            slug: type_uri.slug().to_string(),
            class,
        }),
        Some(_) => None,
        None if names_registry(&type_uri) && !slug_is_pinned(type_uri.slug()) => {
            Some(GeneralSignerRefusal::Unclassified {
                type_value: type_value.to_string(),
            })
        }
        None => None,
    }
}

/// What `vault/sign-trust-task` must hold an envelope of `type_uri` to.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum VaultGate {
    /// Signed under the vault's ordinary checks.
    Free,
    /// Item 7a: signed only on the principal's user verification of exactly
    /// this envelope, unless its `payload.decision` is `declining` — in every
    /// version of the task and whatever purpose it is signed for.
    UserVerified { declining: &'static str },
    /// The wallet sign-in gate, which the handler runs before the signer.
    WalletSignIn,
    /// Refused, with why.
    Refused(String),
}

/// The vault's gate for an envelope of `type_uri`, read from the same
/// registry as [`general_signer_refusal`]. A gated slug that is not exactly a
/// registry request (a `#response`, a private authority, a case variant of the
/// registry's authority) has no gate that could hold it, so it is refused; so
/// is an unclassified registry type.
#[must_use]
pub fn vault_gate(type_uri: &TypeUri) -> VaultGate {
    let slug = type_uri.slug();
    let request_on_registry = exactly_on_registry(type_uri) && !type_uri.is_response();
    match class_of_slug(slug) {
        Some(SigningClass::Free) => VaultGate::Free,
        Some(SigningClass::UserVerified { declining }) if request_on_registry => {
            VaultGate::UserVerified { declining }
        }
        Some(SigningClass::MemberOnly {
            gate: MemberGate::WalletSignIn,
            ..
        }) if request_on_registry => VaultGate::WalletSignIn,
        Some(SigningClass::MemberOnly {
            gate: MemberGate::OwnDevice,
            ..
        }) => VaultGate::Refused(format!(
            "{slug} is signed by the member with a key on their own device; this VTA does not \
             sign it"
        )),
        Some(_) => VaultGate::Refused(format!(
            "{type_uri} is not a registry request of {slug}, which is signed only under a gate \
             that reads the registry's own type"
        )),
        None if names_registry(type_uri) && !slug_is_pinned(slug) => VaultGate::Refused(format!(
            "{type_uri} is not a type this VTA classifies for signing"
        )),
        None => VaultGate::Free,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn doc(type_value: &str) -> Value {
        json!({ "type": type_value, "payload": {} })
    }

    /// A case variant of the registry's authority never opens a gate: the
    /// gates behind `vault_gate` match the registry's spelling exactly, so a
    /// variant they would not recognise is refused, not handed to them.
    #[test]
    fn a_case_variant_of_a_gated_type_is_refused_by_the_vault() {
        for (slug, version) in [
            ("auth/oob/grant", "0.5"),
            ("auth/oob/identify", "0.2"),
            ("auth/signing-key/authorize", "0.1"),
            ("auth/step-up/approve-response", "0.7"),
            ("task-consent/decision", "0.2"),
        ] {
            let exact: TypeUri = format!("https://trusttasks.org/spec/{slug}/{version}")
                .parse()
                .unwrap();
            assert!(
                !matches!(vault_gate(&exact), VaultGate::Refused(_)),
                "{exact} has a gate"
            );
            for variant in [
                format!("HTTPS://TRUSTTASKS.ORG/spec/{slug}/{version}"),
                format!("https://TrustTasks.org/spec/{slug}/{version}"),
            ] {
                let uri: TypeUri = variant
                    .parse()
                    .expect("a case variant of the authority parses as a Type URI");
                assert!(
                    matches!(vault_gate(&uri), VaultGate::Refused(_)),
                    "{variant} must be refused, not gated"
                );
                assert!(
                    general_signer_refusal(&doc(&variant)).is_some(),
                    "{variant} must be refused by the general doors"
                );
            }
        }
        // The member's own-device slugs are refused in every spelling.
        let own_device = REGISTRY.iter().filter(|r| {
            matches!(
                r.class,
                SigningClass::MemberOnly {
                    gate: MemberGate::OwnDevice,
                    ..
                }
            )
        });
        let mut seen = 0;
        for r in own_device {
            seen += 1;
            for authority in [
                "https://trusttasks.org",
                "HTTPS://TRUSTTASKS.ORG",
                "https://TrustTasks.org",
            ] {
                let t = format!("{authority}/spec/{}/0.1", r.slug);
                let uri: TypeUri = t.parse().expect("a Type URI");
                assert!(
                    matches!(vault_gate(&uri), VaultGate::Refused(_)),
                    "{t} must be refused by the vault"
                );
                assert!(
                    general_signer_refusal(&doc(&t)).is_some(),
                    "{t} must be refused by the general doors"
                );
            }
        }
        assert!(seen >= 6, "the own-device rows are tested");
    }

    #[test]
    fn each_slug_is_classified_once() {
        let mut seen = std::collections::HashSet::new();
        for r in REGISTRY {
            assert!(seen.insert(r.slug), "{} is classified twice", r.slug);
            assert!(!r.why.trim().is_empty(), "{} gives no reason", r.slug);
        }
    }

    /// The approval documents `vta_sdk`'s proof-purpose rule knows are never
    /// `Free`: the two lists describe one class.
    #[test]
    fn every_vta_sdk_approval_slug_is_gated() {
        for slug in vta_sdk::trust_task_proof::ATTESTATION_SLUGS {
            let class = class_of_slug(slug).unwrap_or_else(|| panic!("{slug} is unclassified"));
            assert!(class.refused_by_general_signers(), "{slug} is Free");
        }
    }

    /// Item 7a covers exactly the three slugs `vault/sign-trust-task/0.4`
    /// names, with the declining values it names.
    #[test]
    fn item_7a_covers_what_the_specification_names() {
        let mut covered: Vec<_> = item_7a_covered().collect();
        covered.sort_unstable();
        assert_eq!(
            covered,
            [
                ("auth/oob/grant", "decline"),
                ("auth/step-up/approve-response", "denied"),
                ("task-consent/decision", "deny"),
            ]
        );
    }

    #[test]
    fn gated_slugs_are_refused_in_every_spelling() {
        for r in REGISTRY
            .iter()
            .filter(|r| r.class.refused_by_general_signers())
        {
            for spelling in [
                format!("https://trusttasks.org/spec/{}/0.1", r.slug),
                format!("https://trusttasks.org/spec/{}/9.42#request", r.slug),
                format!("https://trusttasks.org/spec/{}/0.3#response", r.slug),
                format!("https://registry.example/spec/{}/0.1", r.slug),
            ] {
                assert!(
                    matches!(
                        general_signer_refusal(&doc(&spelling)),
                        Some(GeneralSignerRefusal::Gated { .. })
                    ),
                    "{spelling} was not refused"
                );
            }
        }
    }

    #[test]
    fn unclassified_registry_types_are_refused() {
        for t in [
            // Assembled, so the produced-URI source census does not read them
            // as documents this service sends.
            format!("{REGISTRY_PREFIX}spec/approvals/new-kind/0.1").as_str(),
            format!("{REGISTRY_PREFIX}spec/task-consent/decision/zero").as_str(),
            "HTTPS://TRUSTTASKS.ORG/spec/task-consent/decision",
        ] {
            assert!(
                matches!(
                    general_signer_refusal(&doc(t)),
                    Some(GeneralSignerRefusal::Unclassified { .. })
                ),
                "{t} was not refused"
            );
        }
    }

    #[test]
    fn free_and_foreign_types_are_signed() {
        for t in [
            "https://trusttasks.org/spec/auth/authenticate/0.3",
            "https://trusttasks.org/spec/vtc/directory/card/publish/0.1",
            "https://trusttasks.org/spec/acl/grant/0.3",
            "https://registry.example/spec/approvals/new-kind/0.1",
            // A framework specification: never pinned, never a decision.
            "https://trusttasks.org/spec/trust-task-error/0.6",
        ] {
            assert_eq!(general_signer_refusal(&doc(t)), None, "{t}");
        }
        let credential = json!({ "type": ["VerifiableCredential"], "issuer": "did:example:a" });
        assert_eq!(general_signer_refusal(&credential), None);
        assert_eq!(
            general_signer_refusal(&json!({ "issuer": "did:example:a" })),
            None
        );
    }

    /// The census: every pinned slug that is approval-shaped has a row, so a
    /// new approval task is never signable by `keys/sign-*` by default. The
    /// decision for every other newly pinned type is
    /// `operations::signing_decision_census`.
    #[test]
    fn every_approval_shaped_pinned_type_is_classified() {
        let mut unclassified = std::collections::BTreeSet::new();
        for uri in vti_specs::schema_index::type_uris() {
            let Ok(type_uri) = uri.parse::<TypeUri>() else {
                continue;
            };
            let slug = type_uri.slug();
            let payload_members = vti_specs::schema_index::schema_for(uri)
                .and_then(|s| serde_json::from_str::<Value>(s).ok())
                .and_then(|s| s.get("properties").cloned())
                .and_then(|p| p.as_object().map(|o| o.keys().cloned().collect::<Vec<_>>()))
                .unwrap_or_default();
            let approval_shaped = approval_shaped_name(slug)
                || payload_members
                    .iter()
                    .any(|m| m == "decision" || m == "evidence")
                || vta_sdk::trust_task_proof::is_approval_document_type(&type_uri);
            if approval_shaped && class_of_slug(slug).is_none() {
                unclassified.insert(slug.to_string());
            }
        }
        assert!(
            unclassified.is_empty(),
            "these pinned Trust Task types are approval-shaped and not classified for \
             signing; add a row to REGISTRY in vta-service/src/operations/\
             signing_classification.rs saying which door may sign each: {unclassified:#?}"
        );
    }

    /// `oob_sign_in::gated_document_slug` and the oob slug constants agree
    /// with the registry.
    #[test]
    fn the_sign_in_gate_reads_the_same_table() {
        use crate::operations::vault::oob_sign_in::{
            GRANT_SLUG, IDENTIFY_SLUG, KEY_AUTHORIZE_SLUG, gated_document_slug,
        };
        for slug in [IDENTIFY_SLUG, GRANT_SLUG, KEY_AUTHORIZE_SLUG] {
            assert!(
                matches!(class_of_slug(slug), Some(SigningClass::MemberOnly { .. })),
                "{slug}"
            );
        }
        for r in REGISTRY {
            let d = doc(&format!("https://trusttasks.org/spec/{}/0.1", r.slug));
            let expected = r.class.refused_by_general_signers().then_some(r.slug);
            assert_eq!(gated_document_slug(&d), expected, "{}", r.slug);
        }
    }

    /// Every served task that acts with its signer's standing. The rule treats
    /// one missing here the same way; the list is what makes the author of a
    /// new task decide.
    const ACTS_AS_SIGNER: &[&str] = &[
        "acl/change-role",
        "acl/grant",
        "acl/list",
        "acl/revoke",
        "acl/show",
        "acl/suspended/list",
        "acl/suspended/re-establish",
        "acl/swap-key",
        "acl/update",
        "audit/list",
        "audit/verify",
        "auth/authenticate",
        "auth/challenge",
        "auth/refresh",
        "auth/revoke-session",
        "auth/sessions/list",
        "auth/whoami",
        "config/patch",
        "config/show",
        "consent/approver-list",
        "consent/approver-set",
        "consent/list",
        "consent/request",
        "consent/revoke",
        "credential-exchange/pending/approve",
        "credential-exchange/pending/deny",
        "credential-exchange/pending/list",
        "device/disable",
        "device/heartbeat",
        "device/list",
        "device/register",
        "device/set-wake",
        "device/wipe",
        "external/accounts/archive",
        "external/accounts/bindings/grant",
        "external/accounts/bindings/revoke",
        "external/accounts/create",
        "external/accounts/delete",
        "external/accounts/get",
        "external/accounts/keys/rotate",
        "external/accounts/list",
        "external/accounts/probe",
        "external/accounts/restore",
        "external/accounts/resume",
        "external/accounts/secret/set",
        "external/accounts/setup",
        "external/accounts/suspend",
        "external/accounts/update",
        "external/credentials/issue",
        "hcp/audit/read",
        "hcp/context-sources/get",
        "hcp/context-sources/set",
        "hcp/directives/list",
        "hcp/directives/remove",
        "hcp/directives/set",
        "hcp/disclosures/summary",
        "hcp/entries/hard-delete",
        "hcp/entries/restrict-purposes",
        "hcp/entries/set-categories",
        "hcp/export",
        "hcp/export/initiate",
        "hcp/grants/fetch-request",
        "hcp/grants/revoke",
        "hcp/import",
        "hcp/import/finalize",
        "hcp/import/initiate",
        "hcp/management-client/get",
        "hcp/management-client/set",
        "hcp/rules/list",
        "hcp/rules/remove",
        "hcp/rules/set",
        "hcp/transfer/end",
        "hcp/transfer/get-chunk",
        "hcp/transfer/put-chunk",
        "keys/create",
        "keys/derive-and-sign",
        "keys/derive-and-sign-document",
        "keys/export-secret",
        "keys/import",
        "keys/import-wrapping-key",
        "keys/list",
        "keys/rename",
        "keys/revoke",
        "keys/set-exportability",
        "keys/show",
        "keys/sign",
        "keys/sign-csr",
        "keys/sign-document",
        "keys/sign-http-message",
        "keys/sign-jws",
        "keys/sign-sshsig",
        "messaging/ping",
        "persona/attribute/delete",
        "persona/attribute/get",
        "persona/attribute/list",
        "persona/attribute/promote",
        "persona/attribute/purge-version",
        "persona/attribute/put",
        "persona/binding/get",
        "persona/binding/list",
        "persona/binding/set",
        "persona/claim-types/list",
        "persona/contact/delete",
        "persona/contact/get",
        "persona/contact/list",
        "persona/contact/lists/delete",
        "persona/contact/lists/list",
        "persona/contact/lists/put",
        "persona/contact/lists/show",
        "persona/contact/put",
        "persona/correlation/analyze",
        "persona/disclosure/history",
        "persona/disclosure/present",
        "persona/disclosure/preview",
        "persona/local/binding/set",
        "persona/local/profile/delete",
        "persona/local/profile/get",
        "persona/local/profile/list",
        "persona/local/profile/put",
        "persona/profile/compose",
        "persona/profile/delete",
        "persona/profile/get",
        "persona/profile/list",
        "persona/profile/put",
        "persona/profile/reinstate",
        "persona/profile/retire",
        "persona/profile/timeline",
        "persona/profile/usage",
        "persona/renderers/list",
        "persona/world/delete",
        "persona/world/list",
        "persona/world/put",
        "policy/delete",
        "policy/get",
        "policy/list",
        "policy/upsert",
        "provision/integration",
        "rooms/keys/act",
        "rooms/keys/backfill",
        "rooms/keys/browse",
        "rooms/keys/chain",
        "rooms/keys/commit",
        "rooms/keys/file-key",
        "rooms/keys/key-package",
        "rooms/keys/label",
        "rooms/keys/list",
        "rooms/keys/open",
        "rooms/keys/present",
        "rooms/keys/profile/read",
        "rooms/keys/profile/write",
        "rooms/keys/read",
        "rooms/keys/read-marker/set",
        "rooms/keys/seal",
        "rooms/keys/watch",
        "rooms/keys/welcome",
        "rooms/owner/anchor",
        "rooms/owner/group/add",
        "rooms/owner/group/create",
        "rooms/owner/group/remove",
        "rooms/owner/group/renew",
        "rooms/owner/invite",
        "rooms/owner/issue-authority",
        "rooms/owner/issue-membership",
        "rooms/owner/register",
        "rooms/owner/retire",
        "rooms/owner/revoke",
        "vault/archive",
        "vault/credentials/archive",
        "vault/credentials/delete",
        "vault/credentials/get",
        "vault/credentials/present",
        "vault/credentials/purge",
        "vault/credentials/query",
        "vault/credentials/receive",
        "vault/credentials/restore",
        "vault/credentials/unarchive",
        "vault/delete",
        "vault/get",
        "vault/list",
        "vault/proxy-login",
        "vault/purge",
        "vault/release",
        "vault/restore",
        "vault/sign-trust-task",
        "vault/unarchive",
        "vault/upsert",
        "vta/app-state/delete",
        "vta/app-state/get",
        "vta/app-state/get-many",
        "vta/app-state/list",
        "vta/app-state/put",
        "vta/app-state/put-many",
        "vta/attestation/mnemonic-export",
        "vta/attestation/mnemonic-status",
        "vta/audit/get-retention",
        "vta/audit/update-retention",
        "vta/backup/abort",
        "vta/backup/complete-export",
        "vta/backup/finalize-import",
        "vta/backup/get-chunk",
        "vta/backup/initiate-export",
        "vta/backup/initiate-import",
        "vta/backup/put-chunk",
        "vta/calendar/agenda/add",
        "vta/calendar/agenda/list",
        "vta/calendar/agenda/remove",
        "vta/calendar/alerts/clear",
        "vta/calendar/alerts/set",
        "vta/calendar/busy/share",
        "vta/calendar/connectors/authorize/complete",
        "vta/calendar/connectors/create",
        "vta/calendar/connectors/list",
        "vta/calendar/connectors/providers/list",
        "vta/calendar/connectors/remove",
        "vta/calendar/connectors/show",
        "vta/calendar/connectors/update",
        "vta/calendar/export",
        "vta/calendar/feeds/create",
        "vta/calendar/feeds/list",
        "vta/calendar/feeds/revoke",
        "vta/calendar/list",
        "vta/calendar/polls/settings/set",
        "vta/calendar/polls/settings/show",
        "vta/calendar/receipts/deposit",
        "vta/calendar/receipts/list",
        "vta/calendar/settings/show",
        "vta/calendar/settings/update",
        "vta/calendar/sync",
        "vta/collection/claim",
        "vta/collection/list",
        "vta/collection/release",
        "vta/collection/settings/set",
        "vta/collection/settings/show",
        "vta/contexts/create",
        "vta/contexts/delete",
        "vta/contexts/get",
        "vta/contexts/list",
        "vta/contexts/preview-delete",
        "vta/contexts/secrets",
        "vta/contexts/secrets/adopted",
        "vta/contexts/update",
        "vta/contexts/update-did",
        "vta/credentials/issue",
        "vta/credentials/list",
        "vta/credentials/revoke",
        "vta/did-templates/create",
        "vta/did-templates/delete",
        "vta/did-templates/get",
        "vta/did-templates/list",
        "vta/did-templates/render",
        "vta/did-templates/update",
        "vta/dids/attest",
        "vta/dids/changes/abort",
        "vta/dids/changes/advance",
        "vta/dids/changes/list",
        "vta/dids/create",
        "vta/dids/get",
        "vta/dids/keys/add",
        "vta/dids/keys/list",
        "vta/dids/keys/retire",
        "vta/dids/keys/revoke",
        "vta/dids/keys/rotate",
        "vta/dids/list",
        "vta/dids/methods/list",
        "vta/dids/posture/set",
        "vta/dids/resolve",
        "vta/dids/update",
        "vta/dids/upgrade",
        "vta/events/cancel",
        "vta/events/create",
        "vta/events/delete",
        "vta/events/invitations/revoke",
        "vta/events/invitations/send",
        "vta/events/invited/list",
        "vta/events/invited/respond",
        "vta/events/invited/show",
        "vta/events/list",
        "vta/events/publish",
        "vta/events/registrations/decide",
        "vta/events/registrations/list",
        "vta/events/show",
        "vta/events/update",
        "vta/findtime/close",
        "vta/findtime/create",
        "vta/findtime/delete",
        "vta/findtime/invited/answer",
        "vta/findtime/invited/list",
        "vta/findtime/invited/show",
        "vta/findtime/list",
        "vta/findtime/settings/set",
        "vta/findtime/settings/show",
        "vta/findtime/show",
        "vta/hosting-account/get",
        "vta/management/reload-services",
        "vta/memory/delete",
        "vta/memory/get",
        "vta/memory/list",
        "vta/memory/put",
        "vta/metrics/show",
        "vta/notifications/deposit",
        "vta/notifications/dismiss",
        "vta/notifications/list",
        "vta/notifications/show",
        "vta/passkey-vms/enroll-challenge",
        "vta/passkey-vms/enroll-submit",
        "vta/passkey-vms/list",
        "vta/passkey-vms/revoke",
        "vta/pcs/applications/create",
        "vta/pcs/applications/delete",
        "vta/pcs/applications/show",
        "vta/pcs/attest",
        "vta/pcs/member/attest",
        "vta/pcs/member/enrol-accept",
        "vta/pcs/member/enrol-request",
        "vta/pcs/prove",
        "vta/pcs/root-accept",
        "vta/pcs/root-request",
        "vta/pcs/tokens/abandon",
        "vta/pcs/tokens/accept",
        "vta/pcs/tokens/request",
        "vta/pcs/trustee/deal",
        "vta/pcs/trustee/decrypt",
        "vta/pcs/trustee/enrol",
        "vta/pcs/trustee/justify",
        "vta/pcs/trustee/keys",
        "vta/pcs/trustee/read",
        "vta/pcs/verify-attestation",
        "vta/pcs/vetter/recover",
        "vta/pcs/vetter/show",
        "vta/pcs/vote",
        "vta/pcs/vote-encrypted",
        "vta/pcs/voter/accept",
        "vta/pcs/voter/read",
        "vta/pcs/voter/receipt",
        "vta/pcs/voter/receipts/list",
        "vta/pcs/voter/register",
        "vta/restore/status",
        "vta/seeds/list",
        "vta/seeds/rotate",
        "vta/services/disable",
        "vta/services/drain/cancel",
        "vta/services/drain/list",
        "vta/services/enable",
        "vta/services/get",
        "vta/services/list",
        "vta/services/report",
        "vta/services/rollback",
        "vta/services/update",
        "vta/webs/dids/create",
        "vta/webs/dids/delete",
        "vta/webs/dids/get",
        "vta/webs/dids/rotate-keys",
        "vta/webs/dids/update",
        "vta/webvh/agent-name/check",
        "vta/webvh/agent-name/disable",
        "vta/webvh/agent-name/enable",
        "vta/webvh/agent-name/list",
        "vta/webvh/agent-name/remove",
        "vta/webvh/agent-name/set",
        "vta/webvh/dids/create",
        "vta/webvh/dids/delete",
        "vta/webvh/dids/get",
        "vta/webvh/dids/realign-keys",
        "vta/webvh/dids/register-with-server",
        "vta/webvh/dids/rotate-keys",
        "vta/webvh/dids/update",
        "vta/webvh/servers/domains",
        "vta/webvh/servers/list",
        "vta/webvh/servers/reconcile",
        "vta/webvh/servers/register",
        "vta/webvh/servers/remove",
        "vta/webvh/servers/retire-orphan",
        "vta/witness/accept",
        "vta/witness/list",
        "vta/witness/open",
        "vta/witness/present",
    ];

    /// Every task served here is in [`ACTS_AS_SIGNER`], in
    /// [`COUNTERPARTY_TASKS`] or gated, whatever it is called, so a new one
    /// fails here until it is placed.
    #[test]
    fn every_served_task_is_placed() {
        let gated =
            |slug: &str| class_of_slug(slug).is_some_and(SigningClass::refused_by_general_signers);
        let counterparty = |slug: &str| COUNTERPARTY_TASKS.iter().any(|(s, _)| *s == slug);
        let unplaced: Vec<String> = served_slugs()
            .into_iter()
            .filter(|s| !gated(s) && !counterparty(s) && !ACTS_AS_SIGNER.contains(&s.as_str()))
            .collect();
        assert!(
            unplaced.is_empty(),
            "these served tasks are not placed. Does the handler use what the signer may do \
             here (its entry, its role, what it owns)? Then add the slug to ACTS_AS_SIGNER. Only \
             a task a sender with no entry may send belongs in COUNTERPARTY_TASKS, with the \
             reason: {unplaced:#?}"
        );
        for slug in ACTS_AS_SIGNER {
            assert!(
                !counterparty(slug) && !gated(slug),
                "{slug} is placed twice"
            );
        }
    }

    /// A counterparty's task is one a sender with no entry is admitted to, by
    /// the messaging intake's own rule.
    #[cfg(any(feature = "didcomm", feature = "tsp"))]
    #[test]
    fn a_counterparty_task_is_one_a_sender_with_no_entry_may_send() {
        for uri in crate::trust_tasks::dispatched_uris() {
            let slug = uri.parse::<TypeUri>().unwrap().slug().to_string();
            if COUNTERPARTY_TASKS.iter().any(|(s, _)| *s == slug) {
                assert!(
                    crate::messaging::auth::admits_without_entry(uri),
                    "{uri} needs an entry"
                );
            }
        }
        for (slug, why) in COUNTERPARTY_TASKS {
            assert!(!why.is_empty());
            assert!(slug_is_pinned(slug) || is_served(slug), "{slug} is no task");
        }
    }

    #[test]
    fn the_standing_families_name_what_they_must() {
        let acts = |slug: &str| {
            acts_here(
                &format!("https://trusttasks.org/spec/{slug}/0.1")
                    .parse()
                    .unwrap(),
            )
        };
        for slug in [
            "auth/authenticate",
            "auth/challenge",
            "auth/refresh",
            "auth/passkey/login/finish",
            "auth/passkey/enroll/finish",
            "auth/step-up/approver/enroll",
            "acl/swap-key",
            "acl/grant",
            "device/register",
            "vta/passkey-vms/enroll-submit",
            "vta/collection/claim",
            "provision/integration",
        ] {
            assert!(slug_is_pinned(slug), "{slug} is not pinned");
            assert_eq!(acts(slug), ActsHere::AsSigner, "{slug}");
        }
        // Held to the member's own decision besides.
        for slug in [
            "auth/oob/grant",
            "auth/step-up/approve-response",
            "task-consent/decision",
        ] {
            assert_eq!(acts(slug), ActsHere::AsSigner, "{slug}");
        }
        // This VTA answers no wallet sign-in: `auth/oob` is a relying party's.
        assert!(
            served_slugs()
                .iter()
                .all(|slug| !slug.starts_with("auth/oob/"))
        );
        for slug in ["keys/sign", "vta/contexts/update", "vault/release"] {
            assert_eq!(acts(slug), ActsHere::AsSigner, "{slug}");
        }
        for slug in ["vtc/join-requests/decide", "authority/x"] {
            assert_eq!(acts(slug), ActsHere::NotServed, "{slug}");
        }
        let answer: TypeUri = "https://trusttasks.org/spec/keys/list/0.5#response"
            .parse()
            .unwrap();
        assert_eq!(acts_here(&answer), ActsHere::Counterparty);
        for (prefix, why) in STANDING_FAMILIES {
            assert!(!why.is_empty());
            assert!(
                vti_specs::schema_index::type_uris()
                    .filter_map(|u| u.parse::<TypeUri>().ok())
                    .any(|u| u.slug().starts_with(prefix)),
                "{prefix} names no pinned task"
            );
        }
    }

    /// The census reads something: the gated slugs it must see are pinned.
    #[test]
    fn the_census_sees_the_gated_types() {
        for slug in [
            "auth/step-up/approve-response",
            "task-consent/decision",
            "auth/oob/grant",
        ] {
            assert!(slug_is_pinned(slug), "{slug} is not pinned");
        }
    }
}
