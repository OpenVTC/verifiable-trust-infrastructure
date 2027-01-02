//! The hidden-vetting **PCS engine** (`vta/pcs/*`) — operations layer.
//!
//! A community that runs hidden vetting admits an applicant on a zero-knowledge proof that
//! distinct eligible vetters vetted them. Every vetter and every applicant holds a PCS secret
//! key, `usk`. This module holds those keys for the VTA's principal and runs every member-side
//! operation, so the client carrying the messages — a wallet with no PCS implementation — never
//! holds one (design `vetting-hidden-vetters-pcs.md` §13 C7). The engines themselves are
//! `vti_vetting_pcs::{vetter, applicant}`; this module is custody, persistence and the checks
//! the specifications name.
//!
//! The rules are in the family's conventions (`vta/_shared/0.4/CONVENTIONS.md` in
//! trust-tasks-tf). The ones this module carries:
//!
//! - **No `usk` is ever stored, and none is ever returned.** Each member key is derived from its
//!   context's base (VTI-KEY-030) at a path allocated from the same counter key records use, and
//!   rebuilt from that path on every use through
//!   [`key_custody::derive_pcs_member_seed`](super::key_custody::derive_pcs_member_seed), which
//!   holds the path to the context.
//! - **One vetter key per (context, community)**, for the engine's whole life: the first root
//!   request creates it and records the member DID; a later member DID that differs is refused.
//! - **An applicant key per application**, at a fresh path.
//! - **Everything else secret is wrapped** under the seed-derived KEK (`vta_keys::imported`) in
//!   the engine's own keyspace: class credentials, unspent tokens, draws and enrolments in
//!   flight, attestations held.
//!
//! Records (`pcs_engine` keyspace):
//!
//! | Key | Value |
//! |---|---|
//! | `vetter:<digest(context, community)>` | [`VetterRecord`] — public: who, where, the key path |
//! | `app:<applicationId>` | [`ApplicationRecord`] — the same for an application |
//! | `secret:vetter:…` / `secret:app:…` | the wrapped engine state |

use std::collections::BTreeMap;
use std::sync::LazyLock;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::time::SystemTime;
use tokio::sync::{Mutex, MutexGuard};
use zeroize::Zeroizing;

use vti_vetting_pcs::{
    ProtoError,
    applicant::ApplicantEngine,
    applicant::ApplicantRef,
    community::CommunityParams,
    issuer::{RootCredentialWire, TokenBatchWire},
    meta::StatementMeta,
    scheme::{BindingRef, MemberIds, member_id, member_key_from_seed, point_from_text},
    snapshot::{ApplicantSnapshot, HeldAttestation, VetterSnapshot},
    vetter::{EnrolmentBlinding, VetterEngine},
    wire::{SUITE, SubmissionWire},
};
use vti_voting::{
    rule_set::{self, RuleSet},
    rules,
};

use crate::error::AppError;
use crate::server::AppState;

/// What the PCS engine may reach (§5.8.3 of the post-quantum design): its own records, the
/// key records its member keys are allocated in, the contexts those keys derive under, the key
/// engine and the audit sink custody refusals go to. Nothing else of the service's state, so a
/// defect here cannot read sessions, the ACL or another subsystem's records.
pub struct PcsDeps<'a> {
    pub(super) pcs_engine_ks: &'a vti_common::store::KeyspaceHandle,
    pub(super) keys_ks: &'a vti_common::store::KeyspaceHandle,
    pub(super) contexts_ks: &'a vti_common::store::KeyspaceHandle,
    pub(super) key_engine: &'a crate::keys::engine::KeyEngine,
    pub(super) audit_sink: &'a vta_audit::SharedAuditSink,
}

impl<'a> PcsDeps<'a> {
    /// The PCS engine's share of the service's state.
    pub fn of(state: &'a AppState) -> Self {
        Self {
            pcs_engine_ks: &state.pcs_engine_ks,
            keys_ks: &state.keys_ks,
            contexts_ks: &state.contexts_ks,
            key_engine: &state.key_engine,
            audit_sink: &state.audit_sink,
        }
    }
}

const VETTER_STATE_TYPE: &str = "pcs-vetter-state";
const APPLICANT_STATE_TYPE: &str = "pcs-applicant-state";

/// Why the engine refused. Each maps to a code the task's specification declares.
#[derive(Debug)]
#[non_exhaustive]
pub enum PcsError {
    NotFound,
    UnsupportedSuite(String),
    ParametersInvalid(String),
    MemberMismatch,
    LabelNotLive(String),
    NoRequestInFlight,
    CredentialInvalid(String),
    CountExceedsDrip {
        asked: usize,
        drip: usize,
    },
    AlreadyInFlight,
    NoDrawInFlight,
    TokensInvalid(String),
    NotEnrolled,
    NoToken,
    ApplicantInvalid,
    CommunityMismatch,
    AttestationInvalid(String),
    NoUsableAttestation,
    // The voter role (`vta/pcs/voter/*`, `vta/pcs/vote`; operations::pcs_voter).
    ElectionChanged,
    UnsupportedSecrecy(String),
    TicketHeld,
    ManifestMismatch,
    BallotInvalid(String),
    /// The manifest is a small group vote's, and the request does not say the member confirmed it
    /// (VTI-VOT-067).
    SmallGroupNotConfirmed,
    NotOpen,
    ReceiptInvalid(String),
    /// A receipt that does not verify against the ballot box's DID documents this VTA has read,
    /// which does not make it false. Told as `receiptInvalid`, with what else is known as details.
    ReceiptUnchecked {
        why: String,
        /// Whether it is stored for the member's check after close.
        stored: bool,
        /// What was found of the cast on the board, if a head was given: a status of
        /// `vta/pcs/voter/receipt/0.2`.
        status: Option<&'static str>,
    },
    EvidenceInvalid(String),
    /// `member` names a DID this engine holds no `authentication` key of that the caller may act as.
    MemberNotHeld(String),
    /// Under a `credential` roll, `member` without `membershipCredential`; or
    /// `membershipCredential` without `member`, or under any other rule (voter/register item 9).
    MembershipCredentialRequired,
    /// `membershipCredential` names no credential the caller may present as `member` now, or
    /// one whose issuer is not the roll's `memberOf` (voter/register item 9, voter/read item 5).
    MembershipCredentialUnusable,
    /// `membershipCredential` was not issued by the `memberOf` the read names (VTI-VOT-016,
    /// voter/read item 6).
    MembershipCredentialMismatch,
    // The encrypted levels (`vta/pcs/vote-encrypted`, `vta/pcs/trustee/*`;
    // operations::pcs_trustee).
    WrongLevel,
    ElectionKeyInvalid(String),
    /// A trustee's step did not verify against the DID documents kept of the trustee, which has been
    /// looked up again. Told as `electionKeyInvalid`, with whether and when to vote again.
    TrusteeReadAgain {
        why: String,
        /// RFC 3339; only if the steps verify now.
        vote_from: Option<String>,
    },
    /// `trustee` names a DID this engine holds no `authentication` key of that the caller may act as.
    TrusteeNotHeld(String),
    NotTrustee,
    /// A step of the ceremony passed in is not its trustee's, or the ceremony is not where the
    /// task needs it (CONVENTIONS §9.6).
    CeremonyInvalid(String),
    /// The transport keys are not those this trustee first dealt to.
    CeremonyChanged,
    /// No confirmation in the ceremony complains of this trustee for that recipient.
    NoComplaint,
    /// The community's decryption authorization does not hold (CONVENTIONS §9.7).
    AuthorizationInvalid(String),
    /// This trustee has already decrypted another authorized set of targets.
    AlreadyDecrypted,
    /// Neither the manifest nor the request says which rules the election runs under
    /// (trustee/enrol/0.5 item 4).
    RulesNotStated,
    /// The community's signed ticket count is missing, not its own for this election, or below the
    /// crowd floor (VTI-VOT-066).
    BelowCrowdFloor(String),
    /// Fewer casts to decrypt than the manifest's `textReleaseThreshold` (VTI-VOT-065).
    BelowTextThreshold(String),
    KeyMismatch,
    NoDealing,
    KeyNotHeld,
    // `vta/pcs/vetter/recover`.
    /// No key this VTA can derive for the context has the bound identifier; the reason says
    /// whether the search ran in full or the context had more candidates than its bound.
    BoundKeyNotFound(String),
    /// A vetter engine for the community with the bound identifier is in this other context.
    HeldInAnotherContext(String),
    /// The engine's current key holds something a community issued: it is never replaced.
    EngineEnrolled,
    // The member's events engine (`vta/pcs/member/*`; operations::pcs_member).
    /// `memberDid` is not a DID this agent holds an authentication key of that the caller may
    /// act as, or the engine for this context and community belongs to another member DID.
    MemberUnknown(String),
    /// A class asked for is not one the community's parameters offer.
    ClassNotOffered(String),
    /// No enrolment is in flight for what the community answered.
    NoEnrolmentPending,
    /// The community's answer does not unblind under its key.
    PreCredentialInvalid(String),
    /// No class credential held is for a live class of the event.
    NoCredential,
    /// `personaDid` is not a DID this agent holds an authentication key of that the caller may
    /// act as.
    PersonaUnknown(String),
    /// The operation, its payload or its signer do not fit together.
    OperationInvalid(String),
    /// A board operation for a board whose event's roster is not `anonymous` (VTI-EVT-253).
    NotAnonymous,
    /// A `feedbackAnswer` naming a form whose mode is not `anonymous` (VTI-EVT-295).
    NotAnonymousForm,
    App(AppError),
}

impl From<AppError> for PcsError {
    fn from(e: AppError) -> Self {
        Self::App(e)
    }
}

impl std::fmt::Display for PcsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFound => f.write_str("no such engine"),
            Self::UnsupportedSuite(s) => write!(f, "suite {s} is not implemented"),
            Self::ParametersInvalid(e) => write!(f, "community parameters cannot be read: {e}"),
            Self::MemberMismatch => f.write_str(
                "a vetter engine exists for this context and community under another member DID",
            ),
            Self::LabelNotLive(l) => write!(f, "label {l} is not live in the parameters"),
            Self::NoRequestInFlight => f.write_str("no enrolment is in flight for this label"),
            Self::CredentialInvalid(e) => write!(f, "the answer does not unblind: {e}"),
            Self::CountExceedsDrip { asked, drip } => {
                write!(
                    f,
                    "{asked} tokens asked for; the community's drip is {drip}"
                )
            }
            Self::AlreadyInFlight => f.write_str("a draw for this label and tick is in flight"),
            Self::NoDrawInFlight => f.write_str("no draw is in flight for this label and tick"),
            Self::TokensInvalid(e) => write!(f, "the community's answer does not verify: {e}"),
            Self::NotEnrolled => {
                f.write_str("no class credential under a label the parameters name as live")
            }
            Self::NoToken => f.write_str("no free token under a live label"),
            Self::ApplicantInvalid => f.write_str("the applicant identifier is not valid"),
            Self::CommunityMismatch => f.write_str("meta.community is not the engine's community"),
            Self::AttestationInvalid(e) => write!(f, "the attestation does not verify: {e}"),
            Self::NoUsableAttestation => {
                f.write_str("no held attestation is usable under the parameters as they stand")
            }
            Self::ElectionChanged => f.write_str(
                "the engine holds this election under another manifest digest or voting key",
            ),
            Self::UnsupportedSecrecy(s) => write!(f, "secrecy level {s} is not served by 0.1"),
            Self::MemberNotHeld(did) => write!(
                f,
                "this agent holds no authentication key of {did} that you may act as, so it \
                 cannot sign the ticket request as it"
            ),
            Self::MembershipCredentialRequired => f.write_str(
                "a credential roll is claimed with the member's membership credential for the \
                 party it names (name it as membershipCredential, with member), and no other \
                 roll takes one",
            ),
            Self::MembershipCredentialUnusable => f.write_str(
                "membershipCredential names no credential this agent may present as member now \
                 whose issuer is the party the roll names",
            ),
            Self::MembershipCredentialMismatch => f.write_str(
                "membershipCredential was not issued by memberOf; this agent presents no \
                 membership unrelated to the election (VTI-VOT-016)",
            ),
            Self::TicketHeld => f.write_str("a ticket for this election is already held"),
            Self::ManifestMismatch => f.write_str(
                "the manifest or ballot is not the one this election was registered with",
            ),
            Self::BallotInvalid(e) => write!(f, "the ballot does not answer the manifest: {e}"),
            Self::SmallGroupNotConfirmed => f.write_str(
                "the election is a small group vote, whose ballots are not secret from its small \
                 group: tell the member so, and send smallGroupConfirmed only once they have \
                 confirmed it for this election (VTI-VOT-067)",
            ),
            Self::NotOpen => f.write_str("voting is not open"),
            Self::ReceiptInvalid(e) => write!(f, "the receipt is not this voter's: {e}"),
            Self::ReceiptUnchecked { why, .. } => f.write_str(why),
            Self::EvidenceInvalid(e) => write!(f, "the inclusion evidence does not verify: {e}"),
            Self::WrongLevel => f.write_str(
                "the manifest's level is open: an open ballot is cast with vta/pcs/vote",
            ),
            Self::TrusteeReadAgain { why, .. } => f.write_str(why),
            Self::ElectionKeyInvalid(e) => write!(f, "the election key does not hold together: {e}"),
            Self::TrusteeNotHeld(did) => write!(
                f,
                "this agent holds no authentication key of {did} that you may act as, so it \
                 cannot act as that trustee"
            ),
            Self::NotTrustee => f.write_str("the manifest does not name this DID as a trustee"),
            Self::CeremonyInvalid(e) => write!(f, "the ceremony's signed steps do not hold: {e}"),
            Self::CeremonyChanged => f.write_str(
                "the transport keys are not the ones this trustee first dealt to",
            ),
            Self::NoComplaint => {
                f.write_str("no confirmation in the ceremony complains of this trustee for that recipient")
            }
            Self::AuthorizationInvalid(e) => {
                write!(f, "the community's decryption authorization does not hold: {e}")
            }
            Self::AlreadyDecrypted => {
                f.write_str("this trustee has already decrypted another authorized set of targets")
            }
            Self::RulesNotStated => f.write_str(
                "the manifest carries no text, so its digest does not say which rules the election \
                 runs under: name the crowdFloor it was registered with, or, for one registered \
                 before voting/election/register/0.5, enrol with vta/pcs/trustee/enrol/0.4",
            ),
            Self::BelowCrowdFloor(e) => write!(f, "nothing of this election is decrypted: {e}"),
            Self::BelowTextThreshold(e) => write!(f, "nothing of this election is decrypted: {e}"),
            Self::KeyMismatch => f.write_str(
                "the election key's verification key for this trustee is not the share computed here",
            ),
            Self::NoDealing => f.write_str("this engine has not dealt for this trustee and election"),
            Self::KeyNotHeld => f.write_str("this engine holds no key share for this trustee and election"),
            Self::BoundKeyNotFound(why) => write!(
                f,
                "no key this agent can derive for the context has that identifier ({why}); ask \
                 the community's administrators to reset your binding"
            ),
            Self::HeldInAnotherContext(ctx) => write!(
                f,
                "a vetter engine for this community with that identifier is in context {ctx}; \
                 vet from that context — a key cannot move between contexts"
            ),
            Self::EngineEnrolled => f.write_str(
                "the engine's current key holds a class credential, tokens or attestations from \
                 the community, and a key a community has issued to is never replaced",
            ),
            Self::MemberUnknown(did) => write!(
                f,
                "this agent holds no authentication key of {did} that you may act as, or its \
                 events engine for this community is another member's"
            ),
            Self::ClassNotOffered(c) => write!(f, "the community does not offer {c} to you now"),
            Self::NoEnrolmentPending => {
                f.write_str("no enrolment is in flight for what the community answered")
            }
            Self::PreCredentialInvalid(e) => {
                write!(f, "the community's answer does not unblind: {e}")
            }
            Self::NoCredential => f.write_str(
                "no class credential held is for a live class of this event: enrol for this \
                 period first",
            ),
            Self::PersonaUnknown(did) => write!(
                f,
                "this agent holds no authentication key of {did} that you may act as"
            ),
            Self::OperationInvalid(e) => write!(f, "the operation cannot be built: {e}"),
            Self::NotAnonymous => f.write_str(
                "the board's event is not anonymous: post with the board's ordinary tasks",
            ),
            Self::NotAnonymousForm => f.write_str(
                "the form is not anonymous: answer it with vtc/events/feedback/answer",
            ),
            Self::App(e) => write!(f, "{e}"),
        }
    }
}

pub(super) type Result<T> = std::result::Result<T, PcsError>;

/// Whether a voting task's version was made before `voting/_shared/0.5` or with it. It says how
/// the manifest's digest is taken from the request: the earlier versions have one rule, over the
/// whole manifest, and the later ones use the rule recorded for the election. It never says which
/// rules the election runs under, which its record holds (CONVENTIONS §10).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaskVersion {
    Earlier,
    V0_5,
}

impl TaskVersion {
    /// The rules a request at this version reads the manifest by, for an election recorded under
    /// `recorded`.
    pub(super) fn reads_by(self, recorded: RuleSet) -> RuleSet {
        match self {
            Self::Earlier => RuleSet::Earlier,
            Self::V0_5 => recorded,
        }
    }
}

/// A manifest's digest as first recorded, and the rule it was taken by.
pub(super) struct ManifestDigest {
    pub digest: [u8; 32],
    /// Over the projection without text (CONVENTIONS §10.1); otherwise over the whole manifest, the
    /// rule of an election registered before `voting/election/register/0.5`.
    pub projection: bool,
    /// Whether the two rules give this manifest the same digest: it carries no text.
    pub ambiguous: bool,
}

/// The digest to record an election by (voter/register/0.6 item 6, trustee/enrol/0.5 item 4): the
/// projection's, or the whole manifest's where that is the one `named`.
///
/// # Errors
/// [`PcsError::ManifestMismatch`] if `named` is neither.
pub(super) fn digest_to_record(manifest: &Value, named: Option<&str>) -> Result<ManifestDigest> {
    let bad = |e: rules::RuleError| PcsError::App(AppError::Validation(format!("manifest: {e}")));
    let projected =
        rules::manifest_digest(&rule_set::project(manifest).map_err(bad)?).map_err(bad)?;
    let whole = rules::manifest_digest(manifest).map_err(bad)?;
    let as_projection = |projection| ManifestDigest {
        digest: if projection { projected } else { whole },
        projection,
        ambiguous: projected == whole,
    };
    let Some(named) = named else {
        return Ok(as_projection(true));
    };
    match rules::digest_from_multibase(named) {
        Some(d) if d == projected => Ok(as_projection(true)),
        Some(d) if d == whole => Ok(as_projection(false)),
        _ => Err(PcsError::ManifestMismatch),
    }
}

/// Serialise engine read-modify-writes. One lock for the engine: its traffic is a person's
/// pace (a session, a drip a few times a day), and an interleaved write would lose a token or
/// an attestation.
static WRITE_LOCK: LazyLock<Mutex<()>> = LazyLock::new(|| Mutex::new(()));

pub(super) async fn write_lock() -> MutexGuard<'static, ()> {
    WRITE_LOCK.lock().await
}

// ─── Records ─────────────────────────────────────────────────────────────────

/// A vetter engine's public record: everything but the secret state.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VetterRecord {
    pub context_id: String,
    pub community: String,
    pub member_did: String,
    pub suite: String,
    /// The derivation path of the vetter's key, under the context's base.
    pub path: String,
    /// The seed generation the key and the KEK are derived from.
    pub seed_id: u32,
    /// The vetter's PCS identifier — public.
    pub id: String,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub created_at: SystemTime,
}

/// An applicant engine's public record.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApplicationRecord {
    pub application_id: String,
    pub context_id: String,
    pub community: String,
    pub join_did: String,
    pub suite: String,
    pub path: String,
    pub seed_id: u32,
    pub id: String,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub created_at: SystemTime,
}

/// A vetter engine's secret state. The snapshot's `usk` is always empty at rest.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct VetterState {
    snapshot: VetterSnapshot,
    /// Enrolments in flight: class label → the multibase of the blinding state that unblinds
    /// the community's answer. As secret as the key.
    #[serde(default)]
    enrolments: BTreeMap<String, String>,
}

/// An applicant engine's secret state.
#[derive(Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct ApplicantState {
    /// The vetter label the application lives under: its helper key is the one its identifier
    /// is under.
    #[serde(default)]
    label: String,
    held: Vec<HeldAttestation>,
}

pub(crate) fn vetter_key(context_id: &str, community: &str) -> String {
    let mut h = Sha256::new();
    h.update(context_id.as_bytes());
    h.update([0]);
    h.update(community.as_bytes());
    format!("vetter:{}", hex::encode(h.finalize()))
}

fn app_key(application_id: &str) -> String {
    format!("app:{application_id}")
}

/// Who asked, and over which channel: what a custody refusal is audited against.
pub struct Caller<'a> {
    pub auth: &'a crate::auth::AuthClaims,
    pub did: &'a str,
    pub channel: &'a str,
}

pub(super) async fn load_secret_json<T: serde::de::DeserializeOwned>(
    state: &PcsDeps<'_>,
    key: &str,
    key_type: &str,
    seed_id: u32,
) -> Result<T> {
    let bytes = state
        .key_engine
        .imported_secret_under(state.pcs_engine_ks, state.keys_ks, seed_id, key, key_type)
        .await?;
    serde_json::from_slice(&bytes).map_err(|e| {
        AppError::Internal(format!("stored PCS engine state is unreadable: {e}")).into()
    })
}

pub(super) async fn store_secret_json<T: Serialize>(
    state: &PcsDeps<'_>,
    key: &str,
    key_type: &str,
    seed_id: u32,
    value: &T,
) -> Result<()> {
    let bytes = Zeroizing::new(
        serde_json::to_vec(value)
            .map_err(|e| AppError::Internal(format!("serialise PCS engine state: {e}")))?,
    );
    state
        .key_engine
        .store_imported_secret_under(
            state.pcs_engine_ks,
            state.keys_ks,
            seed_id,
            key,
            key_type,
            &bytes,
        )
        .await?;
    Ok(())
}

// ─── Parameters ──────────────────────────────────────────────────────────────

/// The community's published parameters, read and checked: the suite this build implements,
/// keys that decode.
pub fn community_params(community: &str, published: &Value) -> Result<CommunityParams> {
    let s = |k: &str| published.get(k).and_then(Value::as_str).unwrap_or_default();
    let labels = |k: &str| -> Vec<String> {
        published
            .get(k)
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default()
    };
    let suite = s("suite");
    if suite != SUITE {
        return Err(PcsError::UnsupportedSuite(suite.to_string()));
    }
    let drip = published
        .get("dripPerTick")
        .and_then(Value::as_u64)
        .and_then(|d| usize::try_from(d).ok())
        .unwrap_or(1);
    CommunityParams::published(
        community,
        s("helperKey"),
        s("tokenKey"),
        labels("vetterLabels"),
        labels("tokenLabels"),
        drip,
    )
    .map_err(|e| PcsError::ParametersInvalid(e.to_string()))
}

pub(super) fn proto(e: ProtoError) -> PcsError {
    PcsError::App(AppError::Internal(format!("PCS engine: {e}")))
}

// ─── Key derivation ──────────────────────────────────────────────────────────

/// Allocate a fresh path under the context's base, for a new member key. The counter is the
/// one key records use, so no record is ever given this path.
pub(super) async fn allocate_member_path(
    state: &PcsDeps<'_>,
    context_id: &str,
) -> Result<(String, u32)> {
    let ctx = crate::contexts::get_context(state.contexts_ks, context_id)
        .await?
        .ok_or(PcsError::NotFound)?;
    let path = vta_keys::paths::allocate_path(state.keys_ks, &ctx.base_path).await?;
    let seed_id = vta_keys::seeds::get_active_seed_id(state.keys_ks)
        .await
        .map_err(|e| AppError::Internal(format!("active seed id: {e}")))?;
    Ok((path, seed_id))
}

pub(super) async fn member_seed(
    state: &PcsDeps<'_>,
    caller: &Caller<'_>,
    context_id: &str,
    path: &str,
    seed_id: u32,
) -> Result<Zeroizing<[u8; 32]>> {
    Ok(super::key_custody::derive_pcs_member_seed(
        state.contexts_ks,
        state.keys_ks,
        state.key_engine,
        state.audit_sink,
        caller.did,
        context_id,
        path,
        Some(seed_id),
        caller.channel,
    )
    .await?)
}

// ─── Vetter ──────────────────────────────────────────────────────────────────

/// A loaded vetter engine with its record and the state that is not in the engine.
struct LoadedVetter {
    record: VetterRecord,
    engine: VetterEngine,
    enrolments: BTreeMap<String, String>,
}

async fn vetter_record(
    state: &PcsDeps<'_>,
    context_id: &str,
    community: &str,
) -> Result<Option<VetterRecord>> {
    Ok(state
        .pcs_engine_ks
        .get(vetter_key(context_id, community))
        .await?)
}

async fn load_vetter_state(state: &PcsDeps<'_>, record: &VetterRecord) -> Result<VetterState> {
    load_secret_json(
        state,
        &vetter_key(&record.context_id, &record.community),
        VETTER_STATE_TYPE,
        record.seed_id,
    )
    .await
}

async fn load_vetter(
    state: &PcsDeps<'_>,
    caller: &Caller<'_>,
    record: VetterRecord,
) -> Result<LoadedVetter> {
    let mut st = load_vetter_state(state, &record).await?;
    let seed = member_seed(
        state,
        caller,
        &record.context_id,
        &record.path,
        record.seed_id,
    )
    .await?;
    let usk = member_key_from_seed(&record.community, &seed).map_err(proto)?;
    st.snapshot = st.snapshot.with_key(&usk).map_err(proto)?;
    let engine = VetterEngine::restore(&st.snapshot).map_err(proto)?;
    Ok(LoadedVetter {
        record,
        engine,
        enrolments: st.enrolments,
    })
}

async fn save_vetter(state: &PcsDeps<'_>, v: &LoadedVetter) -> Result<()> {
    let snapshot = v.engine.snapshot().map_err(proto)?.without_key();
    store_secret_json(
        state,
        &vetter_key(&v.record.context_id, &v.record.community),
        VETTER_STATE_TYPE,
        v.record.seed_id,
        &VetterState {
            snapshot,
            enrolments: v.enrolments.clone(),
        },
    )
    .await
}

/// The wire summary of a vetter engine: labels and counts, never its key, credentials or
/// tokens.
fn vetter_summary(
    record: &VetterRecord,
    snap: &VetterSnapshot,
    enrolments: &BTreeMap<String, String>,
) -> Value {
    let mut enrolled: Vec<String> = snap.credentials.keys().cloned().collect();
    enrolled.sort_unstable_by(|a, b| b.cmp(a));
    let draws: Vec<Value> = snap
        .pending
        .iter()
        .map(|p| json!({ "label": p.label, "tick": p.tick }))
        .collect();
    json!({
        "contextId": record.context_id,
        "community": record.community,
        "memberDid": record.member_did,
        "suite": record.suite,
        "id": record.id,
        "enrolledLabels": enrolled,
        "pendingLabels": enrolments.keys().collect::<Vec<_>>(),
        "tokensFree": snap.tokens.len(),
        "tokensHeld": snap.tokens.len(),
        "drawsInFlight": draws,
        "attested": snap.log.len(),
    })
}

fn loaded_summary(v: &LoadedVetter) -> Result<Value> {
    let snap = v.engine.snapshot().map_err(proto)?;
    Ok(vetter_summary(&v.record, &snap, &v.enrolments))
}

/// `vta/pcs/root-request`: the blinded enrolment request for `label`, creating the vetter
/// engine on first use.
pub async fn root_request(
    state: &PcsDeps<'_>,
    caller: &Caller<'_>,
    context_id: &str,
    community: &str,
    member_did: &str,
    published: &Value,
    label: &str,
) -> Result<Value> {
    let params = community_params(community, published)?;
    if !params.vetter_labels().iter().any(|l| l == label) {
        return Err(PcsError::LabelNotLive(label.to_string()));
    }
    let _guard = write_lock().await;
    let mut v = match vetter_record(state, context_id, community).await? {
        Some(record) if record.member_did != member_did => return Err(PcsError::MemberMismatch),
        Some(record) => load_vetter(state, caller, record).await?,
        None => {
            let (path, seed_id) = allocate_member_path(state, context_id).await?;
            let seed = member_seed(state, caller, context_id, &path, seed_id).await?;
            let engine =
                VetterEngine::enrol_from_seed(member_did, &params, &seed).map_err(proto)?;
            let record = VetterRecord {
                context_id: context_id.to_string(),
                community: community.to_string(),
                member_did: member_did.to_string(),
                suite: SUITE.to_string(),
                path,
                seed_id,
                id: String::new(),
                created_at: crate::clock::now(),
            };
            LoadedVetter {
                record,
                engine,
                enrolments: BTreeMap::new(),
            }
        }
    };
    let mut rng = vti_vetting_pcs::rand::rngs::OsRng;
    let (wire, blinding) = v
        .engine
        .enrolment_request(&params, label, &mut rng)
        .map_err(proto)?;
    // The identifier the community will bind: this period's, with the period's key
    // (`BindingRef`), so that a recovery can search for it.
    v.record.id = BindingRef {
        label: label.to_string(),
        hvk: params.hvk(label).map_err(proto)?.vk().clone(),
        id: point_from_text(&wire.id).map_err(proto)?,
    }
    .to_text()
    .map_err(proto)?;
    state
        .pcs_engine_ks
        .insert(vetter_key(context_id, community), &v.record)
        .await?;
    let blinding = blinding
        .to_bytes()
        .map_err(|e| proto(ProtoError::from(e)))?;
    v.enrolments.insert(
        label.to_string(),
        predicate_credential_system::serialization::to_multibase(&blinding),
    );
    save_vetter(state, &v).await?;
    Ok(serde_json::to_value(&wire).map_err(|e| AppError::Internal(e.to_string()))?)
}

/// `vta/pcs/root-accept`: unblind the community's answer into the vetter's class credential.
pub async fn root_accept(
    state: &PcsDeps<'_>,
    caller: &Caller<'_>,
    context_id: &str,
    community: &str,
    published: &Value,
    label: &str,
    pre_credential: &str,
) -> Result<Value> {
    let params = community_params(community, published)?;
    let _guard = write_lock().await;
    let record = vetter_record(state, context_id, community)
        .await?
        .ok_or(PcsError::NotFound)?;
    let mut v = load_vetter(state, caller, record).await?;
    let Some(encoded) = v.enrolments.get(label).cloned() else {
        return Err(PcsError::NoRequestInFlight);
    };
    let bytes = Zeroizing::new(
        vti_vetting_pcs::scheme::bytes_from_text(&encoded, vti_vetting_pcs::scheme::MAX_LIST_LEN)
            .map_err(proto)?,
    );
    let blinding: EnrolmentBlinding =
        predicate_credential_system::serialization::from_bytes(&bytes)
            .map_err(|e| proto(ProtoError::from(e)))?;
    v.engine
        .accept_enrolment(
            &params,
            &RootCredentialWire {
                label: label.to_string(),
                pre_credential: pre_credential.to_string(),
            },
            blinding,
        )
        .map_err(|e| PcsError::CredentialInvalid(e.to_string()))?;
    v.enrolments.remove(label);
    save_vetter(state, &v).await?;
    loaded_summary(&v)
}

/// `vta/pcs/tokens/request`: one draw of the drip, recorded as in flight.
#[allow(clippy::too_many_arguments)]
pub async fn tokens_request(
    state: &PcsDeps<'_>,
    caller: &Caller<'_>,
    context_id: &str,
    community: &str,
    published: &Value,
    label: &str,
    tick: u32,
    count: usize,
) -> Result<Value> {
    let params = community_params(community, published)?;
    if !params.tokens().live_labels().contains(label) {
        return Err(PcsError::LabelNotLive(label.to_string()));
    }
    if count > params.drip_per_tick() {
        return Err(PcsError::CountExceedsDrip {
            asked: count,
            drip: params.drip_per_tick(),
        });
    }
    let _guard = write_lock().await;
    let record = vetter_record(state, context_id, community)
        .await?
        .ok_or(PcsError::NotFound)?;
    let mut v = load_vetter(state, caller, record).await?;
    if v.engine
        .draws_in_flight()
        .iter()
        .any(|(l, t)| l == label && *t == tick)
    {
        return Err(PcsError::AlreadyInFlight);
    }
    let mut rng = vti_vetting_pcs::rand::rngs::OsRng;
    let wire = v
        .engine
        .drip_request(&params, tick, label, count, &mut rng)
        .map_err(proto)?;
    save_vetter(state, &v).await?;
    Ok(serde_json::to_value(&wire).map_err(|e| AppError::Internal(e.to_string()))?)
}

/// `vta/pcs/tokens/accept`: take the community's answer to a draw into the wallet.
pub async fn tokens_accept(
    state: &PcsDeps<'_>,
    caller: &Caller<'_>,
    context_id: &str,
    community: &str,
    published: &Value,
    answer: TokenBatchWire,
) -> Result<(usize, Value)> {
    let params = community_params(community, published)?;
    let _guard = write_lock().await;
    let record = vetter_record(state, context_id, community)
        .await?
        .ok_or(PcsError::NotFound)?;
    let mut v = load_vetter(state, caller, record).await?;
    if !v
        .engine
        .draws_in_flight()
        .iter()
        .any(|(l, t)| *l == answer.label && *t == answer.tick)
    {
        return Err(PcsError::NoDrawInFlight);
    }
    // On a refusal nothing is saved, so the draw stays in flight at rest, as the
    // specification asks: a correct answer can still be taken.
    let received = v
        .engine
        .accept_drip(&params, &answer)
        .map_err(|e| PcsError::TokensInvalid(e.to_string()))?;
    save_vetter(state, &v).await?;
    Ok((received, loaded_summary(&v)?))
}

/// `vta/pcs/tokens/abandon`: discard a draw the community refused. Needs no parameters and no
/// key: it edits the stored state alone.
pub async fn tokens_abandon(
    state: &PcsDeps<'_>,
    context_id: &str,
    community: &str,
    label: &str,
    tick: u32,
) -> Result<Value> {
    let _guard = write_lock().await;
    let record = vetter_record(state, context_id, community)
        .await?
        .ok_or(PcsError::NotFound)?;
    let mut st = load_vetter_state(state, &record).await?;
    let before = st.snapshot.pending.len();
    st.snapshot
        .pending
        .retain(|p| !(p.label == label && p.tick == tick));
    if st.snapshot.pending.len() == before {
        return Err(PcsError::NoDrawInFlight);
    }
    store_secret_json(
        state,
        &vetter_key(context_id, community),
        VETTER_STATE_TYPE,
        record.seed_id,
        &st,
    )
    .await?;
    Ok(vetter_summary(&record, &st.snapshot, &st.enrolments))
}

/// `vta/pcs/attest`: spend a token and attest for `applicant_id`. Returns the attestation in
/// its wire form (`vetting/attestation/0.1`, without `ext`).
#[allow(clippy::too_many_arguments)]
pub async fn attest(
    state: &PcsDeps<'_>,
    caller: &Caller<'_>,
    context_id: &str,
    community: &str,
    published: &Value,
    applicant_id: &str,
    meta: StatementMeta,
    prefer_label: Option<&str>,
) -> Result<Value> {
    let params = community_params(community, published)?;
    if meta.community != community {
        return Err(PcsError::CommunityMismatch);
    }
    let applicant =
        ApplicantRef::from_text(applicant_id).map_err(|_| PcsError::ApplicantInvalid)?;
    let _guard = write_lock().await;
    let record = vetter_record(state, context_id, community)
        .await?
        .ok_or(PcsError::NotFound)?;
    let mut v = load_vetter(state, caller, record).await?;
    // Enrolment before a token is reserved: a vetter with no live credential has nothing to
    // attest under, and "no token" would send it to wait for a drip that cannot help.
    let snap = v.engine.snapshot().map_err(proto)?;
    let enrolled = params
        .vetter_labels()
        .iter()
        .any(|l| snap.credentials.contains_key(l));
    if !enrolled {
        return Err(PcsError::NotEnrolled);
    }
    let preferred = prefer_label.filter(|l| params.tokens().live_labels().contains(*l));
    let reservation = v.engine.accept(preferred, 0).map_err(|e| match e {
        ProtoError::AtCapacity { .. } => PcsError::NoToken,
        other => proto(other),
    })?;
    let mut rng = vti_vetting_pcs::rand::rngs::OsRng;
    let attestation = match v
        .engine
        .attest(&params, &reservation, &applicant, meta, &mut rng)
    {
        Ok(a) => a,
        Err(ProtoError::NoLiveCredential | ProtoError::NoCredentialForPeriod(_)) => {
            v.engine.decline(&reservation);
            return Err(PcsError::NotEnrolled);
        }
        Err(ProtoError::AtCapacity { .. }) => return Err(PcsError::NoToken),
        Err(ProtoError::PeriodNotLive(_) | ProtoError::Pcs(_)) => {
            v.engine.decline(&reservation);
            return Err(PcsError::ApplicantInvalid);
        }
        Err(e) => return Err(proto(e)),
    };
    save_vetter(state, &v).await?;
    let held = HeldAttestation::of(&attestation).map_err(proto)?;
    Ok(attestation_wire(&held))
}

/// `vta/pcs/vetter/show`. Reads stored state alone: no key is derived.
pub async fn vetter_show(state: &PcsDeps<'_>, context_id: &str, community: &str) -> Result<Value> {
    let record = vetter_record(state, context_id, community)
        .await?
        .ok_or(PcsError::NotFound)?;
    let st = load_vetter_state(state, &record).await?;
    Ok(vetter_summary(&record, &st.snapshot, &st.enrolments))
}

/// Key prefixes of the records in the `pcs_engine` keyspace that name a member key's path.
const KEYED_RECORD_PREFIXES: &[&str] = &["vetter:", "app:", "voter:", "trustee:"];

/// Remove every engine record of `context_id` — vetter, applicant, voter and
/// trustee — with the wrapped state beside each, returning how many records
/// went.
///
/// For a context deletion. Each record names the context its key is derived
/// under, and its key is a digest of that context id (or, for an applicant, an
/// application id), so a context created again under the same id finds the old
/// ones: a vetter pinned to the old member DID refuses the new one with
/// `memberMismatch`, and every record names a path under the *old* context's
/// base, which the new context does not have. The keys go with their records,
/// as [`delete_application`] and the voter sweep say: never stored, and
/// nothing names their paths any more.
///
/// The keys are hashed, so this scans each record prefix and matches the
/// record's own `contextId`. A row this build cannot read is left alone, for an
/// operator, never guessed at.
pub async fn purge_context(
    ks: &vti_common::store::KeyspaceHandle,
    context_id: &str,
) -> std::result::Result<usize, AppError> {
    let _guard = write_lock().await;
    let mut removed = 0;
    for prefix in KEYED_RECORD_PREFIXES {
        for (key, raw) in ks.prefix_iter_raw(*prefix).await? {
            let Ok(record) = serde_json::from_slice::<Value>(&raw) else {
                continue;
            };
            if record.get("contextId").and_then(Value::as_str) != Some(context_id) {
                continue;
            }
            let key = String::from_utf8_lossy(&key).into_owned();
            // The wrapped state is stored under the record's own key; a voter
            // keeps its casts and receipts apart, under a second one.
            vta_keys::imported::delete_secret(ks, &key).await?;
            if *prefix == "voter:" {
                vta_keys::imported::delete_secret(ks, &super::pcs_voter::casts_key(&key)).await?;
            }
            ks.remove(key).await?;
            removed += 1;
        }
    }
    Ok(removed)
}

/// The paths every PCS engine record names: keys that already serve an engine, which a
/// recovery must not hand to another one. A member's identifier is a function of its seed alone
/// (not of the community), so a key serving two engines would show one identifier to two
/// parties — an applicant's key turned vetter's would link the two roles.
async fn paths_held(state: &PcsDeps<'_>) -> Result<std::collections::HashSet<String>> {
    let mut held = std::collections::HashSet::new();
    for prefix in KEYED_RECORD_PREFIXES {
        for (_, raw) in state.pcs_engine_ks.prefix_iter_raw(*prefix).await? {
            if let Some(path) = serde_json::from_slice::<Value>(&raw)
                .ok()
                .and_then(|v| v.get("path").and_then(Value::as_str).map(str::to_string))
            {
                held.insert(path);
            }
        }
    }
    Ok(held)
}

/// The vetter engine for `community` with identifier `id` in a context other than
/// `context_id` that the caller may act in, if there is one.
async fn vetter_elsewhere(
    state: &PcsDeps<'_>,
    context_id: &str,
    community: &str,
    id: &vti_vetting_pcs::scheme::Id,
    may_act_in: &impl Fn(&str) -> bool,
) -> Result<Option<String>> {
    for (_, raw) in state.pcs_engine_ks.prefix_iter_raw("vetter:").await? {
        let Ok(r) = serde_json::from_slice::<VetterRecord>(&raw) else {
            continue;
        };
        if r.community == community
            && r.context_id != context_id
            && BindingRef::from_text(&r.id).is_ok_and(|b| b.id == *id)
            && may_act_in(&r.context_id)
        {
            return Ok(Some(r.context_id));
        }
    }
    Ok(None)
}

/// `vta/pcs/vetter/recover`: make the key the community bound the member to the engine's key
/// again, when the engine record that named it was lost or replaced. Returns whether the key
/// changed, and the engine's summary.
///
/// The search covers every path the context's counter has handed out, under every seed
/// generation still held, less the paths other engines hold, through
/// [`key_custody::search_pcs_member_keys`](super::key_custody::search_pcs_member_keys) — bounded
/// by [`vta_keys::custody::PCS_SEARCH_MAX_DERIVATIONS`]. No other context's keys are derived.
/// Nothing here logs, audits or returns a key, a seed or a path.
#[allow(clippy::too_many_arguments)]
pub async fn vetter_recover(
    state: &PcsDeps<'_>,
    caller: &Caller<'_>,
    context_id: &str,
    community: &str,
    member_did: &str,
    bound_id: &str,
    may_act_in: impl Fn(&str) -> bool,
) -> Result<(bool, Value)> {
    // A string the schema admits but that is no binding is no key's identifier. The binding
    // names the period's key, under which the identifier is searched for (`BindingRef`).
    let binding = BindingRef::from_text(bound_id)
        .map_err(|_| PcsError::BoundKeyNotFound("boundId is not a PCS binding".to_string()))?;
    let bound = binding.id;
    let _guard = write_lock().await;
    let existing = vetter_record(state, context_id, community).await?;
    if let Some(record) = &existing {
        // Rule 2.
        if record.member_did != member_did {
            return Err(PcsError::MemberMismatch);
        }
        let st = load_vetter_state(state, record).await?;
        // Rule 3: already the bound key.
        if BindingRef::from_text(&record.id).is_ok_and(|b| b.id == bound) {
            return Ok((false, vetter_summary(record, &st.snapshot, &st.enrolments)));
        }
        // Rule 4: anything a community issued to the current key.
        let snap = &st.snapshot;
        if !snap.credentials.is_empty() || !snap.tokens.is_empty() || !snap.log.is_empty() {
            return Err(PcsError::EngineEnrolled);
        }
    }

    // Rule 7, checked first because it is a read: an identifier an engine in another context
    // holds was derived from that context's base, so this context's search cannot find it.
    if let Some(other) = vetter_elsewhere(state, context_id, community, &bound, &may_act_in).await?
    {
        return Err(PcsError::HeldInAnotherContext(other));
    }

    // Rule 5. A context that does not exist derives nothing.
    if crate::contexts::get_context(state.contexts_ks, context_id)
        .await?
        .is_none()
    {
        return Err(PcsError::BoundKeyNotFound(
            "the context does not exist".to_string(),
        ));
    }
    let ids = MemberIds::for_period(community, &binding.hvk).map_err(|_| {
        PcsError::BoundKeyNotFound("boundId names no helper key of this community".to_string())
    })?;
    let skip = paths_held(state).await?;
    let outcome = super::key_custody::search_pcs_member_keys(
        state.contexts_ks,
        state.keys_ks,
        state.key_engine,
        state.audit_sink,
        caller.did,
        context_id,
        &skip,
        move |seed| ids.id_from_seed(seed).is_ok_and(|id| id == bound),
        caller.channel,
    )
    .await?;
    let (path, seed_id) = match outcome {
        vta_keys::custody::PcsSearchOutcome::Found { path, seed_id } => (path, seed_id),
        vta_keys::custody::PcsSearchOutcome::NotFound { derived } => {
            return Err(PcsError::BoundKeyNotFound(format!(
                "searched all {derived} keys derivable for the context"
            )));
        }
        vta_keys::custody::PcsSearchOutcome::TooMany { candidates } => {
            return Err(PcsError::BoundKeyNotFound(format!(
                "the context has {candidates} candidate keys, more than the {} this agent \
                 searches; none was searched",
                vta_keys::custody::PCS_SEARCH_MAX_DERIVATIONS
            )));
        }
    };

    // Rule 6: the found key replaces the engine's, and the state held under the replaced key
    // (enrolments and draws in flight — rule 4 established there is nothing else) goes with it.
    let record = VetterRecord {
        context_id: context_id.to_string(),
        community: community.to_string(),
        member_did: member_did.to_string(),
        suite: SUITE.to_string(),
        path,
        seed_id,
        id: bound_id.to_string(),
        created_at: existing
            .as_ref()
            .map_or_else(crate::clock::now, |r| r.created_at),
    };
    let st = VetterState {
        snapshot: VetterSnapshot::without_keys(member_did),
        enrolments: BTreeMap::new(),
    };
    let key = vetter_key(context_id, community);
    store_secret_json(state, &key, VETTER_STATE_TYPE, record.seed_id, &st).await?;
    state.pcs_engine_ks.insert(key, &record).await?;
    Ok((true, vetter_summary(&record, &st.snapshot, &st.enrolments)))
}

// ─── Applicant ───────────────────────────────────────────────────────────────

/// An attestation in its wire form (`vetting/attestation/0.1` without `ext`).
fn attestation_wire(held: &HeldAttestation) -> Value {
    json!({
        "suite": SUITE,
        "attestation": held.attestation,
        "meta": held.meta,
        "token": {
            "label": held.token_label,
            "serial": held.token_serial,
            "shown": held.token_shown,
        },
    })
}

/// The inverse of [`attestation_wire`].
fn held_from_wire(wire: &Value) -> Result<HeldAttestation> {
    let suite = wire
        .get("suite")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if suite != SUITE {
        return Err(PcsError::UnsupportedSuite(suite.to_string()));
    }
    let t = |k: &str| {
        wire.pointer(&format!("/token/{k}"))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string()
    };
    let meta: StatementMeta = serde_json::from_value(wire.get("meta").cloned().unwrap_or_default())
        .map_err(|e| PcsError::AttestationInvalid(e.to_string()))?;
    Ok(HeldAttestation {
        attestation: wire
            .get("attestation")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string(),
        meta,
        token_label: t("label"),
        token_serial: t("serial"),
        token_shown: t("shown"),
    })
}

fn application_summary(record: &ApplicationRecord, held: &[HeldAttestation]) -> Value {
    json!({
        "applicationId": record.application_id,
        "contextId": record.context_id,
        "community": record.community,
        "joinDid": record.join_did,
        "suite": record.suite,
        "id": record.id,
        "attestations": held.iter().map(|h| &h.meta).collect::<Vec<_>>(),
        "createdAt": crate::clock::rfc3339_secs(record.created_at),
    })
}

/// The application with this handle, if the caller may see it. A handle in a context the caller
/// has no standing in reads as absent, so a refusal does not confirm that it exists.
pub async fn application_record(
    state: &PcsDeps<'_>,
    application_id: &str,
    may_act_in: impl Fn(&str) -> bool,
) -> Result<ApplicationRecord> {
    let record: ApplicationRecord = state
        .pcs_engine_ks
        .get(app_key(application_id))
        .await?
        .ok_or(PcsError::NotFound)?;
    if !may_act_in(&record.context_id) {
        return Err(PcsError::NotFound);
    }
    Ok(record)
}

async fn load_applicant_state(
    state: &PcsDeps<'_>,
    record: &ApplicationRecord,
) -> Result<ApplicantState> {
    load_secret_json(
        state,
        &app_key(&record.application_id),
        APPLICANT_STATE_TYPE,
        record.seed_id,
    )
    .await
}

/// What an application is rebuilt from: its key, derived again from its seed, and its state.
/// The async half of [`load_applicant`]; nothing here borrows the community's parameters across
/// an await.
async fn load_applicant_parts(
    state: &PcsDeps<'_>,
    caller: &Caller<'_>,
    record: &ApplicationRecord,
) -> Result<(vti_vetting_pcs::scheme::Usk, ApplicantState)> {
    let st = load_applicant_state(state, record).await?;
    let seed = member_seed(
        state,
        caller,
        &record.context_id,
        &record.path,
        record.seed_id,
    )
    .await?;
    let usk = member_key_from_seed(&record.community, &seed).map_err(proto)?;
    Ok((usk, st))
}

/// The application's engine under the community's parameters.
fn load_applicant(
    record: &ApplicationRecord,
    params: &CommunityParams,
    usk: &vti_vetting_pcs::scheme::Usk,
    st: ApplicantState,
) -> Result<ApplicantEngine> {
    // The application lives in one period: once its key is no longer published, nothing it
    // holds can be proved any more.
    let hvk = params
        .hvk(&st.label)
        .map_err(|e| PcsError::ParametersInvalid(e.to_string()))?;
    let id = member_id(params.pcreds(), hvk, usk).map_err(proto)?;
    let mut snap = ApplicantSnapshot::new(usk, &st.label, &id, &record.join_did).map_err(proto)?;
    snap.held = st.held;
    ApplicantEngine::restore(&snap, params).map_err(proto)
}

async fn save_applicant(
    state: &PcsDeps<'_>,
    record: &ApplicationRecord,
    label: &str,
    held: Vec<HeldAttestation>,
) -> Result<()> {
    store_secret_json(
        state,
        &app_key(&record.application_id),
        APPLICANT_STATE_TYPE,
        record.seed_id,
        &ApplicantState {
            label: label.to_string(),
            held,
        },
    )
    .await
}

/// `vta/pcs/applications/create`.
pub async fn create_application(
    state: &PcsDeps<'_>,
    caller: &Caller<'_>,
    context_id: &str,
    community: &str,
    join_did: &str,
    published: &Value,
) -> Result<Value> {
    let params = community_params(community, published)?;
    let (path, seed_id) = allocate_member_path(state, context_id).await?;
    let seed = member_seed(state, caller, context_id, &path, seed_id).await?;
    let engine = ApplicantEngine::from_seed(&params, join_did, &seed).map_err(proto)?;
    let record = ApplicationRecord {
        application_id: uuid::Uuid::new_v4().to_string(),
        context_id: context_id.to_string(),
        community: community.to_string(),
        join_did: join_did.to_string(),
        suite: SUITE.to_string(),
        path,
        seed_id,
        // The application's attestation request, as every vetter receives it: the identifier
        // with its proof of ownership (`ApplicantRef`).
        id: engine
            .reference(&params)
            .and_then(|r| r.to_text())
            .map_err(proto)?,
        created_at: crate::clock::now(),
    };
    let _guard = write_lock().await;
    save_applicant(state, &record, engine.label(), Vec::new()).await?;
    state
        .pcs_engine_ks
        .insert(app_key(&record.application_id), &record)
        .await?;
    Ok(application_summary(&record, &[]))
}

/// `vta/pcs/applications/show`. Reads stored state alone: no key is derived.
pub async fn show_application(state: &PcsDeps<'_>, record: &ApplicationRecord) -> Result<Value> {
    let st = load_applicant_state(state, record).await?;
    Ok(application_summary(record, &st.held))
}

/// `vta/pcs/applications/delete`: the record and the wrapped state. The key goes with them —
/// it was never stored, and nothing names its path any more.
pub async fn delete_application(state: &PcsDeps<'_>, record: &ApplicationRecord) -> Result<()> {
    let _guard = write_lock().await;
    vta_keys::imported::delete_secret(state.pcs_engine_ks, &app_key(&record.application_id))
        .await?;
    state
        .pcs_engine_ks
        .remove(app_key(&record.application_id))
        .await?;
    Ok(())
}

/// `vta/pcs/verify-attestation`: check an attestation against the application and keep it,
/// replacing an earlier one from the same vetter. Returns the summary and the metadata taken.
pub async fn verify_attestation(
    state: &PcsDeps<'_>,
    caller: &Caller<'_>,
    record: &ApplicationRecord,
    published: &Value,
    attestation: &Value,
) -> Result<(Value, Value)> {
    let params = community_params(&record.community, published)?;
    let held = held_from_wire(attestation)?;
    if held.meta.community != record.community {
        return Err(PcsError::AttestationInvalid(
            "the attestation is for another community".into(),
        ));
    }
    let att = held
        .restore()
        .map_err(|e| PcsError::AttestationInvalid(e.to_string()))?;
    let _guard = write_lock().await;
    let (usk, st) = load_applicant_parts(state, caller, record).await?;
    let mut engine = load_applicant(record, &params, &usk, st)?;
    engine
        .replace(&params, att)
        .map_err(|e| PcsError::AttestationInvalid(e.to_string()))?;
    let snap = engine.snapshot().map_err(proto)?;
    save_applicant(state, record, &snap.label, snap.held.clone()).await?;
    let accepted =
        serde_json::to_value(&held.meta).map_err(|e| AppError::Internal(e.to_string()))?;
    Ok((application_summary(record, &snap.held), accepted))
}

/// `vta/pcs/prove`: the `extensions.hiddenVetting` member of a join submission.
pub async fn prove(
    state: &PcsDeps<'_>,
    caller: &Caller<'_>,
    record: &ApplicationRecord,
    published: &Value,
    requirements_digest: &str,
    challenge: &str,
) -> Result<Value> {
    let params = community_params(&record.community, published)?;
    let (usk, st) = load_applicant_parts(state, caller, record).await?;
    let engine = load_applicant(record, &params, &usk, st)?;
    if engine.usable(&params).map_err(proto)? == 0 {
        return Err(PcsError::NoUsableAttestation);
    }
    let mut rng = vti_vetting_pcs::rand::rngs::OsRng;
    let submission = engine
        .submit(&params, requirements_digest, challenge, &mut rng)
        .map_err(proto)?;
    let wire = SubmissionWire::from_submission(&submission).map_err(proto)?;
    Ok(serde_json::to_value(&wire).map_err(|e| AppError::Internal(e.to_string()))?)
}
