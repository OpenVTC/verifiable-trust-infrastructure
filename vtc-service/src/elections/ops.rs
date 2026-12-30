//! What the registrar does, apart from the wire: each `vtc/elections/*` rule over the records,
//! the registrar key and the link to the ballot box. The task handlers
//! (`trust_tasks::election_tasks`) map these errors to each task's declared codes.

use crate::clock;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use hkdf::Hkdf;
use serde_json::{Value, json};
use sha2::Sha256;
use vti_specs::voting::election::register::v0_4::Manifest;
use vti_voting::{
    election::{Election, ElectionId},
    registrar::Registrar,
    rule_set::RuleSet,
    rules::{self, RuleError},
    steps::ProvenRequests,
};

use super::link::{BallotBoxChannel, BoxAnswer, LinkError};
use super::presentation::{Check, Outcome};
use super::roll;
use super::store::{
    self, BoxContact, BoxTrouble, Delivery, ElectionRecord, RollParty, Standing, TicketIssued,
};
use crate::error::AppError;
use crate::server::AppState;

/// HKDF info for the voting registrar's secret. Versioned: changing it changes the community's
/// voting key, and every ticket of an open election stops verifying.
const KEY_INFO: &[u8] = b"vtc-voting-pcs-secret/v1";

/// The rules every election here runs under: this VTC registers none under
/// `voting/election/register/0.5`. An audit by these refuses a board that holds one's entries.
const REGISTERED_UNDER: RuleSet = RuleSet::Earlier;

/// The PCS suite every ticket is issued under (`VotingParameters.suite`).
pub const SUITE: &str = "ps-ddh-bls12381";

const SPEC: &str = "https://trusttasks.org/spec/";

/// This community's DID.
pub async fn community_did(state: &AppState) -> String {
    state
        .config
        .read()
        .await
        .vtc_did
        .clone()
        .unwrap_or_default()
}

/// The registrar: the voting helper key, derived from the master secret the credential signer
/// uses, with an info string of its own — so the hidden-vetting key and this one are unrelated,
/// and there is no second secret to provision or back up.
///
/// # Errors
/// [`AppError::Internal`] when the VTC holds no signing key yet.
pub async fn registrar(state: &AppState) -> Result<Arc<Registrar>, AppError> {
    let community = community_did(state).await;
    state
        .elections
        .registrar
        .get_or_try_init(|| async {
            let signer = state.credential_signer.as_ref().ok_or_else(|| {
                AppError::Internal(
                    "credential signer not initialised — cannot derive the voting key (run setup \
                     first)"
                        .into(),
                )
            })?;
            // The derivation root, not the current signing key: an open
            // election's voting key must survive a rotation of it.
            let master = signer.derivation_root().ok_or_else(|| {
                AppError::Internal("the credential signer holds no derivation root".into())
            })?;
            let mut secret = zeroize::Zeroizing::new([0u8; 32]);
            Hkdf::<Sha256>::new(None, master.as_bytes())
                .expand(KEY_INFO, secret.as_mut())
                .map_err(|e| AppError::Internal(format!("derive the voting secret: {e}")))?;
            Registrar::derive(&community, &secret)
                .map(Arc::new)
                .map_err(|e| AppError::Internal(format!("voting keys: {e}")))
        })
        .await
        .cloned()
}

/// The scheme's view of a stored election: the community, its identifier and its manifest
/// digest.
///
/// # Errors
/// [`AppError::Internal`] if the stored identifier or digest does not read.
pub async fn election_of_record(
    state: &AppState,
    rec: &ElectionRecord,
) -> Result<Election, AppError> {
    let digest = rules::digest_from_multibase(&rec.manifest_digest)
        .ok_or_else(|| AppError::Internal("a stored manifest digest does not decode".into()))?;
    Election::new(
        &community_did(state).await,
        ElectionId::new(&rec.election_id)
            .map_err(|e| AppError::Internal(format!("a stored election id: {e}")))?,
        digest,
    )
    .map_err(|e| AppError::Internal(format!("election: {e}")))
}

/// `VotingParameters`: what a member's agent takes a ticket to `rec` under (VTI-VOT-020). Under
/// `pcreds` every election has its own voting key (`vti_voting::scheme`), so these are the
/// election's.
///
/// # Errors
/// As [`registrar`] and [`election_of_record`].
pub async fn parameters(state: &AppState, rec: &ElectionRecord) -> Result<Value, AppError> {
    let reg = registrar(state).await?;
    let election = election_of_record(state, rec).await?;
    let key = reg
        .public_text(&election)
        .map_err(|e| AppError::Internal(format!("encode the voting key: {e}")))?;
    Ok(json!({ "suite": SUITE, "votingKey": key }))
}

/// `Disclosure` (VTI-VOT-090): generated from the manifest and the trusted ballot box's entry,
/// never written by hand. Under a credential roll it carries `rollCredential`: whose
/// membership credential counts, what that party is to the community, and that claiming a
/// ticket shows the community the claimant's membership of it. `memberOfName` is a group's name
/// only where the reader may know the group exists (VTI-DIR-070): to a manager, or for a group
/// every member may see.
pub async fn disclosure(state: &AppState, rec: &ElectionRecord, manager: bool) -> Value {
    let config = state.config.read().await;
    let (operator, same) = config.voting.trusted(&rec.ballot_box).map_or_else(
        // No longer trusted: still described, as its operator unknown and possibly this one.
        || ("unknown".to_string(), true),
        |b| (b.operator.clone(), b.same_operator),
    );
    let m = &rec.manifest;
    let mut d = json!({
        "ballotBox": rec.ballot_box,
        "ballotBoxOperator": operator,
        "sameOperator": same,
        "boardVisibility": m["board"]["visibility"],
        "auditors": m["board"]["auditors"],
        "revote": m["revote"],
        "coercionResistance": false,
    });
    if let Some(t) = m.get("trustees") {
        d["trustees"] = t.clone();
    }
    drop(config);
    if let (Some(member_of), Some(party)) = (rec.roll_member_of(), &rec.roll_party) {
        let mut rc = json!({
            "memberOf": member_of,
            "memberOfKind": party.kind(),
            "presenterDisclosed": true,
        });
        if let RollParty::CommunityGroup { group_id } = party
            && let Ok(Some(g)) = roll::group(state, group_id).await
            && (manager || g.visibility == crate::groups::Audience::Members)
            && !g.name.is_empty()
        {
            rc["memberOfName"] = json!(g.name);
        }
        d["rollCredential"] = rc;
    }
    d
}

// ─── who may see an election ─────────────────────────────────────────────

/// Whether the roll rule admits `did` now (VTI-VOT-021): an active member under `members` and
/// `membersAndListed`, a DID the manifest lists under `membersAndListed` and `listed`.
///
/// # Errors
/// A store failure.
pub async fn roll_admits(
    state: &AppState,
    rec: &ElectionRecord,
    did: &str,
) -> Result<bool, AppError> {
    let rule = rec.manifest["roll"]["rule"].as_str().unwrap_or_default();
    let listed = rec.manifest["roll"]["listed"]
        .as_array()
        .is_some_and(|l| l.iter().any(|d| d.as_str() == Some(did)));
    let members = matches!(rule, "members" | "membersAndListed");
    let lists = matches!(rule, "listed" | "membersAndListed");
    if lists && listed {
        return Ok(true);
    }
    if members {
        return Ok(crate::member_portal::active::active_member(state, did)
            .await?
            .is_some());
    }
    Ok(false)
}

/// Whether `did` may see `rec`: a manager sees every election, anyone else a registered one
/// whose roll admits them now (list items 1 – 2, show item 1).
///
/// # Errors
/// A store failure.
pub async fn may_see(
    state: &AppState,
    rec: &ElectionRecord,
    did: &str,
    manager: bool,
) -> Result<bool, AppError> {
    if manager {
        return Ok(true);
    }
    if !rec.is_registered() && rec.standing != Standing::Cancelled {
        return Ok(false);
    }
    // Under a credential roll the records say only who the roll could admit (VTI-VOT-015
    // items 2 – 3): never anyone, for a member party, but the party itself, and nobody for a
    // group the community no longer holds (VTI-VOT-029).
    if rec.roll_member_of().is_some() {
        return roll::records_could_admit(state, rec, did).await;
    }
    roll_admits(state, rec, did).await
}

/// Whether a reader who is not otherwise shown `rec` is shown it on `outcome` (show/0.6
/// Conformance item 8.3 – 8.4, VTI-VOT-015 item 3): only for a registered member-party election,
/// only on a presentation that passed, of a credential `roll.memberOf` itself issued, while that
/// party's own membership is active — decided from the community's own records.
///
/// # Errors
/// A store failure.
pub async fn presentation_admits(
    state: &AppState,
    rec: &ElectionRecord,
    outcome: Option<&Outcome>,
) -> Result<bool, AppError> {
    let Some(Outcome::Passed(p)) = outcome else {
        return Ok(false);
    };
    if !rec.is_member_party_election()
        || (!rec.is_registered() && rec.standing != Standing::Cancelled)
        || rec.roll_member_of() != Some(p.issuer.as_str())
    {
        return Ok(false);
    }
    roll::still_trusted(state, rec).await
}

// ─── create ──────────────────────────────────────────────────────────────

/// Why a creation was refused (create items 2 – 8).
#[derive(Debug)]
pub enum CreateError {
    InvalidManifest(String),
    UnsupportedSecrecy,
    CommunityMismatch,
    BallotBoxNotTrusted,
    /// A credential roll names a DID this community does not trust for one (VTI-VOT-026).
    RollUntrusted,
    ElectionExists,
    BallotBoxRefused {
        code: String,
        message: String,
    },
    /// The ballot box did not say whether it already holds the election: why.
    BallotBoxUnanswered(String),
    App(AppError),
}

impl From<AppError> for CreateError {
    fn from(e: AppError) -> Self {
        Self::App(e)
    }
}

/// A manifest that passed items 2 – 5: its typed form and digest.
pub struct CheckedManifest {
    pub manifest: Manifest,
    pub digest: [u8; 32],
    /// Under a credential roll, what `roll.memberOf` is to the community (item 6).
    pub roll_party: Option<RollParty>,
}

/// Items 2 – 6, against the community and the clock as they are now — run on the request, and
/// again when a parked binding creation executes (item 7).
///
/// # Errors
/// The first rule broken.
pub async fn check_create(
    state: &AppState,
    manifest: &Value,
    now: SystemTime,
) -> Result<CheckedManifest, CreateError> {
    // What needs only the manifest and the clock; `cnm elections manifest check` runs the same.
    let m = rules::check_new_manifest(manifest, now).map_err(|e| match e {
        RuleError::UnsupportedSecrecy(_) => CreateError::UnsupportedSecrecy,
        RuleError::InvalidManifest(why) => CreateError::InvalidManifest(why),
        other => CreateError::InvalidManifest(other.to_string()),
    })?;
    if m.community.as_str() != community_did(state).await {
        return Err(CreateError::CommunityMismatch);
    }
    if state
        .config
        .read()
        .await
        .voting
        .trusted(m.ballot_box.as_str())
        .is_none()
    {
        return Err(CreateError::BallotBoxNotTrusted);
    }
    // Item 6 (VTI-VOT-026): the community, one of its groups, or a party that is itself an
    // active member. Nothing about who may vote is fixed here (VTI-VOT-025).
    let roll_party = match &m.roll.member_of {
        Some(did) => Some(
            roll::classify(state, did.as_str())
                .await?
                .ok_or(CreateError::RollUntrusted)?,
        ),
        None => None,
    };
    if store::get(state.elections.ks(), m.election_id.as_str())
        .await?
        .is_some()
    {
        return Err(CreateError::ElectionExists);
    }
    let digest = rules::manifest_digest(manifest)
        .map_err(|e| CreateError::InvalidManifest(e.to_string()))?;
    Ok(CheckedManifest {
        manifest: m,
        digest,
        roll_party,
    })
}

/// Refuse while a backup is being restored, or after a restore that did not finish: until one
/// completes, the records may lack tickets issued since the backup was taken (VTI-VOT-022). Read
/// from the store, where a restore records that it runs before it changes anything.
async fn no_restore_pending(state: &AppState) -> Result<(), AppError> {
    if crate::backup::import_in_progress(&state.config_ks).await? {
        return Err(AppError::Conflict(
            "this community is being restored from a backup, so no ticket is issued and no \
             election is created. If this does not end, the import has to be completed on the \
             community's host with `vtc admin import-backup`"
                .into(),
        ));
    }
    Ok(())
}

/// Ask `rec`'s ballot box whether it already holds the election, before the community records it.
/// Registering is answered as a repeat for an election it holds, and then nothing would say that
/// tickets the community has no record of were issued for it (VTI-VOT-022). `None` where it does
/// not hold it; else whether its tickets have opened there.
///
/// # Errors
/// [`CreateError::BallotBoxUnanswered`] where it does not say: nothing is created.
/// [`CreateError::BallotBoxRefused`] where it holds another election under the identifier, or this
/// one after it ended.
async fn already_at_box(
    state: &AppState,
    rec: &ElectionRecord,
) -> Result<Option<bool>, CreateError> {
    let id = rec.election_id.as_str();
    let payload = json!({ "community": community_did(state).await, "electionId": id });
    let answer = match box_link(state, &rec.ballot_box).await {
        Ok(link) => {
            exchange_with_manifest(link.as_ref(), rec, "voting/election/show", &payload).await
        }
        Err(e) => Err(e),
    };
    let taken = |message: &str| {
        Err(CreateError::BallotBoxRefused {
            code: "alreadyRegistered".into(),
            message: message.into(),
        })
    };
    match answer {
        Ok(BoxAnswer::Refused { code, .. }) if is_election_unknown(&code) => Ok(None),
        Ok(BoxAnswer::Refused { code, message }) => {
            Err(CreateError::BallotBoxRefused { code, message })
        }
        Err(e) => Err(CreateError::BallotBoxUnanswered(e.to_string())),
        Ok(BoxAnswer::Success { payload, .. }) => {
            let at_box = &payload["election"];
            if at_box["electionId"] != id
                || at_box["manifestDigest"] != rec.manifest_digest.as_str()
            {
                return taken(
                    "it holds another election under this identifier; use another electionId",
                );
            }
            match at_box["state"].as_str() {
                Some("registered") => Ok(Some(false)),
                Some("registration" | "voting") => Ok(Some(true)),
                _ => taken(
                    "it holds this election, and it has ended; create it again under another \
                     electionId",
                ),
            }
        }
    }
}

/// Item 8: record the election `pendingRegistration`, then deliver the registration once. The
/// answer it returns is the record as it then stands.
///
/// The ballot box is asked first whether it holds the election already, as it does one created
/// after the backup this community was restored from. Such an election is taken back, so that a
/// manager can cancel it, and issues no ticket where any may have been issued before.
///
/// # Errors
/// [`CreateError::ElectionExists`] when another creation won the identifier;
/// [`CreateError::BallotBoxUnanswered`] when the ballot box did not say whether it holds it;
/// [`CreateError::BallotBoxRefused`] when the ballot box refused (the record is discarded).
pub async fn create(
    state: &AppState,
    requester: &str,
    manifest: &Value,
    checked: CheckedManifest,
    action_id: Option<String>,
    now: SystemTime,
) -> Result<ElectionRecord, CreateError> {
    let restores = state.elections.restores();
    no_restore_pending(state).await?;
    let m = &checked.manifest;
    let mut rec = ElectionRecord {
        election_id: m.election_id.as_str().to_string(),
        manifest: manifest.clone(),
        manifest_digest: rules::digest_multibase(&checked.digest),
        standing: Standing::PendingRegistration,
        binding: m.binding,
        ballot_box: m.ballot_box.as_str().to_string(),
        // The record keeps instants; the manifest's own text is in `manifest`.
        registration_opens: m.registration_opens_at.system_time(),
        voting_opens: m.voting_opens_at.system_time(),
        voting_closes: m.voting_closes_at.system_time(),
        created_by: requester.to_string(),
        created_at: now,
        action_id,
        issuance_stopped: false,
        close_in_flight: false,
        close_sent_at: None,
        issuance_closed_by_restore: None,
        tickets_issued: 0,
        delivery: Some(Delivery {
            attempts: 0,
            next_at: now,
            last_error: None,
        }),
        refusal: None,
        checkpoints: Vec::new(),
        checkpoint_asked_at: None,
        final_checkpoint: false,
        certified: None,
        election_key: None,
        ceremony: None,
        decryption_authorized: false,
        roll_party: checked.roll_party.clone(),
        verified: None,
        pending_end: None,
        box_contact: None,
    };
    if let Some(opened) = already_at_box(state, &rec).await?
        && (opened || super::may_have_opened(&rec, now))
    {
        rec.issuance_closed_by_restore = Some(now);
    }
    {
        // What the ballot box said is of no use if a restore began since: tickets may have been
        // issued, and forgotten, between its answer and now (VTI-VOT-022).
        let _guard = state.elections.issue_lock.lock().await;
        no_restore_pending(state).await?;
        if state.elections.restores() != restores {
            return Err(AppError::Conflict(
                "this community was restored from a backup while the ballot box was asked about \
                 this election, so nothing was created; create it again"
                    .into(),
            )
            .into());
        }
        if !store::put_new(state.elections.ks(), &rec).await? {
            return Err(CreateError::ElectionExists);
        }
    }
    match deliver_registration(state, rec, now).await? {
        Delivered::Registered(rec) | Delivered::Pending(rec) => Ok(rec),
        Delivered::Refused { rec, code, message } => {
            // A restore since may have put another record under this identifier.
            let _guard = state.elections.issue_lock.lock().await;
            if state.elections.restores() == restores {
                store::remove(state.elections.ks(), &rec.election_id).await?;
            }
            Err(CreateError::BallotBoxRefused { code, message })
        }
    }
}

/// What one delivery of a registration came to.
pub enum Delivered {
    Registered(ElectionRecord),
    /// Not answered: kept for the next delivery, with a capped backoff.
    Pending(ElectionRecord),
    /// Refused. The record is returned as it stood; the caller decides what refusal means — on
    /// the first delivery the record is discarded, on a later one it is kept as refused.
    Refused {
        rec: ElectionRecord,
        code: String,
        message: String,
    },
}

/// First wait between deliveries, and the cap.
const DELIVERY_BASE_SECS: i64 = 30;
const DELIVERY_CAP_SECS: i64 = 3600;

fn delivery_backoff(attempts: u32) -> Duration {
    let factor = 1i64.checked_shl(attempts.min(16)).unwrap_or(i64::MAX);
    clock::seconds(
        DELIVERY_BASE_SECS
            .saturating_mul(factor)
            .min(DELIVERY_CAP_SECS),
    )
}

/// Send `task`, whose request or answer carries `rec`'s manifest (`voting/election/register`,
/// `voting/election/show`), at the newest version the ballot box serves: 0.4 first. A ballot box
/// from before it refuses it by version; 0.3 carries the same manifest wherever the roll is not a
/// credential roll (voting/_shared/0.4, VTI-VOT-025), and 0.2 wherever the threshold is also 10
/// or more (VTI-VOT-065). A manifest neither can carry keeps the refusal. Each is a different
/// request on a definite refusal, not a retry: the sweeper stays the one retry owner.
async fn exchange_with_manifest(
    link: &dyn BallotBoxChannel,
    rec: &ElectionRecord,
    task: &str,
    payload: &Value,
) -> Result<BoxAnswer, LinkError> {
    let mut answer = link
        .exchange(&rec.ballot_box, &format!("{SPEC}{task}/0.4"), payload)
        .await;
    for (version, fits) in [
        ("0.3", fits_register_0_3(&rec.manifest)),
        ("0.2", fits_register_0_2(&rec.manifest)),
    ] {
        let refused_by_version = matches!(
            &answer,
            Ok(BoxAnswer::Refused { code, .. }) if code == "unsupportedVersion"
        );
        if !(refused_by_version && fits) {
            break;
        }
        answer = link
            .exchange(&rec.ballot_box, &format!("{SPEC}{task}/{version}"), payload)
            .await;
    }
    answer
}

/// Send `voting/election/register` for `rec`, signed as the community, and record what came of
/// it. Registration is idempotent at the ballot box for the same manifest (CONVENTIONS §8.2), so
/// a repeat delivery is safe.
///
/// # Errors
/// A store failure, or the voting key cannot be derived.
pub async fn deliver_registration(
    state: &AppState,
    mut rec: ElectionRecord,
    now: SystemTime,
) -> Result<Delivered, AppError> {
    let payload = json!({
        "community": community_did(state).await,
        "manifest": rec.manifest,
        "manifestDigest": rec.manifest_digest,
        "parameters": parameters(state, &rec).await?,
    });
    let answer = match state.elections.link() {
        Some(link) => {
            exchange_with_manifest(link.as_ref(), &rec, "voting/election/register", &payload).await
        }
        None => Err(LinkError::Unavailable(
            "this VTC has no messaging link to ballot boxes yet".into(),
        )),
    };
    let delivery = rec.delivery.take().unwrap_or(Delivery {
        attempts: 0,
        next_at: now,
        last_error: None,
    });
    let out = match answer {
        Ok(BoxAnswer::Success { .. }) => {
            rec.standing = Standing::Registered;
            rec.refusal = None;
            Delivered::Registered(rec.clone())
        }
        // A repeat of the same manifest is answered as the first (an earlier delivery whose
        // answer was lost); `alreadyRegistered` means another manifest or key, a refusal.
        Ok(BoxAnswer::Refused { code, message }) => {
            rec.delivery = None;
            Delivered::Refused {
                rec: rec.clone(),
                code,
                message,
            }
        }
        Err(e) => {
            let attempts = delivery.attempts.saturating_add(1);
            let wait = delivery_backoff(attempts);
            // Said every time: until the box answers, nothing else tells the operator the
            // election is not registered (the console shows `pendingRegistration` only).
            tracing::warn!(
                election = %rec.election_id,
                ballot_box = %rec.ballot_box,
                attempts,
                retry_in_secs = wait.as_secs(),
                error = %e,
                "the ballot box did not answer the election's registration; delivering it again"
            );
            rec.delivery = Some(Delivery {
                attempts,
                next_at: now + wait,
                last_error: Some(e.to_string()),
            });
            Delivered::Pending(rec.clone())
        }
    };
    match &out {
        Delivered::Registered(r) | Delivered::Pending(r) => {
            let (standing, refusal, delivery) = (r.standing, r.refusal.clone(), r.delivery.clone());
            store::update(state.elections.ks(), &r.election_id, move |cur| {
                cur.standing = standing;
                cur.refusal = refusal;
                cur.delivery = delivery;
            })
            .await?;
        }
        // The caller decides: discard on the first delivery, keep as refused on a later one.
        Delivered::Refused { .. } => {}
    }
    Ok(out)
}

// ─── tickets ─────────────────────────────────────────────────────────────

/// Why a ticket was refused (tickets/issue/0.3 items 3 – 8).
#[derive(Debug)]
pub enum IssueError {
    ElectionUnknown,
    NotOpen,
    ManifestMismatch,
    NotEligible,
    /// Under a credential roll, to a signer who may see the election (item 6.5).
    NotEligibleSeen,
    AlreadyIssued,
    RequestInvalid(String),
    /// Item 6: a presentation under a rule that takes none.
    PresentationUnexpected,
    /// Item 6.1.
    PresentationRequired,
    /// Item 6.2 (VTI-VOT-026, VTI-VOT-029).
    RollUntrusted,
    /// Item 6.3, with `details.reason`.
    MembershipNotProven(&'static str),
    /// Item 6.4.
    MembershipRevoked,
    /// A credential-roll election claimed at `tickets/issue/0.1`, which carries no presentation.
    UnsupportedVersion,
    App(AppError),
}

impl From<AppError> for IssueError {
    fn from(e: AppError) -> Self {
        Self::App(e)
    }
}

/// One request for a ticket, as received.
pub struct TicketAsk<'a> {
    pub signer: &'a str,
    pub manager: bool,
    pub election_id: &'a str,
    pub manifest_digest: &'a str,
    /// `{label, id, request}`.
    pub request: &'a Value,
    pub doc_id: &'a str,
    pub doc_digest: &'a str,
    /// What the request's presentation came to (item 2), checked before this is called — never
    /// [`Outcome::Indeterminate`], which the caller has already answered — or `None` without one.
    pub presentation: Option<&'a Outcome>,
    /// Whether the request's version carries a presentation (tickets/issue/0.3, not 0.1).
    pub carries_presentation: bool,
}

/// A ticket issued: the pre-credential, multibase; whether this was a resend answered from the
/// record; and, under a credential roll, the issuer of the credential presented (item 12).
pub struct Issued {
    pub pre_credential: String,
    pub resend: bool,
    pub credential_issuer: Option<String>,
}

/// Item 6 under `credential` (VTI-VOT-025), in its order, reading nothing after item 2 but the
/// community's own records.
async fn credential_eligible(
    state: &AppState,
    rec: &ElectionRecord,
    signer: &str,
    outcome: Option<&Outcome>,
    now: SystemTime,
) -> Result<String, IssueError> {
    // 6.1.
    let Some(outcome) = outcome else {
        return Err(IssueError::PresentationRequired);
    };
    // 6.2.
    if !roll::still_trusted(state, rec).await? {
        return Err(IssueError::RollUntrusted);
    }
    // 6.3.
    if let Outcome::Failed { check, .. } = outcome
        && *check != Check::Revoked
    {
        return Err(IssueError::MembershipNotProven(check.reason()));
    }
    let member_of = rec.roll_member_of().unwrap_or_default();
    let Some(issuer) = outcome.issuer() else {
        return Err(IssueError::MembershipNotProven("issuer"));
    };
    if issuer != member_of {
        return Err(IssueError::MembershipNotProven("issuer"));
    }
    if let Some(RollParty::CommunityGroup { group_id }) = &rec.roll_party {
        let live = match roll::group(state, group_id).await? {
            Some(g) => roll::group_authorized(state, &g, now).await?,
            None => false,
        };
        if !live {
            return Err(IssueError::MembershipNotProven("authorization"));
        }
    }
    // 6.4.
    if matches!(
        outcome,
        Outcome::Failed {
            check: Check::Revoked,
            ..
        }
    ) {
        return Err(IssueError::MembershipRevoked);
    }
    // 6.5: a credential not yet expired does not outlast a removal recorded here.
    let agrees = match &rec.roll_party {
        Some(RollParty::ThisCommunity) => {
            crate::member_portal::active::active_member(state, signer)
                .await?
                .is_some()
        }
        Some(RollParty::CommunityGroup { group_id }) => {
            roll::active_in_group(state, group_id, signer).await?
        }
        _ => true,
    };
    if !agrees {
        return Err(IssueError::NotEligibleSeen);
    }
    Ok(issuer.to_string())
}

/// Issue a ticket blind, recording it first (tickets/issue/0.3 items 1 and 3 – 12; item 2, the
/// presentation, the caller made).
///
/// # Errors
/// The first rule broken, in the specification's order.
pub async fn issue_ticket(
    state: &AppState,
    ask: TicketAsk<'_>,
    now: SystemTime,
) -> Result<Issued, IssueError> {
    let ks = state.elections.ks();
    // Item 9: one critical section for items 7 – 11.
    let _guard = state.elections.issue_lock.lock().await;
    no_restore_pending(state).await?;

    // Item 1: a resend of the document already answered.
    if let Some(t) = store::ticket(ks, ask.election_id, ask.signer).await?
        && t.doc_id == ask.doc_id
        && t.doc_digest == ask.doc_digest
        && let Some(pre) = t.pre_credential
    {
        return Ok(Issued {
            pre_credential: pre,
            resend: true,
            credential_issuer: None,
        });
    }

    // Item 3: unknown and unseen are the same answer (VTI-VOT-015, VTI-VOT-017). A member-party
    // election is seen by anyone else only on this request's own presentation, decided before
    // its state or manifest is compared.
    let Some(rec) = store::get(ks, ask.election_id).await? else {
        return Err(IssueError::ElectionUnknown);
    };
    let seen = may_see(state, &rec, ask.signer, ask.manager).await?
        || presentation_admits(state, &rec, ask.presentation).await?;
    if !seen {
        return Err(IssueError::ElectionUnknown);
    }
    let credential_roll = rec.roll_member_of().is_some();
    if credential_roll && !ask.carries_presentation {
        return Err(IssueError::UnsupportedVersion);
    }
    // Item 4 (VTI-VOT-024); and never after a restore (VTI-VOT-022).
    let open = rec.standing == Standing::Registered
        && !rec.issuance_stopped
        && !rec.close_in_flight
        && rec.issuance_closed_by_restore.is_none()
        && now >= rec.registration_opens
        && now < rec.voting_closes;
    if !open {
        return Err(IssueError::NotOpen);
    }
    // Item 5.
    if ask.manifest_digest != rec.manifest_digest {
        return Err(IssueError::ManifestMismatch);
    }
    // Item 6: the roll as the records — or, under a credential roll, the presentation — stand
    // now.
    let credential_issuer = if credential_roll {
        Some(credential_eligible(state, &rec, ask.signer, ask.presentation, now).await?)
    } else {
        if ask.presentation.is_some() {
            return Err(IssueError::PresentationUnexpected);
        }
        if !roll_admits(state, &rec, ask.signer).await? {
            return Err(IssueError::NotEligible);
        }
        None
    };
    // Item 7 (VTI-VOT-022, VTI-VOT-027): one ticket per party. Under a credential roll the
    // party is the credential's subject, which item 2 held to be the signer — for the community
    // and its groups the member by their membership DID, whose tickets follow a rotation
    // (`Elections::carry_tickets`); for a member party the subject's own DID.
    if store::ticket(ks, ask.election_id, ask.signer)
        .await?
        .is_some()
    {
        return Err(IssueError::AlreadyIssued);
    }
    // Item 8.
    let label = format!("voter/{}", rec.election_id);
    if ask.request["label"].as_str() != Some(label.as_str()) {
        return Err(IssueError::RequestInvalid(format!(
            "the request is for {:?}, not {label}",
            ask.request["label"]
        )));
    }
    let id =
        vti_vetting_pcs::scheme::point_from_text(ask.request["id"].as_str().unwrap_or_default())
            .map_err(|e| IssueError::RequestInvalid(format!("id: {e}")))?;
    let request: vti_voting::voter::TicketRequest =
        vti_vetting_pcs::issuer::request_from_value(&ask.request["request"])
            .map_err(|e| IssueError::RequestInvalid(format!("request: {e}")))?;
    let digest = rules::digest_from_multibase(&rec.manifest_digest)
        .ok_or_else(|| AppError::Internal("a stored manifest digest does not decode".into()))?;
    let election = Election::new(
        &community_did(state).await,
        ElectionId::new(&rec.election_id)
            .map_err(|e| AppError::Internal(format!("a stored election id: {e}")))?,
        digest,
    )
    .map_err(|e| AppError::Internal(format!("election: {e}")))?;

    // Item 10: blind.
    let reg = registrar(state).await?;
    let pre = reg
        .issue_ticket(&election, &id, &request, &mut vti_voting::rand::rngs::OsRng)
        .map_err(|e| IssueError::RequestInvalid(e.to_string()))?;
    let pre = vti_vetting_pcs::scheme::enc(&pre)
        .map_err(|e| AppError::Internal(format!("encode the pre-credential: {e}")))?;

    // Item 11: record before answering — the party, never the presentation (VTI-CRD-042).
    let ticket = TicketIssued {
        election_id: rec.election_id.clone(),
        signer: ask.signer.to_string(),
        issued_at: now,
        doc_id: ask.doc_id.to_string(),
        doc_digest: ask.doc_digest.to_string(),
        pre_credential: Some(pre.clone()),
    };
    if !store::put_ticket(ks, &ticket).await? {
        return Err(IssueError::AlreadyIssued);
    }
    // An automatic badge may count the elections a member took a ticket in (VTI-BDG-015).
    crate::groups::dynamic::kick();
    // The ticket is issued once its record is written: a running count that then cannot be is not
    // the party's failure, and `store::tickets_issued` counts the ticket without it.
    if let Err(e) = store::update(ks, &rec.election_id, |cur| {
        cur.tickets_issued = cur.tickets_issued.saturating_add(1);
    })
    .await
    {
        tracing::warn!(election = %rec.election_id, error = %e, "could not write the running count of tickets issued; the tickets themselves are counted");
    }
    Ok(Issued {
        pre_credential: pre,
        resend: false,
        credential_issuer,
    })
}

// ─── close and cancel ────────────────────────────────────────────────────

/// Why a close or cancel was refused.
#[derive(Debug)]
pub enum EndError {
    ElectionUnknown,
    NotOpen,
    EarlyCloseNotAllowed,
    BallotBoxUnavailable(String),
    BallotBoxRefused { code: String, message: String },
    App(AppError),
}

impl From<AppError> for EndError {
    fn from(e: AppError) -> Self {
        Self::App(e)
    }
}

/// How long an unanswered close may still take effect: the ballot box accepts a document this
/// long after it was issued, with each side's clock skew and the time the community had to send
/// it. Until then "voting is open" does not mean the close failed: it may still be on its way.
fn close_may_act_for() -> Duration {
    let w = vti_common::trust_task::acceptance::VTI_ACCEPTANCE_WINDOW;
    w.max_age + w.clock_skew * 2 + super::link::REPLY_TIMEOUT
}

/// Longer than [`close`] can take from sending to recording what came of it (one request, and a
/// read of the state at up to three versions): the sweeper leaves a close that long to it.
const CLOSE_RUNS_FOR: Duration = clock::minutes(2);

/// What the ballot box says of an election the community asked it to close.
enum AtBox {
    /// Voting is over: its state, `closed` or `tallied`.
    Ended(String),
    Cancelled,
    /// Voting is open, or has yet to open by the ballot box's clock.
    Open,
    /// It did not say.
    Unknown,
}

/// Read `rec`'s state from its ballot box (`voting/election/show`), as the close specification
/// tells a community that lost the answer to do.
async fn state_at_box(state: &AppState, rec: &ElectionRecord, now: SystemTime) -> AtBox {
    let id = rec.election_id.as_str();
    let payload = json!({ "community": community_did(state).await, "electionId": id });
    let answer = match box_link(state, &rec.ballot_box).await {
        Ok(link) => {
            exchange_with_manifest(link.as_ref(), rec, "voting/election/show", &payload).await
        }
        Err(e) => Err(e),
    };
    heard_from_box(state, id, &answer, now).await;
    let Ok(BoxAnswer::Success { payload, .. }) = answer else {
        return AtBox::Unknown;
    };
    let e = &payload["election"];
    if e["electionId"] != id || e["manifestDigest"] != rec.manifest_digest.as_str() {
        tracing::warn!(election = id, ballot_box = %rec.ballot_box, "the ballot box answered with the state of another election");
        return AtBox::Unknown;
    }
    match e["state"].as_str().unwrap_or_default() {
        s @ ("closed" | "tallied") => AtBox::Ended(s.to_string()),
        "cancelled" => AtBox::Cancelled,
        "registered" | "registration" | "voting" => AtBox::Open,
        _ => AtBox::Unknown,
    }
}

/// Record that `election_id` ended as the community asked, unless it already has. Returns
/// whether this call did.
async fn record_ended(
    state: &AppState,
    election_id: &str,
    standing: Standing,
) -> Result<bool, AppError> {
    let ended = store::update(state.elections.ks(), election_id, |cur| {
        cur.close_in_flight = false;
        cur.close_sent_at = None;
        let first = cur.standing == Standing::Registered;
        if first {
            cur.standing = standing;
        }
        first
    })
    .await?;
    Ok(ended.unwrap_or(false))
}

/// Issue tickets again: the close sent at `sent` came to nothing. Not when another was sent
/// since, which may yet close the election.
async fn resume_issuing(
    state: &AppState,
    election_id: &str,
    sent: Option<SystemTime>,
) -> Result<(), AppError> {
    store::update(state.elections.ks(), election_id, |cur| {
        if cur.close_sent_at == sent {
            cur.close_in_flight = false;
            cur.close_sent_at = None;
        }
    })
    .await?;
    Ok(())
}

/// Find out what came of a close the ballot box never answered, or refused without the community
/// learning whether voting is open: record the close if it took effect, and issue tickets again
/// only once voting is open and no close sent can still end it. Until the ballot box says, nothing
/// changes. The elections sweeper calls it on every pass; it sends no close. Returns the change
/// recorded, for the audit.
///
/// # Errors
/// A store failure.
pub async fn resolve_close(
    state: &AppState,
    election_id: &str,
    now: SystemTime,
) -> Result<Option<&'static str>, AppError> {
    let Some(rec) = store::get(state.elections.ks(), election_id).await? else {
        return Ok(None);
    };
    // Once voting is over by the clock nothing is issued, whatever came of the close.
    if rec.standing != Standing::Registered || !rec.close_in_flight || now >= rec.voting_closes {
        return Ok(None);
    }
    let sent_for = rec.close_sent_at.map(|at| clock::since(now, at));
    if sent_for.is_some_and(|d| d < CLOSE_RUNS_FOR) {
        return Ok(None);
    }
    match state_at_box(state, &rec, now).await {
        AtBox::Ended(_) => {
            let first = record_ended(state, election_id, Standing::Closed).await?;
            checkpoint(state, election_id, true).await;
            Ok(first.then_some("closedEarly"))
        }
        // Only the community cancels, and it stops issuing before it asks.
        AtBox::Cancelled if rec.issuance_stopped => {
            let first = record_ended(state, election_id, Standing::Cancelled).await?;
            Ok(first.then_some("cancelled"))
        }
        AtBox::Open if sent_for.is_none_or(|d| d >= close_may_act_for()) => {
            resume_issuing(state, election_id, rec.close_sent_at).await?;
            tracing::info!(
                election = election_id,
                "an early close did not take effect; tickets are issued again"
            );
            Ok(None)
        }
        AtBox::Open | AtBox::Cancelled | AtBox::Unknown => Ok(None),
    }
}

/// Close `election_id` early (close items 2 – 5). Returns the ballot box's state.
///
/// No ticket is issued from before the close is sent until the community knows what came of it.
/// Where this call cannot tell, [`resolve_close`] does later.
///
/// # Errors
/// As the close specification lists.
pub async fn close(
    state: &AppState,
    election_id: &str,
    reason: Option<&str>,
    now: SystemTime,
) -> Result<String, EndError> {
    let ks = state.elections.ks();
    let Some(rec) = store::get(ks, election_id).await? else {
        return Err(EndError::ElectionUnknown);
    };
    if rec.state(now) != "voting" {
        return Err(EndError::NotOpen);
    }
    if !rec.manifest["allowEarlyClose"].as_bool().unwrap_or(false) {
        return Err(EndError::EarlyCloseNotAllowed);
    }
    // A close that cannot be sent stops nothing.
    if let Err(e) = box_link(state, &rec.ballot_box).await {
        return Err(EndError::BallotBoxUnavailable(e.to_string()));
    }
    // Item 4: no ticket while the close is in flight. Stopped inside the critical section a
    // ticket is issued in, so one being issued is recorded before the close is sent; the section
    // is left before anything is sent (R1.3).
    let (sent, stopped) = {
        let _issuing = state.elections.issue_lock.lock().await;
        // The wait above may have been long, and the close is not sent before now.
        let sent = now.max(SystemTime::now());
        let stopped = store::update(ks, election_id, |cur| {
            if cur.state(now) != "voting" {
                return None;
            }
            // Whether this close is the only one that can still take effect.
            let only = !cur.close_in_flight
                || cur
                    .close_sent_at
                    .is_none_or(|at| clock::since(now, at) >= close_may_act_for());
            cur.close_in_flight = true;
            cur.close_sent_at = Some(sent);
            Some(only)
        })
        .await?;
        (sent, stopped)
    };
    let Some(only_close) = stopped.ok_or(EndError::ElectionUnknown)? else {
        return Err(EndError::NotOpen);
    };
    let mut payload = json!({ "community": community_did(state).await, "electionId": election_id });
    if let Some(r) = reason {
        payload["reason"] = json!(r);
    }
    match exchange(state, &rec.ballot_box, "voting/election/close", &payload).await {
        Ok(BoxAnswer::Success { payload, .. }) => {
            record_ended(state, election_id, Standing::Closed).await?;
            // Item 5: keep the final head.
            checkpoint(state, election_id, true).await;
            Ok(payload["election"]["state"]
                .as_str()
                .unwrap_or("closed")
                .to_string())
        }
        // A refusal alone does not say voting is open: `notOpen` is also the answer to a repeat
        // of a close that took effect, which the box tells its community to read from `show`.
        Ok(BoxAnswer::Refused { code, message }) => {
            match state_at_box(state, &rec, now).await {
                AtBox::Ended(at_box) => {
                    record_ended(state, election_id, Standing::Closed).await?;
                    checkpoint(state, election_id, true).await;
                    return Ok(at_box);
                }
                AtBox::Open if only_close => {
                    resume_issuing(state, election_id, Some(sent)).await?;
                }
                AtBox::Open | AtBox::Cancelled | AtBox::Unknown => {}
            }
            Err(EndError::BallotBoxRefused { code, message })
        }
        Err(e) => {
            // With no transport in common nothing was sent.
            if only_close && matches!(e, LinkError::NoMatchingProtocol(_)) {
                resume_issuing(state, election_id, Some(sent)).await?;
            }
            Err(EndError::BallotBoxUnavailable(e.to_string()))
        }
    }
}

/// Cancel `election_id` (cancel items 2 – 5). Returns the ballot box's state.
///
/// # Errors
/// As the cancel specification lists.
pub async fn cancel(
    state: &AppState,
    election_id: &str,
    reason: &str,
    now: SystemTime,
) -> Result<String, EndError> {
    let ks = state.elections.ks();
    let Some(rec) = store::get(ks, election_id).await? else {
        return Err(EndError::ElectionUnknown);
    };
    if matches!(rec.state(now), "closed" | "tallied" | "cancelled") {
        return Err(EndError::NotOpen);
    }
    // Item 3: stop issuing, durably, before anything else; item 5: stop delivering.
    let unregistered = !rec.is_registered();
    store::update(ks, election_id, |cur| {
        cur.issuance_stopped = true;
        cur.delivery = None;
    })
    .await?;
    let payload = json!({
        "community": community_did(state).await,
        "electionId": election_id,
        "reason": reason,
    });
    match exchange(state, &rec.ballot_box, "voting/election/cancel", &payload).await {
        Ok(BoxAnswer::Success { payload, .. }) => {
            store::update(ks, election_id, |cur| cur.standing = Standing::Cancelled).await?;
            Ok(payload["election"]["state"]
                .as_str()
                .unwrap_or("cancelled")
                .to_string())
        }
        // Item 5: nothing at the ballot box to cancel.
        Ok(BoxAnswer::Refused { code, .. })
            if unregistered && code.ends_with(":electionUnknown") =>
        {
            store::update(ks, election_id, |cur| cur.standing = Standing::Cancelled).await?;
            Ok("cancelled".to_string())
        }
        Ok(BoxAnswer::Refused { code, message }) => {
            Err(EndError::BallotBoxRefused { code, message })
        }
        Err(e) => Err(EndError::BallotBoxUnavailable(e.to_string())),
    }
}

/// How an end asked for by closing a board stands after one attempt (VTI-BRD-006).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EndAttempt {
    /// The ballot box answered; nothing is pending.
    Done,
    /// The ballot box did not answer; the sweeper asks again.
    Pending,
    /// Nothing to do, or nothing more that can be done: the election had already ended, or the
    /// ballot box refused (recorded on the election, logged, not retried).
    Settled,
}

/// Record `kind` on `election_id` as asked for by its board's closing (VTI-BRD-006), without
/// asking the ballot box yet: the record is what the sweeper retries, so it is durable before
/// anything is sent. Returns whether it was recorded (false: the election has already ended).
///
/// # Errors
/// A store failure.
pub async fn record_end(
    state: &AppState,
    election_id: &str,
    kind: store::EndKind,
    reason: &str,
    now: SystemTime,
) -> Result<bool, AppError> {
    let ks = state.elections.ks();
    let recorded = store::update(ks, election_id, |rec| {
        if matches!(rec.state(now), "closed" | "tallied" | "cancelled") {
            return false;
        }
        if rec.pending_end.is_none() {
            rec.pending_end = Some(store::PendingEnd {
                kind,
                reason: reason.to_string(),
                attempts: 0,
                // The caller's own attempt follows at once and holds it until then: the sweeper
                // retries only an attempt that never answered (a process that died mid-way).
                next_at: now + delivery_backoff(0),
                last_error: None,
            });
        }
        true
    })
    .await?;
    Ok(recorded.unwrap_or(false))
}

/// Ask for `kind` on `election_id` on behalf of its board's closing (VTI-BRD-006), recording it
/// first so the elections sweeper — the one retry owner — asks again until the ballot box
/// answers. Also the sweeper's own retry: an existing [`store::PendingEnd`] is attempted again.
///
/// # Errors
/// A store failure.
pub async fn request_end(
    state: &AppState,
    election_id: &str,
    kind: store::EndKind,
    reason: &str,
    now: SystemTime,
) -> Result<EndAttempt, AppError> {
    let ks = state.elections.ks();
    let started = store::update(ks, election_id, |rec| {
        if matches!(rec.state(now), "closed" | "tallied" | "cancelled") {
            rec.pending_end = None;
            return None;
        }
        let attempts = rec.pending_end.as_ref().map_or(0, |p| p.attempts);
        // This attempt holds the end while it asks: a sweeper pass meanwhile does not ask again,
        // so one election is never ended twice at once (two closes reading and writing its
        // record over each other lose what the other kept — the final head among it).
        rec.pending_end = Some(store::PendingEnd {
            kind,
            reason: reason.to_string(),
            attempts,
            next_at: now + delivery_backoff(attempts),
            last_error: None,
        });
        Some(attempts)
    })
    .await?;
    let Some(Some(attempts)) = started else {
        return Ok(EndAttempt::Settled);
    };
    let outcome = match kind {
        store::EndKind::Close => close(state, election_id, Some(reason), now)
            .await
            .map(|_| ()),
        store::EndKind::Cancel => cancel(state, election_id, reason, now).await.map(|_| ()),
    };
    let (attempt, pending) = match outcome {
        Ok(()) => (EndAttempt::Done, None),
        Err(EndError::BallotBoxUnavailable(e)) => {
            let attempts = attempts.saturating_add(1);
            tracing::warn!(election = %election_id, attempts, error = %e, "the ballot box did not answer ending this election; retrying");
            (
                EndAttempt::Pending,
                Some(store::PendingEnd {
                    kind,
                    reason: reason.to_string(),
                    attempts,
                    next_at: now + delivery_backoff(attempts),
                    last_error: Some(e),
                }),
            )
        }
        Err(EndError::App(e)) => return Err(e),
        Err(other) => {
            tracing::warn!(election = %election_id, outcome = ?other, "ending this election was refused; not retried");
            (EndAttempt::Settled, None)
        }
    };
    store::update(ks, election_id, |rec| rec.pending_end = pending).await?;
    Ok(attempt)
}

/// Read the ballot box's head and keep it, with the signed document that carried it (show item
/// 5); `final_head` when voting has closed, so it is the head certification ends at. Best effort:
/// a head that cannot be read is skipped, and the sweeper takes it on a later pass.
pub async fn checkpoint(state: &AppState, election_id: &str, final_head: bool) {
    let ks = state.elections.ks();
    let Ok(Some(rec)) = store::get(ks, election_id).await else {
        return;
    };
    let payload = json!({ "community": community_did(state).await, "electionId": election_id });
    let asked = SystemTime::now();
    let answer = exchange(state, &rec.ballot_box, "voting/board/head", &payload).await;
    heard_from_box(state, election_id, &answer, asked).await;
    let Ok(BoxAnswer::Success { payload, document }) = answer else {
        return;
    };
    let head = payload["head"].clone();
    // Applied to the record as it is now: a close or a certify may have written meanwhile.
    let kept = store::update(ks, election_id, |rec| {
        // Paced by this clock: a box that dates its heads ahead cannot put the next one off.
        rec.checkpoint_asked_at = Some(asked);
        let repeat = rec.checkpoints.last().is_some_and(|c| c["head"] == head);
        if !repeat {
            // At most 256 kept; the final head always is, in place of the oldest after the
            // first if need be — it is the one certification ends at.
            if rec.checkpoints.len() >= 256 && final_head {
                rec.checkpoints.remove(1);
            }
            if rec.checkpoints.len() < 256 {
                rec.checkpoints
                    .push(json!({ "head": head, "document": document }));
            }
        }
        rec.final_checkpoint |= final_head;
    })
    .await;
    if let Err(e) = kept {
        tracing::warn!(election = election_id, error = %e, "could not keep a board checkpoint");
    }
}

/// Form a sealed or tallied-encrypted election's key from the board and keep it, so voters who
/// cannot read a private board get it from `show` (show item 6, CONVENTIONS §9.6). The community
/// reads the board through its `electionKey` entry and replays the ceremony from the trustees'
/// own signed steps, each proof verified here: a key is kept only when the entry states the key
/// that replay forms. Nothing the ballot box asserts is believed — a key it holds can only come
/// from steps no trustee signed, and those do not count.
pub async fn read_election_key(state: &AppState, election_id: &str) {
    let ks = state.elections.ks();
    let Ok(Some(rec)) = store::get(ks, election_id).await else {
        return;
    };
    if rec.election_key.is_some() || rec.manifest.get("trustees").is_none() {
        return;
    }
    let community = community_did(state).await;
    let sel = json!({ "community": community, "electionId": election_id });
    let Ok((_, entries)) = read_board(state, &rec.ballot_box, &sel).await else {
        return;
    };
    let proven = prove_trustee_steps(state, &entries).await;
    let key = match vti_voting::audit::election_key(
        &REGISTERED_UNDER,
        &rec.manifest,
        &community,
        &entries,
        &proven,
    ) {
        Ok(Some(key)) => key,
        Ok(None) => return,
        Err(why) => {
            tracing::warn!(election = election_id, %why, "the board's key ceremony does not hold; no election key kept");
            return;
        }
    };
    // The steps the key forms from, for voters' VTAs to form it themselves (show item 6).
    let ceremony: Vec<Value> = entries
        .iter()
        .take_while(|e| e["kind"] != "electionKey")
        .filter(|e| e["kind"] == vti_voting::steps::KIND)
        .map(|e| e["request"].clone())
        .collect();
    // Applied to the record as it is now: a close or a certify may have written meanwhile.
    let kept = store::update(ks, election_id, |rec| {
        rec.election_key = Some(key);
        rec.ceremony = Some(Value::Array(ceremony));
    })
    .await;
    if let Err(e) = kept {
        tracing::warn!(election = election_id, error = %e, "could not keep the election key");
    }
}

/// Authorize the decryption of a closed sealed or tallied-encrypted election (CONVENTIONS §9.7):
/// read the board, check it through its closing entry as certification does, compute the targets
/// here, and send their digest under the closing head. A trustee's VTA decrypts nothing else, so
/// a ballot box cannot ask the trustees to open one voter's ballot. Best effort: the sweeper calls
/// it again until the ballot box has accepted it.
pub async fn authorize_decryption(state: &AppState, election_id: &str) {
    let ks = state.elections.ks();
    let Ok(Some(rec)) = store::get(ks, election_id).await else {
        return;
    };
    if rec.decryption_authorized || rec.manifest.get("trustees").is_none() {
        return;
    }
    let community = community_did(state).await;
    let sel = json!({ "community": community, "electionId": election_id });
    let Ok((_, entries)) = read_board(state, &rec.ballot_box, &sel).await else {
        return;
    };
    let proven = prove_trustee_steps(state, &entries).await;
    let Ok(reg) = registrar(state).await else {
        return;
    };
    let Ok(election) = election_of_record(state, &rec).await else {
        return;
    };
    let closing = match vti_voting::audit::decryption(
        &REGISTERED_UNDER,
        &rec.manifest,
        &reg.params(&election),
        &entries,
        &proven,
    ) {
        Ok(Some(c)) => c,
        Ok(None) => return,
        Err(why) => {
            tracing::warn!(election = election_id, %why, "the closed board does not hold; decryption not authorized");
            return;
        }
    };
    let size = closing.index as usize + 1;
    let mut board = vti_voting::board::Board::new();
    for e in &entries[..size.min(entries.len())] {
        let Ok(bytes) = serde_json_canonicalizer::to_vec(e) else {
            return;
        };
        board.append(&bytes);
    }
    let Ok(root) = board.root(size) else {
        return;
    };
    let values = closing.target_values();
    let Ok(digest) = vti_voting::audit::targets_digest(&values) else {
        return;
    };
    let payload = json!({
        "community": community,
        "electionId": election_id,
        "manifestDigest": rec.manifest_digest,
        // Fixed by the board alone, so a resend is the same request.
        "head": { "electionId": election_id, "treeSize": size,
                  "rootHash": rules::digest_multibase(&root), "issuedAt": closing.at },
        "closedAt": closing.at,
        "targetCount": values.len(),
        "targetsDigest": digest,
    });
    match exchange(
        state,
        &rec.ballot_box,
        "voting/trustees/authorize",
        &payload,
    )
    .await
    {
        Ok(BoxAnswer::Success { .. }) => {}
        Ok(BoxAnswer::Refused { code, message }) => {
            tracing::warn!(election = election_id, %code, %message, "the ballot box refused the decryption authorization");
            return;
        }
        Err(e) => {
            tracing::warn!(election = election_id, error = %e, "could not authorize the decryption yet");
            return;
        }
    }
    let kept = store::update(ks, election_id, |rec| rec.decryption_authorized = true).await;
    if let Err(e) = kept {
        tracing::warn!(election = election_id, error = %e, "could not record the decryption authorization");
    }
}

/// The signer of each trustee step on a board: the DID its request's proof verifies as
/// (framework SPEC §4.7), resolved here. A request whose proof does not verify is not vouched
/// for, and the audit refuses its step (CONVENTIONS §9.6 item 4).
async fn prove_trustee_steps(state: &AppState, entries: &[Value]) -> ProvenRequests {
    let resolver = state.trust_task_vm_resolver();
    let resolver = &resolver;
    ProvenRequests::prove(entries, |request| async move {
        vti_common::auth::verify_trust_task_issuer(&request, resolver)
            .await
            .ok()
    })
    .await
}

/// The ballot box's current head and every entry under it, read from the ballot box itself.
async fn read_board(
    state: &AppState,
    ballot_box: &str,
    sel: &Value,
) -> Result<(Value, Vec<Value>), CertifyError> {
    let unavailable = |e: LinkError| CertifyError::BallotBoxUnavailable(e.to_string());
    let head = match exchange(state, ballot_box, "voting/board/head", sel).await {
        Ok(BoxAnswer::Success { payload, .. }) => payload["head"].clone(),
        Ok(BoxAnswer::Refused { message, .. }) => {
            return Err(CertifyError::BallotBoxUnavailable(message));
        }
        Err(e) => return Err(unavailable(e)),
    };
    let tree_size = vti_voting::audit::HeadRef::from_wire(&head)
        .map_err(|e| CertifyError::BallotBoxUnavailable(e.to_string()))?
        .tree_size;
    let mut entries: Vec<Value> = Vec::new();
    while (entries.len() as u64) < tree_size {
        let mut page = sel.clone();
        page["from"] = json!(entries.len());
        page["limit"] = json!(READ_PAGE);
        page["treeSize"] = json!(tree_size);
        let read = match exchange(state, ballot_box, "voting/board/read", &page).await {
            Ok(BoxAnswer::Success { payload, .. }) => payload,
            Ok(BoxAnswer::Refused { message, .. }) => {
                return Err(CertifyError::BallotBoxUnavailable(message));
            }
            Err(e) => return Err(unavailable(e)),
        };
        let got = read["entries"].as_array().cloned().unwrap_or_default();
        if got.is_empty() {
            return Err(CertifyError::BallotBoxUnavailable(
                "the board read returned no entries".into(),
            ));
        }
        entries.extend(got.into_iter().map(|e| e["entry"].clone()));
    }
    Ok((head, entries))
}

// ─── certify ─────────────────────────────────────────────────────────────

/// Why a certification was refused (certify items 2 – 10).
#[derive(Debug)]
pub enum CertifyError {
    ElectionUnknown,
    NotTallied,
    AlreadyCertified,
    BallotBoxUnavailable(String),
    /// `boardInconsistent`, with its `details`.
    BoardInconsistent(Value),
    CastInvalid(u64),
    ResultMismatch(String),
    CountExceedsTickets {
        counted: u64,
        issued: u64,
    },
    AuditAttestationInvalid {
        index: usize,
        reason: String,
    },
    App(AppError),
}

impl From<AppError> for CertifyError {
    fn from(e: AppError) -> Self {
        Self::App(e)
    }
}

/// What a certification recorded.
pub struct Certified {
    pub result: Value,
    pub head: Value,
    pub certified_at: SystemTime,
    pub attestations: Vec<Value>,
    pub attestation_issuers: Vec<String>,
}

/// The most entries one `voting/board/read` asks for.
const READ_PAGE: u64 = 1000;

/// A published result the community verified from the board (certify items 3 – 9).
pub struct Verified {
    pub result: Value,
}

/// Read the published result, the head and every entry from the ballot box itself and verify
/// them from the community's own voting key — what certification checks before it records
/// anything (certify items 3 – 9). Records nothing: [`certify`] records a certification, and
/// [`verify_and_keep`] keeps an uncertified result for a board's facilitators.
///
/// # Errors
/// As [`certify`] lists for those items.
pub async fn verify(
    state: &AppState,
    rec: &store::ElectionRecord,
    community: &str,
) -> Result<Verified, CertifyError> {
    use vti_voting::audit::{AuditFailure, Evidence, HeadRef};
    if !rec.is_registered() {
        return Err(CertifyError::NotTallied);
    }
    let sel = json!({ "community": community, "electionId": rec.election_id });
    let unavailable = |e: LinkError| CertifyError::BallotBoxUnavailable(e.to_string());

    // Item 3: the result, the head, every entry under it.
    let result = match exchange(state, &rec.ballot_box, "voting/result/show", &sel).await {
        Ok(BoxAnswer::Success { payload, .. })
            if payload["state"] == "tallied" && payload["provisional"] == false =>
        {
            payload["result"].clone()
        }
        Ok(_) => return Err(CertifyError::NotTallied),
        Err(e) => return Err(unavailable(e)),
    };
    let (head, entries) = read_board(state, &rec.ballot_box, &sel).await?;
    let final_head =
        HeadRef::from_wire(&head).map_err(|e| CertifyError::BallotBoxUnavailable(e.to_string()))?;
    // Item 8, the encrypted levels: every trustee step is verified as its trustee's.
    let proven = prove_trustee_steps(state, &entries).await;

    // Items 4 – 9.
    let checkpoints: Vec<HeadRef> = rec
        .checkpoints
        .iter()
        .filter_map(|c| HeadRef::from_wire(&c["head"]).ok())
        .collect();
    let reg = registrar(state).await?;
    let election = election_of_record(state, rec)
        .await
        .map_err(CertifyError::App)?;
    let params = reg.params(&election);
    vti_voting::audit::audit(Evidence {
        rules: REGISTERED_UNDER,
        manifest: &rec.manifest,
        params: &params,
        entries: &entries,
        head: final_head,
        checkpoints: &checkpoints,
        result: Some(&result),
        tickets_issued: Some(store::tickets_issued(state.elections.ks(), rec).await?),
        proven: &proven,
    })
    .map_err(|f| match f {
        AuditFailure::RootMismatch => {
            CertifyError::BoardInconsistent(json!({ "fault": "rootMismatch" }))
        }
        AuditFailure::CheckpointInconsistent { tree_size } => CertifyError::BoardInconsistent(
            json!({ "fault": "checkpointInconsistent", "checkpointTreeSize": tree_size }),
        ),
        AuditFailure::TagRepeated { index } => {
            CertifyError::BoardInconsistent(json!({ "fault": "tagRepeated", "index": index }))
        }
        AuditFailure::ReplacementInvalid { index, .. } => CertifyError::BoardInconsistent(
            json!({ "fault": "replacementInvalid", "index": index }),
        ),
        AuditFailure::OrderInvalid { index, .. } => {
            CertifyError::BoardInconsistent(json!({ "fault": "orderInvalid", "index": index }))
        }
        AuditFailure::CeremonyInvalid { index, .. } => {
            CertifyError::BoardInconsistent(json!({ "fault": "ceremonyInvalid", "index": index }))
        }
        AuditFailure::CastInvalid { index, .. } => CertifyError::CastInvalid(index),
        AuditFailure::CountExceedsTickets { counted, issued } => {
            CertifyError::CountExceedsTickets { counted, issued }
        }
        AuditFailure::ResultMismatch(why) => CertifyError::ResultMismatch(why),
        other => CertifyError::ResultMismatch(other.to_string()),
    })?;
    Ok(Verified { result })
}

/// Verify `election_id`'s published result ([`verify`]) and keep it on the record as
/// `verified`, uncertified: `{result, head, verifiedAt}`. A result already kept, or a certified
/// election, is answered from the record without asking the ballot box again.
///
/// # Errors
/// As [`verify`].
pub async fn verify_and_keep(
    state: &AppState,
    election_id: &str,
    now: SystemTime,
) -> Result<Value, CertifyError> {
    let ks = state.elections.ks();
    let Some(rec) = store::get(ks, election_id).await? else {
        return Err(CertifyError::ElectionUnknown);
    };
    if let Some(c) = &rec.certified {
        return Ok(c["result"].clone());
    }
    if let Some(v) = &rec.verified {
        return Ok(v["result"].clone());
    }
    let community = community_did(state).await;
    let Verified { result } = verify(state, &rec, &community).await?;
    // Applied to the record as it is now: the sweeper or a certification may have written.
    store::update(ks, election_id, |rec| {
        if rec.certified.is_none() && rec.verified.is_none() {
            rec.verified = Some(json!({
                "result": result,
                "head": result["head"],
                "verifiedAt": clock::secs(now),
            }));
        }
    })
    .await?
    .ok_or(CertifyError::ElectionUnknown)?;
    Ok(result)
}

/// Certify `election_id`: read the result, the head and every entry from the ballot box itself —
/// never from the requester — verify the board from the community's own voting key, check each
/// auditor's attestation, and only then record (certify items 2 – 11).
///
/// # Errors
/// As the certify specification lists, the first failure found.
pub async fn certify(
    state: &AppState,
    election_id: &str,
    attestations: &[Value],
    now: SystemTime,
) -> Result<Certified, CertifyError> {
    let ks = state.elections.ks();
    let Some(rec) = store::get(ks, election_id).await? else {
        return Err(CertifyError::ElectionUnknown);
    };
    // Item 2.
    if rec.certified.is_some() {
        return Err(CertifyError::AlreadyCertified);
    }
    let community = community_did(state).await;
    // Items 3 – 9.
    let Verified { result } = verify(state, &rec, &community).await?;

    // Item 10: each attestation, beside the community's own verification, never instead of it.
    let counted_head = result["head"].clone();
    let auditors: Vec<&str> = rec.manifest["board"]["auditors"]
        .as_array()
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    let resolver = crate::credentials::vm_resolver::DidVmResolver::new(state.did_resolver.clone());
    let mut issuers = Vec::with_capacity(attestations.len());
    for (index, vc) in attestations.iter().enumerate() {
        let bad = |reason: String| CertifyError::AuditAttestationInvalid { index, reason };
        let issuer = vc["issuer"]
            .as_str()
            .or_else(|| vc["issuer"]["id"].as_str())
            .ok_or_else(|| bad("it names no issuer".into()))?;
        if !auditors.contains(&issuer) {
            return Err(bad(format!(
                "{issuer} is not an auditor the manifest names"
            )));
        }
        crate::credentials::proof_set::verify_issued(vc, issuer, &resolver)
            .await
            .map_err(bad)?;
        // The subject names the election, the community and the head the result counts; a
        // manifest digest, where it names one, must be this election's.
        let subject = &vc["credentialSubject"];
        let attests = subject["electionId"] == election_id
            && subject["community"] == community.as_str()
            && subject["treeSize"] == counted_head["treeSize"]
            && subject["rootHash"] == counted_head["rootHash"]
            && subject
                .get("manifestDigest")
                .is_none_or(|d| d == rec.manifest_digest.as_str());
        if !attests {
            return Err(bad(
                "it does not attest this election's result at the verified head".into(),
            ));
        }
        issuers.push(issuer.to_string());
    }

    // Item 11: record, then answer.
    let recorded = store::update(ks, election_id, |rec| {
        if rec.certified.is_some() {
            return false;
        }
        rec.certified = Some(json!({
            "result": result,
            "certifiedAt": clock::secs(now),
            "auditAttestations": attestations,
        }));
        rec.standing = Standing::Tallied;
        true
    })
    .await?
    .ok_or(CertifyError::ElectionUnknown)?;
    if !recorded {
        return Err(CertifyError::AlreadyCertified);
    }
    Ok(Certified {
        result,
        head: counted_head,
        certified_at: now,
        attestations: attestations.to_vec(),
        attestation_issuers: issuers,
    })
}

// ─── the ballot box's health ─────────────────────────────────────────────

/// How often a registered election is probed before voting opens, while its ballot box answers.
/// No head is read before then, so without a probe a box that lost the election is first noticed
/// when voting opens, too late to register it again.
pub const PROBE_EVERY: Duration = clock::hours(6);

/// How often it is probed while its ballot box does not answer, or answers `electionUnknown`.
pub const PROBE_EVERY_FAILING: Duration = clock::hours(1);

/// What one request for a registered election told the community about its ballot box.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Heard {
    /// It answered for the election (a refusal other than `electionUnknown` is an answer too).
    Answered,
    /// It answered that it holds no such election.
    Unknown,
    /// It did not answer.
    Unanswered(String),
}

fn is_election_unknown(code: &str) -> bool {
    code == "electionUnknown" || code.ends_with(":electionUnknown")
}

fn heard(answer: &Result<BoxAnswer, LinkError>) -> Heard {
    match answer {
        Ok(BoxAnswer::Success { .. }) => Heard::Answered,
        Ok(BoxAnswer::Refused { code, .. }) if is_election_unknown(code) => Heard::Unknown,
        Ok(BoxAnswer::Refused { .. }) => Heard::Answered,
        Err(e) => Heard::Unanswered(e.to_string()),
    }
}

/// Whether a probe of `rec` is due: before voting opens only, paced by the community's clock.
#[must_use]
pub fn probe_due(rec: &ElectionRecord, now: SystemTime) -> bool {
    if rec.standing != Standing::Registered || now >= rec.voting_opens {
        return false;
    }
    let c = rec.box_contact.as_ref();
    let failing = c.is_some_and(|c| c.failing_since.is_some() || c.unknown_since.is_some());
    let every = if failing {
        PROBE_EVERY_FAILING
    } else {
        PROBE_EVERY
    };
    c.and_then(|c| c.probed_at)
        .is_none_or(|at| clock::since(now, at) >= every || now < at)
}

/// Ask the ballot box for a registered election's head without keeping it, to learn that it
/// still holds the election (before voting opens, when no head is kept). Best effort.
pub async fn probe(state: &AppState, election_id: &str, now: SystemTime) {
    let ks = state.elections.ks();
    let Ok(Some(rec)) = store::get(ks, election_id).await else {
        return;
    };
    let payload = json!({ "community": community_did(state).await, "electionId": election_id });
    let answer = exchange(state, &rec.ballot_box, "voting/board/head", &payload).await;
    if let Err(e) = store::update(ks, election_id, |r| {
        r.box_contact
            .get_or_insert_with(BoxContact::default)
            .probed_at = Some(now);
    })
    .await
    {
        tracing::warn!(election = election_id, error = %e, "could not record a probe of the ballot box");
    }
    heard_from_box(state, election_id, &answer, now).await;
}

/// Record what `answer` told the community about the ballot box of the registered election
/// `election_id`, log what changed, and act on `electionUnknown` ([`lost_by_box`]).
async fn heard_from_box(
    state: &AppState,
    election_id: &str,
    answer: &Result<BoxAnswer, LinkError>,
    now: SystemTime,
) {
    let heard = heard(answer);
    let ks = state.elections.ks();
    let recorded = store::update(ks, election_id, |rec| {
        let before = rec.box_contact.clone().unwrap_or_default();
        let c = rec.box_contact.get_or_insert_with(BoxContact::default);
        match &heard {
            Heard::Answered | Heard::Unknown => {
                c.last_answered_at = Some(now);
                c.failing_since = None;
                c.failures = 0;
                c.last_error = None;
                if heard == Heard::Answered {
                    c.unknown_since = None;
                } else {
                    c.unknown_since.get_or_insert(now);
                }
            }
            Heard::Unanswered(why) => {
                c.failing_since.get_or_insert(now);
                c.failures = c.failures.saturating_add(1);
                c.last_error = Some(why.clone());
            }
        }
        (before, rec.clone())
    })
    .await;
    let (before, rec) = match recorded {
        Ok(Some(r)) => r,
        Ok(None) => return,
        Err(e) => {
            tracing::warn!(election = election_id, error = %e, "could not record what the ballot box answered");
            return;
        }
    };
    let ballot_box = rec.ballot_box.as_str();
    match &heard {
        // Said on the first failure and on recovery; the failures between are counted, not logged.
        Heard::Unanswered(why) if before.failing_since.is_none() => tracing::warn!(
            election = election_id, %ballot_box, error = %why,
            "the ballot box did not answer for a registered election; asking again on later passes \
             (an administrator is asked to look after a day)"
        ),
        Heard::Unanswered(why) => tracing::debug!(
            election = election_id, %ballot_box, failures = rec.box_contact.as_ref().map_or(0, |c| c.failures),
            error = %why, "the ballot box still does not answer"
        ),
        Heard::Answered if before.failing_since.is_some() || before.unknown_since.is_some() => {
            tracing::info!(
                election = election_id, %ballot_box, unanswered = before.failures,
                "the ballot box answers for the election again"
            );
        }
        Heard::Answered => {}
        Heard::Unknown => lost_by_box(state, &rec, before.unknown_since.is_none(), now).await,
    }
}

/// Whether the community may register `rec` again by itself after its ballot box answered
/// `electionUnknown`: only while nothing can have been cast or kept on the board it lost. Before
/// voting opens nobody has cast; with no head kept, no trustee key formed and no decryption
/// authorized, the community holds nothing a new board would contradict (VTI-VOT-050,
/// VTI-VOT-051). The manifest is unchanged, so the registration is the one voters' tickets are
/// bound to (VTI-VOT-013). After that, a new board is not the board voters cast on, and only an
/// administrator decides.
#[must_use]
pub fn may_register_again(rec: &ElectionRecord, now: SystemTime) -> bool {
    rec.standing == Standing::Registered
        && now < rec.voting_opens
        && rec.checkpoints.is_empty()
        && rec.election_key.is_none()
        && rec.ceremony.is_none()
        && !rec.decryption_authorized
        && !rec.issuance_stopped
        && !rec.close_in_flight
        && rec.pending_end.is_none()
}

/// The ballot box answered `electionUnknown` for the registered election `rec`. Register it again
/// where [`may_register_again`] allows; otherwise leave it to an administrator
/// (`elections.ballotBox.review`, raised by the action list's sweep).
async fn lost_by_box(state: &AppState, rec: &ElectionRecord, first: bool, now: SystemTime) {
    let id = rec.election_id.as_str();
    if may_register_again(rec, now) {
        let moved = store::update(state.elections.ks(), id, |cur| {
            if !may_register_again(cur, now) {
                return false;
            }
            cur.standing = Standing::PendingRegistration;
            cur.delivery = Some(Delivery {
                attempts: 0,
                next_at: now,
                last_error: None,
            });
            if let Some(c) = cur.box_contact.as_mut() {
                c.unknown_since = None;
            }
            true
        })
        .await;
        match moved {
            Ok(Some(true)) => {
                tracing::warn!(
                    election = id, ballot_box = %rec.ballot_box,
                    "the ballot box no longer holds this election; voting has not opened and no \
                     head was kept, so it is registered again"
                );
                super::sweeper::audit(state, id, "registeringAgain", "electionUnknown".into())
                    .await;
            }
            Ok(_) => {}
            Err(e) => {
                tracing::warn!(election = id, error = %e, "could not register again an election its ballot box lost");
            }
        }
        return;
    }
    if first {
        tracing::warn!(
            election = id, ballot_box = %rec.ballot_box, heads_kept = rec.checkpoints.len(),
            security_alert = true,
            "the ballot box no longer holds this election, and it cannot be registered again: \
             voting has opened or a board head was kept, so a new board would not be the one \
             voters cast on. An administrator is asked to look (elections.ballotBox.review)"
        );
        super::sweeper::audit(state, id, "ballotBoxLostElection", "electionUnknown".into()).await;
    }
}

/// An administrator asked, from the action list, that the community try the ballot box again for
/// `election_id` now (`elections.ballotBox.review` approved). What came of it, for the decision's
/// result; `Err` leaves the item open, with the reason shown.
///
/// # Errors
/// A store failure, or why the ballot box is still not answering for the election.
pub async fn ask_box_again(
    state: &AppState,
    election_id: &str,
    now: SystemTime,
) -> Result<Value, String> {
    let ks = state.elections.ks();
    let rec = store::get(ks, election_id)
        .await
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("no election {election_id}"))?;
    match rec.standing {
        Standing::PendingRegistration | Standing::RegistrationRefused => {
            // A refused registration is delivered again only on an administrator's word: the
            // refusal may have been fixed at the box (its `[communities] allowed`, say).
            let mut rec = rec;
            if rec.standing == Standing::RegistrationRefused {
                let reopen = |r: &mut ElectionRecord| {
                    r.standing = Standing::PendingRegistration;
                    r.refusal = None;
                    r.delivery = None;
                };
                store::update(ks, election_id, reopen)
                    .await
                    .map_err(|e| e.to_string())?;
                reopen(&mut rec);
            }
            match deliver_registration(state, rec, now)
                .await
                .map_err(|e| e.to_string())?
            {
                Delivered::Registered(_) => {
                    super::sweeper::audit(state, election_id, "registered", "success".into()).await;
                    Ok(json!({ "electionId": election_id, "registered": true }))
                }
                Delivered::Pending(r) => Err(format!(
                    "the ballot box {} did not answer: {}. The community keeps delivering the \
                     registration by itself",
                    r.ballot_box,
                    r.delivery
                        .and_then(|d| d.last_error)
                        .unwrap_or_else(|| "no answer".into())
                )),
                Delivered::Refused { rec, code, message } => {
                    store::update(ks, election_id, |cur| {
                        cur.standing = Standing::RegistrationRefused;
                        cur.refusal = Some(store::BoxRefusal {
                            code: code.clone(),
                            message: message.clone(),
                        });
                        cur.delivery = None;
                    })
                    .await
                    .map_err(|e| e.to_string())?;
                    Err(format!(
                        "the ballot box {} refused the registration again: {code} {message}",
                        rec.ballot_box
                    ))
                }
            }
        }
        Standing::Registered | Standing::Closed => {
            probe(state, election_id, now).await;
            let rec = store::get(ks, election_id)
                .await
                .map_err(|e| e.to_string())?
                .ok_or_else(|| format!("no election {election_id}"))?;
            match store::box_trouble(&rec, now) {
                // Registered again by the probe: the sweeper delivers it.
                _ if rec.standing == Standing::PendingRegistration => {
                    Ok(json!({ "electionId": election_id, "registeringAgain": true }))
                }
                Some(BoxTrouble::Unknown { .. }) => Err(format!(
                    "the ballot box {} still holds no election {election_id}, and it cannot be \
                     registered again: {}. Restore the ballot box's journal for it, or cancel \
                     the election and create it again",
                    rec.ballot_box,
                    if now >= rec.voting_opens {
                        "voting has opened"
                    } else {
                        "a board head was kept"
                    }
                )),
                _ => match rec.box_contact.as_ref().and_then(|c| c.failing_since) {
                    Some(_) => Err(format!(
                        "the ballot box {} did not answer: {}. The community keeps asking by itself",
                        rec.ballot_box,
                        rec.box_contact
                            .and_then(|c| c.last_error)
                            .unwrap_or_else(|| "no answer".into())
                    )),
                    None => Ok(json!({ "electionId": election_id, "answering": true })),
                },
            }
        }
        _ => Ok(json!({ "electionId": election_id, "nothingToDo": true })),
    }
}

/// The link to `ballot_box`, where a request can be sent to it at all.
async fn box_link<'a>(
    state: &'a AppState,
    ballot_box: &str,
) -> Result<&'a Arc<dyn BallotBoxChannel>, LinkError> {
    // Every request to a ballot box goes to one this community still trusts (VTI-VOT-082): a box
    // dropped from the list after an election was created is sent nothing more.
    if state
        .config
        .read()
        .await
        .voting
        .trusted(ballot_box)
        .is_none()
    {
        return Err(LinkError::Unavailable(format!(
            "{ballot_box} is no longer a ballot box this community trusts"
        )));
    }
    state.elections.link().ok_or_else(|| {
        LinkError::Unavailable("this VTC has no messaging link to ballot boxes".into())
    })
}

async fn exchange(
    state: &AppState,
    ballot_box: &str,
    task: &str,
    payload: &Value,
) -> Result<BoxAnswer, LinkError> {
    box_link(state, ballot_box)
        .await?
        .exchange(
            ballot_box,
            &format!("{SPEC}{task}/{}", box_version(task)),
            payload,
        )
        .await
}

/// Whether `manifest` can be registered under `voting/election/register/0.3`, whose manifest
/// (voting/_shared/0.3) has no `credential` roll.
fn fits_register_0_3(manifest: &Value) -> bool {
    manifest["roll"]["rule"] != "credential"
}

/// Whether `manifest` can be registered under `voting/election/register/0.2`, whose schema
/// (voting/_shared/0.2) also holds `textReleaseThreshold` to 10 or more (VTI-VOT-065).
fn fits_register_0_2(manifest: &Value) -> bool {
    fits_register_0_3(manifest)
        && manifest["textReleaseThreshold"]
            .as_u64()
            .is_some_and(|t| t >= 10)
}

/// The version of a ballot-box task the community sends: `voting/board/read` at 0.2, whose
/// lifecycle entries name their instant `occurredAt` (voting/_shared/0.2), every other task this
/// path sends at 0.1, its current version. `voting/election/register` and
/// `voting/election/show` carry the manifest and go through [`exchange_with_manifest`].
fn box_version(task: &str) -> &'static str {
    match task {
        "voting/board/read" => "0.2",
        _ => "0.1",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vti_vot_051_an_election_is_registered_again_only_before_anything_was_cast_or_kept() {
        let now = SystemTime::now();
        let mut rec = store::test_record(now);
        rec.voting_opens = now + clock::hours(2);
        assert!(may_register_again(&rec, now));
        // Voting has opened: someone may have cast on the lost board.
        assert!(!may_register_again(&rec, now + clock::hours(3)));
        // A head kept: a new board would be inconsistent with it.
        rec.checkpoints.push(json!({ "head": { "treeSize": 0 } }));
        assert!(!may_register_again(&rec, now));
        rec.checkpoints.clear();
        // The trustees' key was formed on the lost board.
        rec.election_key = Some(json!({}));
        assert!(!may_register_again(&rec, now));
        rec.election_key = None;
        rec.issuance_stopped = true;
        assert!(!may_register_again(&rec, now));
    }

    #[test]
    fn a_registered_election_is_probed_before_voting_opens_and_more_often_while_failing() {
        let now = SystemTime::now();
        let mut rec = store::test_record(now);
        rec.voting_opens = now + clock::days(2);
        assert!(probe_due(&rec, now), "never probed");
        rec.box_contact = Some(BoxContact {
            probed_at: Some(now),
            ..BoxContact::default()
        });
        assert!(!probe_due(&rec, now + clock::hours(2)));
        assert!(probe_due(&rec, now + PROBE_EVERY));
        rec.box_contact.as_mut().unwrap().failing_since = Some(now);
        assert!(probe_due(&rec, now + PROBE_EVERY_FAILING));
        // Once voting opens, heads are read instead.
        assert!(!probe_due(&rec, now + clock::days(3)));
    }

    #[test]
    fn the_delivery_backoff_grows_to_its_cap() {
        assert_eq!(delivery_backoff(0).as_secs() as i64, DELIVERY_BASE_SECS);
        assert_eq!(delivery_backoff(1).as_secs() as i64, DELIVERY_BASE_SECS * 2);
        assert_eq!(delivery_backoff(40).as_secs() as i64, DELIVERY_CAP_SECS);
    }
}
