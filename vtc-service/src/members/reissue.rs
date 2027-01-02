//! New membership credentials for every member, after a key rotation that ended
//! the old ones.
//!
//! At key assurance level 1 a community signs credentials with its one key. When
//! its VTA rotates that key, what the old key signed no longer verifies. `vtc
//! members reissue` ([`crate::members_cli`]) records a run while the VTC is
//! stopped; the running VTC works it off ([`spawn`]).
//!
//! # Records (`community` keyspace)
//!
//! | Key | Value |
//! |---|---|
//! | `member-reissue` | the [`Run`], with the count and the names of who is missing |
//! | `member-reissue:<run>:<did>` | the member's [`Row`] |
//! | `member-reissue-due` | the keys that refreshes took over, until a run is recorded ([`note_due`]) |
//!
//! [`begin`] writes a row for everyone who was a member then. Whoever joins or
//! renews later gets credentials under the present key anyway.
//!
//! # Crash-safe
//!
//! A row names the credential the run replaces ([`Row::replaces`]). A member who
//! still holds that one is issued new ones; a member who holds another already has
//! them, and they are only sent. So nobody is issued to twice, wherever a run
//! stopped. A stop between queueing a credential and recording that can send it
//! twice.
//!
//! # What is issued
//!
//! The membership and role credentials, as `vtc/members/renew/0.1` makes them, on
//! the revocation slot the member has. Two things differ from a renewal: a
//! personhood mark is not decided again, so its credential keeps its end date;
//! and a slot that is revoked stays so, and its member gets nothing.

use std::time::{Duration, SystemTime};

use affinidi_status_list::StatusPurpose;
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use tracing::{info, warn};
use uuid::Uuid;
use vtc_audit::{AuditEvent, MembershipRenewedData};
use vti_common::error::AppError;
use vti_common::store::KeyspaceHandle;

use super::{Member, get_member};
use crate::clock;
use crate::credentials::{
    CredentialStatusRef, Issuer, LocalSigner, RoleVacParams, VmcParams, build_role_vac, build_vmc,
};
use crate::server::AppState;
use crate::status_list;

const RUN_KEY: &str = "member-reissue";
const DUE_KEY: &str = "member-reissue-due";

/// What an administrator reads while a run is due.
pub(crate) const DUE: &str = "this VTC took over a rotated key, and its members still hold \
     membership and role credentials that the old key signed: others refuse them. Stop the VTC \
     and run `vtc members reissue --yes`, then start it again. Endorsements, invitations and \
     badges are not part of that: issue them again yourself";

/// How long the credentials wait for a member who is offline.
const DELIVER_BY: Duration = Duration::from_secs(30 * 24 * 3600);
/// How often the sweeper looks, and how many members it takes each time.
const TICK: Duration = Duration::from_secs(60);
const PER_PASS: usize = 100;
/// The wait before its first pass, so it never competes with startup.
const FIRST_PASS: Duration = Duration::from_secs(30);
const RETRY_BASE: u64 = 60;
const RETRY_CAP: u64 = 6 * 60 * 60;
/// The push engine forgets a finished push after seven days. One it no longer
/// knows this long after the deadline was not seen to arrive.
const FORGOTTEN_AFTER: Duration = Duration::from_secs(5 * 24 * 3600);
/// How many missing members a [`Progress`] names.
pub const NAMED_MISSING: usize = 50;

/// One run of `vtc members reissue`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Run {
    pub id: Uuid,
    pub progress: Progress,
}

/// How far a run is: what the diagnostics and the console show.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = MemberReissueProgress)]
pub struct Progress {
    #[serde(with = "affinidi_time::serde_rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub started_at: SystemTime,
    /// When nothing was left to do. Members may still be missing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(with = "affinidi_time::serde_rfc3339_option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub finished_at: Option<SystemTime>,
    /// Members who hold credentials under the present key.
    pub done: u64,
    /// Members whose credentials are still to be issued, or on their way.
    pub open: u64,
    /// Members who did not get them, and will not from this run.
    pub missing: u64,
    /// Who is missing and why, at most 50 of them.
    pub missing_members: Vec<Missing>,
}

/// A member without credentials under the present key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = MemberReissueMissing)]
pub struct Missing {
    pub did: String,
    pub reason: Reason,
}

/// Why a member is missing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = MemberReissueReason)]
pub enum Reason {
    /// The credentials could not be issued for 30 days; the log says why.
    NotIssued,
    /// Issued, but nothing showed within 30 days that it arrived.
    NotReached,
    /// The member's credential was revoked. It is not issued again.
    Revoked,
    /// The credential carries a personhood mark and has expired, or has no end
    /// date to keep: the member renews it, and the community's policy decides
    /// about the mark.
    PersonhoodExpired,
}

impl Reason {
    /// The reason in words, for an operator.
    #[must_use]
    pub fn text(self) -> &'static str {
        match self {
            Self::NotIssued => "not issued: every try for 30 days failed; see the VTC's log",
            Self::NotReached => "issued, but not seen to arrive within 30 days",
            Self::Revoked => "the credential was revoked; not issued again",
            Self::PersonhoodExpired => {
                "the credential states personhood and has expired or has no end date; the member \
                 must renew it"
            }
        }
    }
}

/// Where a member stands in a run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", tag = "state", content = "reason")]
pub enum State {
    /// Nothing done yet.
    Waiting,
    /// The member's new credentials exist, and are not both queued for delivery.
    Issued,
    /// Both are queued for delivery.
    Sent,
    /// The member holds credentials under the present key.
    Done,
    Missing(Reason),
    /// No longer a member.
    Left,
}

/// One member of a run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Row {
    #[serde(flatten)]
    pub state: State,
    /// The id of the membership credential the run replaces. `None` where that one
    /// has no id, or the member already held the new one and it is only sent again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replaces: Option<String>,
    /// The push of the membership credential, then of the role credential.
    #[serde(default)]
    pub pushes: [Option<String>; 2],
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(with = "affinidi_time::serde_rfc3339_option")]
    pub sent_at: Option<SystemTime>,
    #[serde(default)]
    pub attempts: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(with = "affinidi_time::serde_rfc3339_option")]
    pub next_attempt_at: Option<SystemTime>,
}

impl Row {
    fn new(state: State, replaces: Option<String>) -> Self {
        Self {
            state,
            replaces,
            pushes: [None, None],
            sent_at: None,
            attempts: 0,
            next_attempt_at: None,
        }
    }

    /// Whether the run still has something to do for this member.
    fn is_open(&self) -> bool {
        matches!(self.state, State::Waiting | State::Issued | State::Sent)
    }
}

fn prefix(run: Uuid) -> String {
    format!("{RUN_KEY}:{run}:")
}

fn row_key(run: Uuid, did: &str) -> String {
    format!("{}{did}", prefix(run))
}

/// The run recorded last, finished or not.
///
/// # Errors
/// A store failure.
pub async fn current(ks: &KeyspaceHandle) -> Result<Option<Run>, AppError> {
    ks.get(RUN_KEY).await
}

/// Note that members need new credentials once `signing_key` (multibase) is the key this
/// VTC signs with. Written before that key is stored, so that a stop in between loses
/// nothing: until the key is in place the note says nothing ([`is_due`]). Keys noted
/// before stay, since one of them is still held if this refresh stops.
pub(crate) async fn note_due(ks: &KeyspaceHandle, signing_key: &str) -> Result<(), AppError> {
    let mut noted: Vec<String> = ks.get(DUE_KEY).await?.unwrap_or_default();
    if !noted.iter().any(|key| key == signing_key) {
        noted.push(signing_key.to_string());
    }
    ks.insert(DUE_KEY, &noted).await
}

/// Whether a refresh took over `signing_key`, the one this VTC signs with, and no run was
/// recorded since.
pub(crate) async fn is_due(ks: &KeyspaceHandle, signing_key: &str) -> Result<bool, AppError> {
    let noted: Option<Vec<String>> = ks.get(DUE_KEY).await?;
    Ok(noted.is_some_and(|keys| keys.iter().any(|key| key == signing_key)))
}

pub(crate) async fn not_due(ks: &KeyspaceHandle) -> Result<(), AppError> {
    ks.remove(DUE_KEY).await
}

/// Say in the log that a run is due, or forget it when every member has renewed since.
///
/// # Errors
/// A store failure.
pub async fn check_due(state: &AppState) -> Result<(), AppError> {
    let Some(signer) = &state.credential_signer else {
        return Ok(());
    };
    if !is_due(&state.community_ks, &signer.ed25519_public_multibase()).await? {
        return Ok(());
    }
    let members = plan(&state.members_ks, &state.community_ks, signer)
        .await?
        .to_issue();
    if members == 0 {
        return not_due(&state.community_ks).await;
    }
    warn!(members, "{DUE}");
    Ok(())
}

/// Every member of `run` and where they stand.
///
/// # Errors
/// A store failure, or a row that does not read.
pub async fn rows(ks: &KeyspaceHandle, run: Uuid) -> Result<Vec<(String, Row)>, AppError> {
    let prefix = prefix(run);
    ks.prefix_iter_raw(prefix.clone().into_bytes())
        .await?
        .into_iter()
        .map(|(key, raw)| {
            let did = String::from_utf8_lossy(&key[prefix.len()..]).into_owned();
            let row = serde_json::from_slice(&raw)
                .map_err(|e| AppError::Internal(format!("the reissue record of {did}: {e}")))?;
            Ok((did, row))
        })
        .collect()
}

/// Who a run would take.
#[derive(Debug, Default)]
pub struct Plan {
    rows: Vec<(String, Row)>,
}

impl Plan {
    /// Members who get new credentials.
    #[must_use]
    pub fn to_issue(&self) -> usize {
        self.count(State::Waiting)
    }

    /// Members who hold new credentials that did not reach them: sent again.
    #[must_use]
    pub fn to_send(&self) -> usize {
        self.count(State::Issued)
    }

    /// Members who need nothing.
    #[must_use]
    pub fn current(&self) -> usize {
        self.count(State::Done)
    }

    fn count(&self, state: State) -> usize {
        self.rows.iter().filter(|(_, r)| r.state == state).count()
    }
}

/// What a run has to do for each member, by whether `signer` — the keys this VTC
/// holds now — made the credential the member holds.
///
/// # Errors
/// A store failure.
pub async fn plan(
    members: &KeyspaceHandle,
    community: &KeyspaceHandle,
    signer: &LocalSigner,
) -> Result<Plan, AppError> {
    let before: std::collections::HashMap<String, Row> = match current(community).await? {
        Some(run) => rows(community, run.id).await?.into_iter().collect(),
        None => Default::default(),
    };
    let mut out = Plan::default();
    for m in super::list_members(members).await? {
        let Some(vmc) = m.current_vmc.as_ref().filter(|_| !m.is_removed()) else {
            continue;
        };
        let signed_now = serde_json::from_value(vmc.clone())
            .is_ok_and(|vc: affinidi_vc::VerifiableCredential| signer.verify(&vc).is_ok());
        let row = if !signed_now {
            Row::new(State::Waiting, m.current_vmc_id.clone())
        } else if before
            .get(&m.did)
            .is_some_and(|r| r.is_open() || r.state == State::Missing(Reason::NotReached))
        {
            Row::new(State::Issued, None)
        } else {
            Row::new(State::Done, None)
        };
        out.rows.push((m.did, row));
    }
    Ok(out)
}

/// Record a run of `plan`, in place of the one before it.
///
/// # Errors
/// A store failure. The run before stays the recorded one until the new one is
/// complete.
pub async fn begin(
    community: &KeyspaceHandle,
    plan: &Plan,
    now: SystemTime,
) -> Result<Run, AppError> {
    let before = current(community).await?;
    let id = Uuid::new_v4();
    for (did, row) in &plan.rows {
        community.insert(row_key(id, did), row).await?;
    }
    let run = Run {
        id,
        progress: progress(&plan.rows, now, now),
    };
    community.insert(RUN_KEY, &run).await?;
    not_due(community).await?;
    if let Some(before) = before {
        for (did, _) in rows(community, before.id).await? {
            community.remove(row_key(before.id, &did)).await?;
        }
    }
    Ok(run)
}

fn progress(rows: &[(String, Row)], started_at: SystemTime, now: SystemTime) -> Progress {
    let count = |f: fn(&Row) -> bool| rows.iter().filter(|(_, r)| f(r)).count() as u64;
    let missing: Vec<Missing> = rows
        .iter()
        .filter_map(|(did, r)| match r.state {
            State::Missing(reason) => Some(Missing {
                did: did.clone(),
                reason,
            }),
            _ => None,
        })
        .collect();
    let open = count(Row::is_open);
    Progress {
        started_at,
        finished_at: (open == 0).then_some(now),
        done: count(|r| r.state == State::Done),
        open,
        missing: missing.len() as u64,
        missing_members: missing.into_iter().take(NAMED_MISSING).collect(),
    }
}

/// Work off a recorded run until shutdown. Always spawned: it does nothing while
/// none is open.
pub fn spawn(state: AppState, mut shutdown: tokio::sync::watch::Receiver<bool>) {
    tokio::spawn(async move {
        if let Err(e) = check_due(&state).await {
            warn!(error = %e, "could not tell whether members need new credentials");
        }
        let mut wait = FIRST_PASS;
        loop {
            tokio::select! {
                _ = shutdown.changed() => return,
                () = tokio::time::sleep(wait) => {}
            }
            wait = TICK;
            if let Err(e) = sweep(&state, SystemTime::now()).await {
                warn!(error = %e, "issuing new membership credentials: this pass failed");
            }
        }
    });
}

/// One pass at `now` over the open run, if there is one.
///
/// # Errors
/// A store failure. What fails for one member is kept in their row and tried
/// again.
pub async fn sweep(state: &AppState, now: SystemTime) -> Result<(), AppError> {
    let ks = &state.community_ks;
    let Some(mut run) = current(ks).await? else {
        return Ok(());
    };
    if run.progress.finished_at.is_some() {
        return Ok(());
    }
    let mut all = rows(ks, run.id).await?;
    let mut taken = 0;
    for (did, row) in &mut all {
        let due = row.next_attempt_at.is_none_or(|at| at <= now);
        let before = row.clone();
        match row.state {
            State::Waiting | State::Issued if due && taken < PER_PASS => {
                taken += 1;
                if let Err(e) = issue_and_send(state, did, row, now).await {
                    row.attempts += 1;
                    let wait = RETRY_BASE
                        .saturating_mul(1 << row.attempts.min(10))
                        .min(RETRY_CAP);
                    row.next_attempt_at = Some(now + Duration::from_secs(wait));
                    warn!(
                        member = %did,
                        attempts = row.attempts,
                        error = %e,
                        "new membership credentials were not issued or not sent; trying again"
                    );
                    if clock::since(now, run.progress.started_at) > DELIVER_BY {
                        row.state = State::Missing(if row.state == State::Waiting {
                            Reason::NotIssued
                        } else {
                            Reason::NotReached
                        });
                    }
                }
            }
            State::Sent => settle(state, row, now).await?,
            _ => {}
        }
        if *row != before {
            ks.insert(row_key(run.id, did), row).await?;
        }
    }
    let progress = progress(&all, run.progress.started_at, now);
    if progress == run.progress {
        return Ok(());
    }
    run.progress = progress;
    ks.insert(RUN_KEY, &run).await?;
    if run.progress.finished_at.is_some() {
        info!(
            done = run.progress.done,
            missing = run.progress.missing,
            "new membership credentials: the run is complete"
        );
    }
    Ok(())
}

/// Issue `did`'s new credentials unless that is done, and queue each that is not
/// queued yet.
async fn issue_and_send(
    state: &AppState,
    did: &str,
    row: &mut Row,
    now: SystemTime,
) -> Result<(), AppError> {
    let member = get_member(&state.members_ks, did)
        .await?
        .filter(|m| !m.is_removed());
    let acl = crate::acl::get_acl_entry(&state.acl_ks, did).await?;
    let (Some(mut member), Some(acl)) = (member, acl) else {
        row.state = State::Left;
        return Ok(());
    };
    // Still what they held when the run began: nothing was issued since, by this
    // run or by a renewal. An old credential may have no id, and then none is named.
    if row.state == State::Waiting && member.current_vmc_id == row.replaces {
        match prepare(state, &member, now).await? {
            Prepared::Missing(reason) => {
                row.state = State::Missing(reason);
                return Ok(());
            }
            Prepared::Issue { validity, slot } => {
                member = issue(state, &member, acl.role, validity, slot).await?;
            }
        }
    }
    row.state = State::Issued;
    for (push, credential) in row
        .pushes
        .iter_mut()
        .zip([&member.current_vmc, &member.current_role_vac])
    {
        if let (None, Some(credential)) = (&*push, credential) {
            *push = Some(
                crate::credentials::delivery::deliver_within(
                    state,
                    did,
                    credential.clone(),
                    DELIVER_BY,
                )
                .await?,
            );
        }
    }
    row.state = State::Sent;
    row.sent_at = Some(now);
    row.next_attempt_at = None;
    Ok(())
}

enum Prepared {
    Issue { validity: Duration, slot: u32 },
    Missing(Reason),
}

/// What `member`'s new membership credential says, or why there is none.
async fn prepare(state: &AppState, member: &Member, now: SystemTime) -> Result<Prepared, AppError> {
    let slot = super::ops::renew::revocation_slot(state, member).await?;
    let list = revocation_list(state).await?;
    let revoked = list
        .bits
        .get(slot as usize / 8)
        .is_none_or(|byte| byte & (0x80 >> (slot % 8)) != 0);
    if revoked {
        return Ok(Prepared::Missing(Reason::Revoked));
    }
    let validity = if member.personhood {
        let until = member
            .current_vmc
            .as_ref()
            .map(|vmc| crate::credentials::ingress::validity_window(vmc, "MembershipCredential"))
            .transpose()?
            .and_then(|w| w.valid_until);
        match until {
            Some(until) if until > now => clock::since(until, now),
            _ => return Ok(Prepared::Missing(Reason::PersonhoodExpired)),
        }
    } else {
        crate::credentials::DEFAULT_VMC_VALIDITY
    };
    Ok(Prepared::Issue { validity, slot })
}

async fn revocation_list(state: &AppState) -> Result<status_list::StatusListState, AppError> {
    status_list::get_state(&state.status_lists_ks, StatusPurpose::Revocation)
        .await?
        .ok_or_else(|| AppError::Internal("the revocation status list does not exist".into()))
}

/// Make `member`'s two credentials, record them and audit it. Answers the member
/// as recorded.
async fn issue(
    state: &AppState,
    member: &Member,
    role: crate::acl::VtcRole,
    validity: Duration,
    slot: u32,
) -> Result<Member, AppError> {
    let did = member.did.as_str();
    let list = revocation_list(state).await?.list_credential_id;
    let status_ref = CredentialStatusRef::revocation(list, slot);
    let audit_writer = state
        .audit_writer
        .as_ref()
        .ok_or_else(|| AppError::Internal("audit_writer not initialised".into()))?;
    let issuer = Issuer::of(state).await?;
    let vmc_id = format!("urn:uuid:{}", Uuid::new_v4());
    let vac_id = format!("urn:uuid:{}", Uuid::new_v4());
    let vmc = build_vmc(
        &issuer,
        VmcParams::new(did)
            .with_id(vmc_id.clone())
            .with_status_ref(status_ref)
            .with_personhood(member.personhood)
            .with_validity(validity),
    )
    .await?;
    let role_vac = build_role_vac(
        &issuer,
        RoleVacParams::new(did, role.clone()).with_id(vac_id.clone()),
    )
    .await?;
    let json = |vc: &affinidi_vc::VerifiableCredential| -> Result<JsonValue, AppError> {
        serde_json::to_value(vc).map_err(|e| AppError::Internal(format!("credential: {e}")))
    };
    let (vmc, role_vac) = (json(&vmc)?, json(&role_vac)?);
    // The role may have moved while these were signed: then they are not recorded.
    let now_at = crate::acl::get_acl_entry(&state.acl_ks, did).await?;
    if now_at.is_none_or(|acl| acl.role != role) {
        return Err(AppError::Conflict(
            "the member's role changed meanwhile".into(),
        ));
    }
    // A renewal or a personhood change that came between has its own credential
    // under the present key: that one stands.
    let held = member.current_vmc_id.clone();
    let mut moved = false;
    let recorded = super::storage::edit_member(&state.members_ks, did, |m| {
        if m.current_vmc_id != held || m.is_removed() {
            return false;
        }
        // A role change replaces the role credential alone, and that one stands too.
        moved = m.current_role_vac_id != member.current_role_vac_id
            || m.status_list_index != member.status_list_index;
        if moved {
            return false;
        }
        m.status_list_index = Some(slot);
        m.record_issued_credentials(vmc, role_vac);
        true
    })
    .await?
    .ok_or_else(|| AppError::Conflict("the member left meanwhile".into()))?;
    if moved {
        return Err(AppError::Conflict(
            "the member's credentials changed meanwhile".into(),
        ));
    }
    if recorded.current_vmc_id.as_deref() == Some(vmc_id.as_str()) {
        audit_writer
            .write(
                issuer.issuer_did(),
                Some(did),
                AuditEvent::MembershipRenewed(MembershipRenewedData {
                    vmc_id,
                    role_vac_id: vac_id,
                    personhood_changed: false,
                }),
            )
            .await?;
    }
    Ok(recorded)
}

/// Read how the two pushes ended.
async fn settle(state: &AppState, row: &mut Row, now: SystemTime) -> Result<(), AppError> {
    let mut arrived = true;
    for id in row.pushes.iter().flatten() {
        match crate::member_push::outcome(state, id).await? {
            Some((delivered, ..)) => arrived &= delivered,
            None if row
                .sent_at
                .is_some_and(|at| clock::since(now, at) > DELIVER_BY + FORGOTTEN_AFTER) =>
            {
                arrived = false;
            }
            None => return Ok(()),
        }
    }
    row.state = if arrived {
        State::Done
    } else {
        State::Missing(Reason::NotReached)
    };
    Ok(())
}
