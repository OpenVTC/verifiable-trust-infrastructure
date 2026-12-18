//! `POST /v1/invitations` — issue an **Invitation Credential** (VIC) to a
//! prospective member (the operator side of the VIC auto-join ceremony).
//!
//! The community admin enters an invitee DID; the VTC mints a short-lived,
//! revocable VIC bound to that DID and signed by the community key, and returns
//! the signed credential for **out-of-band delivery** (copy / QR) to the
//! invitee. The invitee later presents it inside a join VP and is auto-admitted
//! (`credentials::invitation_verify` + the default `join.rego`).
//!
//! Auth: Admin / Moderator / Issuer — the roles that grow + vouch for
//! membership. The issuance itself (slot allocation, signing, schema check)
//! lives in [`crate::credentials::invitation`]; this is the thin authenticated
//! REST surface over it.

use serde::Serialize;
use serde_json::Value as JsonValue;
use std::time::{Duration, SystemTime};
use tracing::info;

use vtc_audit::{AuditEvent, InvitationDeliveredData, InvitationIssuedData, InvitationRevokedData};
use vti_common::error::AppError;

use crate::acl::{VtcRole, get_acl_entry};
use crate::credentials::invitation::{DEFAULT_INVITATION_VALIDITY, issue_invitation};
use crate::credentials::invitation_registry::{
    InvitationRecord, get_invitation, list_invitations, store_invitation,
};
use crate::error::TaskError;
use crate::server::AppState;
use crate::status_list;

/// Upper bound on a caller-requested validity — an invite is a short-lived
/// onboarding artifact, not a standing credential.
const MAX_VALIDITY_DAYS: i64 = 90;

#[derive(Debug, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct IssueInvitationResponse {
    /// Echo of the invited DID.
    pub subject_did: String,
    /// The VIC's `validUntil` (RFC3339), for the operator UI to display.
    pub valid_until: Option<String>,
    /// The signed Invitation Credential — handed to the invitee out-of-band
    /// (copy / QR). The invitee presents it back in a join request.
    pub vic: JsonValue,
}

/// `vtc/invitations/issue/0.1`, by `actor`. A signed document served by the
/// spine (`trust_tasks::community_tasks`).
pub(crate) async fn issue(
    state: &AppState,
    actor: &str,
    body: vti_specs::vtc::invitations::issue::v0_1::Payload,
) -> Result<IssueInvitationResponse, TaskError> {
    let subject_did = String::from(body.subject_did);
    let validity_days = body
        .validity_days
        .map(|d| u32::try_from(d.get()).unwrap_or(u32::MAX));
    let role = body.role.map(String::from);
    state
        .credential_signer
        .as_ref()
        .ok_or_else(|| AppError::Internal("credential signer not configured".into()))?;
    let issuer = crate::credentials::Issuer::of(state).await?;

    // Auth: `vtc.invitations.manage`, read from the inviter's live entry
    // (vtc-admin-roles.md §4).
    let acl = crate::acl::require_capability(
        &state.acl_ks,
        actor,
        crate::acl::Capability::InvitationsManage,
        None,
    )
    .await?;

    // An invite is for a *prospective* member.
    if !subject_did.starts_with("did:") {
        return Err(AppError::Validation("subjectDid must be a DID".into()).into());
    }
    // "Already a member" means a *current* (ACL-present) member — not a departed
    // one whose tombstone Member row lingers after a Tombstone/Historical
    // removal. A departed member can be re-invited (re-join overwrites the
    // tombstone with a fresh membership), so gate on the ACL, not the Member row.
    if get_acl_entry(&state.acl_ks, &subject_did).await?.is_some() {
        return Err(AppError::Conflict(format!(
            "{} is already a current member — no invitation needed",
            subject_did
        ))
        .into());
    }

    let validity = match validity_days {
        Some(d) if d == 0 || (d as i64) > MAX_VALIDITY_DAYS => {
            return Err(AppError::Validation(format!(
                "validityDays must be between 1 and {MAX_VALIDITY_DAYS}"
            ))
            .into());
        }
        Some(d) => Duration::from_secs(u64::from(d) * 86_400),
        None => DEFAULT_INVITATION_VALIDITY,
    };

    // A role grant on the invite must parse to a known role and may never be
    // `admin` — a join can't grant admin (host privilege ceiling), so we refuse
    // it at issuance rather than mint an invite that would be denied on redeem.
    if let Some(role) = role.as_deref() {
        // Only an unparseable role is `unknownRole`. `admin` parses and is
        // refused below as the privilege ceiling, which the specification
        // does not describe, so it stays the framework's own refusal.
        //
        // "Not one this community defines" can mean no more than this today:
        // a community keeps no register of its `custom:<name>` roles — a
        // custom role is a name, granted whatever an operator's
        // `role_definitions.rego` grants it — so any well-formed custom name
        // is one this service can seat.
        let parsed = role.parse::<VtcRole>().map_err(|_| {
            TaskError::declared(
                INVITATION_ISSUE_ERR_UNKNOWN_ROLE,
                AppError::Validation(format!("unknown role `{role}`")),
            )
        })?;
        if !parsed.is_assignable() {
            return Err(TaskError::declared(
                INVITATION_ISSUE_ERR_UNKNOWN_ROLE,
                AppError::Validation(format!(
                    "`{role}` is not a role an invitation can seat — it marks a non-member \
                     holding git rights"
                )),
            ));
        }
        if matches!(parsed, VtcRole::Admin) {
            return Err(AppError::Validation(
                "an invitation may not grant `admin` (no admin via join)".into(),
            )
            .into());
        }
        // Conferring a role is assigning one (`vtc.roles.assign`), and a role
        // that implies administrative authority is a grant of it, bounded by
        // the inviter's own entry like any grant (VTI-ACL-071). An inviter
        // without it invites members only.
        if !matches!(parsed, VtcRole::Member) {
            if !acl.can_any(crate::acl::Capability::RolesAssign) {
                return Err(AppError::Forbidden(format!(
                    "inviting with the role `{role}` assigns a role, which takes \
                     vtc.roles.assign"
                ))
                .into());
            }
            let seated = crate::acl::VtcAclEntry::new(
                subject_did.clone(),
                parsed.clone(),
                parsed.implied_authority(),
                actor,
            );
            if let Err(refusal) =
                crate::acl::granting::check_write(&acl, &seated, crate::auth::session::now_epoch())
            {
                return Err(AppError::Forbidden(format!(
                    "an invitation with the role `{role}` grants what it implies: {refusal}"
                ))
                .into());
            }
        }
    }

    let vic = issue_invitation(
        &issuer,
        &state.status_lists_ks,
        &state.schemas_ks,
        &subject_did,
        validity,
        role.as_deref(),
    )
    .await?;
    let valid_until = vic
        .get("validUntil")
        .and_then(JsonValue::as_str)
        .map(str::to_string);

    // Record the issued VIC so it can be listed + revoked. The id + revocation
    // slot are read back from the freshly-signed credential.
    let slot_of = |vic: &JsonValue| {
        vic.pointer("/credentialStatus/statusListIndex")
            .and_then(JsonValue::as_str)
            .and_then(|s| s.parse::<u32>().ok())
    };
    let recorded = async {
        let id = vic
            .get("id")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| AppError::Internal("issued VIC has no `id`".into()))?
            .to_string();
        let slot = slot_of(&vic)
            .ok_or_else(|| AppError::Internal("issued VIC has no usable statusListIndex".into()))?;
        store_invitation(
            &state.invitations_ks,
            &InvitationRecord {
                id: id.clone(),
                subject_did: subject_did.clone(),
                slot,
                role: role.clone(),
                issued_by: actor.to_string(),
                issued_at: vti_rooms::clock::now(),
                valid_until: valid_until.clone(),
                revoked_at: None,
                // Kept for `deliver`, which offers it to the invitee later.
                credential: Some(vic.clone()),
                offer_code: None,
            },
        )
        .await?;
        Ok::<_, AppError>((id, slot))
    }
    .await;
    let (id, slot) = match recorded {
        Ok(recorded) => recorded,
        Err(e) => {
            // The VIC is signed and reached nobody, but the store may have
            // written the record before failing to say so (a lost reply), so
            // the slot is kept, never handed out again: one slot, against two
            // holders sharing it. A VIC whose slot cannot be read leaves the
            // reservation to the boot sweep, which keeps it.
            let list_id = vic
                .pointer("/credentialStatus/statusListCredential")
                .and_then(JsonValue::as_str);
            if let (Some(slot), Some(list_id)) = (slot_of(&vic), list_id) {
                crate::status_list::settle_unissued(
                    &state.status_lists_ks,
                    affinidi_status_list::StatusPurpose::Revocation,
                    slot,
                    list_id,
                    true,
                )
                .await;
            }
            return Err(e.into());
        }
    };
    // The slot's owner is stored: its reservation is settled (L-B).
    crate::status_list::confirm_issued(
        &state.status_lists_ks,
        affinidi_status_list::StatusPurpose::Revocation,
        slot,
    )
    .await;

    if let Some(writer) = state.audit_writer.as_ref() {
        writer
            .write(
                actor,
                Some(&subject_did),
                AuditEvent::InvitationIssued(InvitationIssuedData {
                    invitation_id: id.clone(),
                    subject_did: subject_did.clone(),
                    role: role.clone(),
                    valid_until: valid_until.clone().unwrap_or_default(),
                    status_list_index: Some(slot),
                }),
            )
            .await?;
    }

    info!(
        actor = %actor,
        subject = %subject_did,
        vic_id = %id,
        "issued an invitation credential (VIC)"
    );

    Ok(IssueInvitationResponse {
        subject_did,
        valid_until,
        vic,
    })
}

// ── List + revoke ─────────────────────────────────────────────────────────

/// One row of the invitation list (the registry record, body-free).
#[derive(Debug, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct InvitationListItem {
    pub id: String,
    pub subject_did: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    pub issued_by: String,
    pub issued_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub valid_until: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<String>,
}

impl From<InvitationRecord> for InvitationListItem {
    fn from(r: InvitationRecord) -> Self {
        // One timestamp form per row: `validUntil` is echoed from the signed
        // credential (`…Z`, whole seconds), so the record's own instants are
        // written the same way rather than chrono's default `+00:00` with
        // microseconds (OBS-04).
        let instant = |t: SystemTime| vti_rooms::clock::rfc3339_secs(t);
        Self {
            id: r.id,
            subject_did: r.subject_did,
            role: r.role,
            issued_by: r.issued_by,
            issued_at: instant(r.issued_at),
            valid_until: r.valid_until,
            revoked_at: r.revoked_at.map(instant),
        }
    }
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct InvitationListResponse {
    pub invitations: Vec<InvitationListItem>,
}

/// What an inviter may manage: every invitation (an `Admin`), or only the
/// ones it issued itself (a `Moderator` or `Issuer`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InviterScope {
    All,
    OwnOnly,
}

impl InviterScope {
    fn covers(self, record: &InvitationRecord, actor: &str) -> bool {
        self == Self::All || record.issued_by == actor
    }
}

/// Auth gate shared by the invitation ops: `vtc.invitations.manage`, and how
/// far the caller's authority over issued invitations reaches.
///
/// An inviter grows the community; it does not manage the invitations other
/// inviters issued unless it also assigns roles (`vtc.roles.assign`, a
/// community administrator) — their invitees, revocations and offers are not
/// its to see or act on, so an invitation outside its scope answers exactly as
/// one that does not exist.
async fn require_inviter(state: &AppState, did: &str) -> Result<InviterScope, AppError> {
    let acl = crate::acl::require_capability(
        &state.acl_ks,
        did,
        crate::acl::Capability::InvitationsManage,
        None,
    )
    .await?;
    Ok(if acl.can(crate::acl::Capability::RolesAssign, None) {
        InviterScope::All
    } else {
        InviterScope::OwnOnly
    })
}

pub(crate) async fn list(
    state: &AppState,
    actor: &str,
) -> Result<InvitationListResponse, AppError> {
    let scope = require_inviter(state, actor).await?;
    let invitations = list_invitations(&state.invitations_ks)
        .await?
        .into_iter()
        .filter(|r| scope.covers(r, actor))
        .map(InvitationListItem::from)
        .collect();
    Ok(InvitationListResponse { invitations })
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
#[schema(as = InvitationRevokeResponse)]
#[serde(rename_all = "camelCase")]
pub struct RevokeResponse {
    pub id: String,
    pub revoked_at: String,
    /// True if this call performed the revocation; false if it was already
    /// revoked (idempotent).
    pub newly_revoked: bool,
}

pub(crate) async fn revoke(
    state: &AppState,
    actor: &str,
    id: String,
) -> Result<RevokeResponse, TaskError> {
    let scope = require_inviter(state, actor).await?;

    let mut record = get_invitation(&state.invitations_ks, &id)
        .await?
        // One outside the caller's scope is as absent as one never issued: a
        // Moderator learns nothing of another inviter's invitations.
        .filter(|r| scope.covers(r, actor))
        .ok_or_else(|| {
            TaskError::declared(
                INVITATION_REVOKE_ERR_NOT_FOUND,
                AppError::NotFound(format!("no invitation with id {id}")),
            )
        })?;

    // Idempotent: an already-revoked invite reports its prior revocation.
    if let Some(revoked_at) = record.revoked_at {
        return Ok(RevokeResponse {
            id,
            revoked_at: vta_sdk::tt_time::stamp_offset(revoked_at),
            newly_revoked: false,
        });
    }

    // Flip the revocation status-list bit at the VIC's slot — locked RMW so a
    // concurrent allocate/flip can't clobber it (P0.1).
    let slot = record.slot;
    status_list::with_locked(
        &state.status_lists_ks,
        affinidi_status_list::StatusPurpose::Revocation,
        |sl| {
            status_list::flip(sl, slot, true)
                .map_err(|e| AppError::Internal(format!("flip revocation bit {slot}: {e}")))
        },
    )
    .await?;

    let now = vti_rooms::clock::now();
    record.revoked_at = Some(now);
    store_invitation(&state.invitations_ks, &record).await?;

    if let Some(writer) = state.audit_writer.as_ref() {
        writer
            .write(
                actor,
                Some(&record.subject_did),
                AuditEvent::InvitationRevoked(InvitationRevokedData {
                    invitation_id: id.clone(),
                    subject_did: Some(record.subject_did.clone()),
                    newly_revoked: true,
                }),
            )
            .await?;
    }

    info!(actor = %actor, vic_id = %id, slot, "revoked an invitation credential (VIC)");

    Ok(RevokeResponse {
        id,
        revoked_at: vta_sdk::tt_time::stamp_offset(now),
        newly_revoked: true,
    })
}

/// `vtc/invitations/issue:unknownRole`, read from the generated bindings.
pub const INVITATION_ISSUE_ERR_UNKNOWN_ROLE: &str =
    vti_specs::vtc::invitations::issue::v0_1::error_codes::UNKNOWN_ROLE.code;
/// `vtc/invitations/revoke:notFound`, read from the generated bindings.
pub const INVITATION_REVOKE_ERR_NOT_FOUND: &str =
    vti_specs::vtc::invitations::revoke::v0_1::error_codes::NOT_FOUND.code;

use vti_specs::vtc::invitations::deliver::v0_1::error_codes as deliver_codes;

/// `vtc/invitations/deliver:notFound`, read from the generated bindings.
pub const INVITATION_DELIVER_ERR_NOT_FOUND: &str = deliver_codes::NOT_FOUND.code;
/// `vtc/invitations/deliver:revoked`, read from the generated bindings.
pub const INVITATION_DELIVER_ERR_REVOKED: &str = deliver_codes::REVOKED.code;
/// `vtc/invitations/deliver:noRoute`, read from the generated bindings.
pub const INVITATION_DELIVER_ERR_NO_ROUTE: &str = deliver_codes::NO_ROUTE.code;

/// A `deliver` refusal. The three the specification declares carry their code
/// beside the usual `error` member; anything else renders as every other VTC
/// error does. `expired` is the framework's standard code, reported as a 410.
pub enum DeliverError {
    NotFound(String),
    Revoked(String),
    NoRoute(String),
    Other(AppError),
}

impl From<AppError> for DeliverError {
    fn from(e: AppError) -> Self {
        Self::Other(e)
    }
}

impl From<DeliverError> for crate::error::TaskError {
    fn from(e: DeliverError) -> Self {
        use crate::error::TaskError;
        match e {
            DeliverError::NotFound(m) => {
                TaskError::declared(INVITATION_DELIVER_ERR_NOT_FOUND, AppError::NotFound(m))
            }
            DeliverError::Revoked(m) => {
                TaskError::declared(INVITATION_DELIVER_ERR_REVOKED, AppError::Conflict(m))
            }
            DeliverError::NoRoute(m) => {
                TaskError::declared(INVITATION_DELIVER_ERR_NO_ROUTE, AppError::Validation(m))
            }
            // A lapsed invitation is the framework's standard `expired`.
            DeliverError::Other(AppError::Gone(m)) => {
                TaskError::declared("expired", AppError::Gone(m))
            }
            DeliverError::Other(e) => TaskError::App(e),
        }
    }
}

/// The delivery channels this build implements.
#[derive(Clone, Copy)]
enum Channel {
    Message,
    Offer,
}

/// How long a delivery offer lives, at most: long enough for an invitee to
/// act on a pushed offer or a printed QR code, and never longer than the
/// invitation itself.
const DELIVERY_OFFER_TTL: Duration = Duration::from_secs(7 * 86_400);

/// The OID4VCI credential configuration an invitation is offered under.
const VIC_CONFIGURATION: &str = "VIC";

/// Deliver an issued invitation to the DID it admits
/// (`vtc/invitations/deliver/0.1`, Keyring VTI-21 / VTI-32).
///
/// Records a single-use offer bound to the invited DID — withdrawing any
/// earlier one — and either pushes it to that DID as a
/// `credential-exchange/offer` (`message`) or returns it for a QR code
/// (`offer`). The invitation credential is released only by
/// `credential-exchange/request` with a key-binding proof by the invited
/// DID's key, so the offer itself admits no one else; it is never in this
/// response.
pub(crate) async fn deliver(
    state: &AppState,
    actor: &str,
    body: vti_specs::vtc::invitations::deliver::v0_1::Payload,
) -> Result<vti_specs::vtc::invitations::deliver::v0_1::Response, DeliverError> {
    use vti_specs::vtc::invitations::deliver::v0_1 as spec;

    let scope = require_inviter(state, actor).await?;
    let payload = body;
    let id = payload.id.to_string();
    // The generated channel is `#[non_exhaustive]`: a channel a later
    // specification adds is refused here, not guessed at.
    let channel = match payload.channel {
        spec::PayloadChannel::Message => Channel::Message,
        spec::PayloadChannel::Offer => Channel::Offer,
        other => {
            return Err(AppError::Validation(format!(
                "this community does not deliver over channel {other:?}"
            ))
            .into());
        }
    };

    let mut record = get_invitation(&state.invitations_ks, &id)
        .await?
        .filter(|r| scope.covers(r, actor))
        .ok_or_else(|| DeliverError::NotFound(format!("no invitation with id {id}")))?;
    if record.is_revoked() {
        return Err(DeliverError::Revoked(format!(
            "invitation {id} has been revoked"
        )));
    }
    let now = vti_rooms::clock::now();
    let lapses = record
        .valid_until
        .as_deref()
        .and_then(vti_rooms::clock::parse_rfc3339);
    if lapses.is_some_and(|t| t <= now) {
        return Err(AppError::Gone(format!("expired: invitation {id} has lapsed")).into());
    }
    let credential = record.credential.clone().ok_or_else(|| {
        DeliverError::Other(AppError::Conflict(format!(
            "invitation {id} was issued before delivery existed, and its credential was \
             returned once and not kept. Issue a new invitation to {} and deliver that.",
            record.subject_did
        )))
    })?;
    let vtc_did = state
        .config
        .read()
        .await
        .vtc_did
        .clone()
        .ok_or_else(|| AppError::Internal("VTC DID not configured".into()))?;

    // `message` needs a route to the invitee before anything is recorded, so a
    // refusal leaves the live offer (if any) as it was.
    if matches!(channel, Channel::Message)
        && !can_authcrypt_to(state.did_resolver.as_ref(), &record.subject_did).await
    {
        return Err(DeliverError::NoRoute(format!(
            "{} does not resolve to a key this community can encrypt the offer to. \
             Deliver with channel `offer` and hand it over as a QR code.",
            record.subject_did
        )));
    }

    let ttl = match lapses {
        Some(t) => vti_rooms::clock::since(t, now).min(DELIVERY_OFFER_TTL),
        None => DELIVERY_OFFER_TTL,
    };
    // At most one live offer per invitation: withdraw the last one first.
    if let Some(old) = record.offer_code.take() {
        crate::credentials::exchange::withdraw_offer(&state.join_requests_ks, &old).await?;
    }
    let (offer, code) = crate::credentials::exchange::make_offer(
        &state.join_requests_ks,
        &vtc_did,
        vec![VIC_CONFIGURATION.to_string()],
        credential,
        &record.subject_did,
        ttl,
        now,
    )
    .await?;
    record.offer_code = Some(code);
    store_invitation(&state.invitations_ks, &record).await?;
    let expires_at = vti_rooms::clock::add(now, ttl);

    let offer_json = serde_json::to_value(&offer)
        .map_err(|e| AppError::Internal(format!("serialise offer: {e}")))?;
    let returned_offer = match channel {
        Channel::Message => {
            // A signed `credential-exchange/offer`, over whichever transport
            // the invitee speaks. Its `request` answer threads on this id.
            if let Err(e) = crate::credentials::delivery::push_document(
                state,
                &record.subject_did,
                vta_sdk::protocols::credential_exchange::OFFER,
                serde_json::json!({ "credential_offer": offer_json }),
                crate::credentials::delivery::Thread::New,
            )
            .await
            {
                // Nothing went out, so no offer should be live for it.
                if let Some(code) = record.offer_code.take() {
                    crate::credentials::exchange::withdraw_offer(&state.join_requests_ks, &code)
                        .await?;
                    store_invitation(&state.invitations_ks, &record).await?;
                }
                return Err(e.into());
            }
            None
        }
        Channel::Offer => match offer_json {
            JsonValue::Object(map) => Some(map),
            _ => {
                return Err(
                    AppError::Internal("offer did not serialise to an object".into()).into(),
                );
            }
        },
    };

    let channel_name = match channel {
        Channel::Message => "message",
        Channel::Offer => "offer",
    };
    if let Some(writer) = state.audit_writer.as_ref() {
        writer
            .write(
                actor,
                Some(&record.subject_did),
                AuditEvent::InvitationDelivered(InvitationDeliveredData {
                    invitation_id: id.clone(),
                    subject_did: record.subject_did.clone(),
                    channel: channel_name.to_string(),
                    expires_at: vta_sdk::tt_time::stamp_offset(expires_at),
                }),
            )
            .await?;
    }
    // R1.1: over `message` the offer is only queued here — the push engine logs
    // `trust-task push delivered` when there is evidence the invitee collected
    // it. Over `offer` it is handed back to the caller for out-of-band hand-off.
    match channel {
        Channel::Message => info!(
            actor = %actor,
            vic_id = %id,
            channel = channel_name,
            "queued an invitation offer for delivery to the invitee"
        ),
        Channel::Offer => info!(
            actor = %actor,
            vic_id = %id,
            channel = channel_name,
            "returned an invitation offer for out-of-band hand-off"
        ),
    }

    let response: spec::Response = spec::Response::builder()
        .id(id)
        .channel(match channel {
            Channel::Message => spec::ResponseChannel::Message,
            Channel::Offer => spec::ResponseChannel::Offer,
        })
        // No offer for a `message` delivery: the member is left out.
        .offer(returned_offer)
        .expires_at(vta_sdk::tt_time::stamp(expires_at))
        .try_into()
        .map_err(|e| AppError::Internal(format!("build deliver response: {e}")))?;
    Ok(response)
}

/// Whether an offer can be sent to `did` over DIDComm: it resolves, and names
/// a key-agreement key to encrypt to. An advertised service is not required —
/// a DID with none (a `did:peer:2` holding only keys) is reached through the
/// community's mediator, as members already are for credential delivery.
async fn can_authcrypt_to(
    resolver: Option<&affinidi_did_resolver_cache_sdk::DIDCacheClient>,
    did: &str,
) -> bool {
    let Some(resolver) = resolver else {
        return false;
    };
    let Ok(resolved) = resolver.resolve(did).await else {
        return false;
    };
    serde_json::to_value(&resolved.doc)
        .ok()
        .and_then(|doc| {
            doc.get("keyAgreement")
                .and_then(JsonValue::as_array)
                .map(|a| !a.is_empty())
        })
        .unwrap_or(false)
}
