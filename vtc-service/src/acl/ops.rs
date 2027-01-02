//! The ACL operations every `acl/*` door shares, 0.1 and 0.2.
//!
//! A VTC entry carries a community role and an explicit administrative
//! authority (`crate::acl::capability`, `docs/05-design-notes/vtc-admin-roles.md`).
//! `acl/*/0.2` speaks that model directly. `acl/*/0.1` keeps working by the
//! mapping `acl/_shared/0.2` CONVENTIONS §8 describes:
//!
//! - **0.1 → 0.2.** A 0.1 entry is a community role and a `scopes` list. A VTC
//!   holds no contexts (**VTI-VTC-010**), so a non-empty `scopes` is refused;
//!   the role carries the administrative authority it implies
//!   ([`VtcRole::implied_authority`]): `admin` is a `community-admin` with the
//!   full ceiling, `moderator` and `issuer` the matching administrative role,
//!   everything else none. That is the role set rule 2 is applied to.
//! - **0.2 → 0.1.** An entry renders to 0.1 only when its authority is exactly
//!   what its community role implies ([`expressible_in_v0_1`]); 0.1 cannot
//!   express narrowed capabilities, a qualifier, an approve-only entry or a role
//!   its community role does not imply, and an entry that has any of them is
//!   refused rather than rendered lossily (CONVENTIONS §8). A 0.1 **write** to
//!   such an entry is refused for the same reason: it would replace authority
//!   0.1 cannot even describe.
//!
//! Who may write what is [`crate::acl::granting`]: the granter's stored entry
//! bounds the result on every axis (§6.3). Granting an authority-conferring
//! capability waits for the consent of its other holders
//! ([`crate::acl::admin_consent`], **VTI-APV-018**).

// The community serves `acl/*` at 0.2 (`acl/list` at 0.3), now superseded by
// the 0.3 family's `purposes`. Purposes bind a node that serves a purpose-bound
// operation (VTI-ACL-102: reads of a principal's agent memory, a VTA opening a
// room record for its principal); a community serves none, so it stays on the
// versions it speaks until it moves for another reason.
#![allow(deprecated)]

use crate::clock;
use affinidi_did_resolver_cache_sdk::errors::DIDCacheError;
use axum::http::StatusCode;
use serde::Serialize;
use serde_json::{Value, json};
use std::time::SystemTime;

use tracing::info;

use crate::acl::delegation::{self, DelegationReview};
use crate::acl::granting::{self, GrantRefusal};
use crate::acl::{
    AdminAuthority, AdminRole, CapRef, Capability, CapabilityScope, VtcAclEntry, VtcActScope,
    VtcRole, get_acl_entry,
};
use crate::auth::session::now_epoch;
use crate::error::{AppError, TaskError};
use crate::members::get_member;
use crate::server::AppState;
use vtc_audit::{
    AclChangeData, AclRevokedData, AdminPromotedData, AuditEvent, CommunityRoleSetData,
};
use vti_common::pagination::{Cursor, MAX_LIMIT};

/// The `ext` namespace this community's own members live under.
pub(crate) const EXT_NS: &str = "org.openvtc";

/// The 0.2 `role` string for an entry with no administrative role.
pub(crate) const NO_ADMIN_ROLE: &str = "member";

// ---------- 0.1 rendering ----------

/// Canonical `acl/_shared/0.1` **AclEntry**.
///
/// `scopes` is always empty: a VTC holds no contexts (**VTI-VTC-010**), and an
/// entry renders to 0.1 only when its role says everything about its authority
/// ([`expressible_in_v0_1`]) — read under this community's 0.1 convention, an
/// empty list on `admin` is the whole community and on every other role is
/// nowhere, which is exactly what [`VtcRole::implied_authority`] gives.
#[derive(Debug, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AclEntryResponse {
    pub subject: String,
    pub role: VtcRole,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    pub scopes: Vec<String>,
    pub created_at: String,
    pub created_by: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub updated_by: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
}

/// `{ entry: … }` — the shape `acl/{grant,show,change-role}/0.1` publish.
#[derive(Debug, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AclEntryEnvelope {
    pub entry: AclEntryResponse,
}

/// Unix epoch seconds → RFC3339, for canonical `date-time` fields.
// The workspace's one rendering of an epoch as RFC 3339 (`Z`, whole seconds) (#2572).
use vta_sdk::protocols::auth::epoch_to_rfc3339;

/// Whether 0.1 can express `e`: its authority is exactly what its community
/// role implies (CONVENTIONS §8).
#[must_use]
pub(crate) fn expressible_in_v0_1(e: &VtcAclEntry) -> bool {
    e.admin == e.role.implied_authority()
}

/// Render `e` for a 0.1 reader (see [`AclEntryResponse::v0_1`]).
pub(crate) fn render_v0_1(e: VtcAclEntry) -> AclEntryResponse {
    AclEntryResponse::v0_1(e)
}

impl AclEntryResponse {
    /// Render `e` for a 0.1 reader. Does not check [`expressible_in_v0_1`];
    /// callers that may see an inexpressible entry check first.
    fn v0_1(e: VtcAclEntry) -> Self {
        AclEntryResponse {
            subject: e.did,
            role: e.role,
            label: e.label,
            scopes: Vec::new(),
            created_at: epoch_to_rfc3339(e.created_at),
            created_by: e.created_by,
            updated_at: e.updated_at.map(epoch_to_rfc3339),
            updated_by: e.updated_by,
            expires_at: e.expires_at.map(epoch_to_rfc3339),
        }
    }
}

// ---------- 0.2 rendering ----------

/// `e` as an `acl/_shared/0.2` `AclEntry`, as JSON. Every axis is explicit
/// (CONVENTIONS §4): `act`, `keys` (`none` — this community operates no signing
/// oracle) and `capabilities` always, `approve` and `approveCapabilities` always
/// too, so a reader never infers "none" from an omission.
///
/// The community role, and a delegation review if one is open, travel in
/// `ext["org.openvtc"]`; neither confers authority.
///
/// Callers read the result into the generated response type of the task they
/// answer, so the rendering is held to the published schema.
pub(crate) fn render_v0_2(e: &VtcAclEntry, review: Option<&DelegationReview>) -> Value {
    let mut out = json!({
        "subject": e.did,
        "role": e.admin.admin_role.as_ref().map(|r| r.to_string()).unwrap_or_else(|| NO_ADMIN_ROLE.into()),
        "act": e.admin.act,
        "keys": { "scope": "none" },
        "capabilities": e.admin.capabilities,
        "approve": e.admin.approve,
        "approveCapabilities": e.admin.approve_capabilities,
        "createdAt": epoch_to_rfc3339(e.created_at),
        "createdBy": e.created_by,
    });
    let map = out.as_object_mut().expect("an object");
    if let Some(label) = &e.label {
        map.insert("label".into(), json!(label));
    }
    if let Some(by) = &e.delegated_by {
        map.insert("delegatedBy".into(), json!(by));
    }
    if let Some(at) = e.updated_at {
        map.insert("updatedAt".into(), json!(epoch_to_rfc3339(at)));
    }
    if let Some(by) = &e.updated_by {
        map.insert("updatedBy".into(), json!(by));
    }
    if let Some(at) = e.expires_at {
        map.insert("expiresAt".into(), json!(epoch_to_rfc3339(at)));
    }
    let mut ours = json!({ "communityRole": e.role.to_string() });
    // VTI-ACL-052 item 2: a label its subject set is shown as self-set to
    // every other party that reads it.
    if e.label.is_some() && e.label_set_by_subject {
        ours[LABEL_SET_BY_SUBJECT] = json!(true);
    }
    // Resource grants (phase C3): the git rights this entry holds, each a
    // qualified capability with its own granter. A granter's free-text reason
    // is shown only to those who govern the resource (`git-ns/view`), never
    // here.
    if !e.resource_grants.is_empty() {
        ours["resourceGrants"] = Value::Array(
            e.resource_grants
                .iter()
                .map(|g| {
                    let mut v = json!({
                        "capability": g.capability,
                        "resource": g.resource,
                        "delegatedBy": g.delegated_by,
                        "grantedAt": g.granted_at,
                    });
                    if let Some(grade) = g.grade {
                        v["grade"] = json!(grade);
                    }
                    if let Some(at) = g.expires_at {
                        v["expiresAt"] = json!(at);
                    }
                    if g.break_glass.is_some() {
                        v["breakGlass"] = json!(true);
                    }
                    // Recorded for itself under single-administrator mode
                    // (VTI-APV-022, `git_ns::single_admin`).
                    if g.single_admin.is_some() {
                        v[crate::git_ns::single_admin::EXT_MARKER] = json!(true);
                    }
                    if let Some(r) = &g.review {
                        v["review"] = json!({ "granter": r.granter, "deadline": r.deadline });
                    }
                    v
                })
                .collect(),
        );
    }
    // What its groups provision (VTI-DIR-100): each row names its group, so
    // the entry shows why it holds what it holds, and whether its role's
    // ceiling lets it count now.
    if !e.group_grants.is_empty() {
        ours["groupGrants"] = Value::Array(
            e.group_grants
                .iter()
                .map(|g| {
                    let mut v = json!({
                        "capability": g.capability,
                        "groupId": g.group_id,
                        "bindingId": g.binding_id,
                        "delegatedBy": g.delegated_by,
                        "grantedAt": g.granted_at,
                        "inEffect": g.in_effect(&e.admin),
                    });
                    if let Some(r) = &g.resource {
                        v["resource"] = json!(r);
                    }
                    v
                })
                .collect(),
        );
    }
    if let Some(r) = review {
        ours["delegationReview"] = json!({
            "granter": r.granter,
            "deadline": epoch_to_rfc3339(r.deadline),
        });
    }
    // A cooling-off reduction is open (`vtc-action-list.md` §8.2): the entry
    // authorizes nothing until it lands or is cancelled.
    if let Some(s) = &e.suspension {
        ours["suspended"] = json!({
            "actionId": s.action_id,
            "landsAt": s.lands_at_rfc3339(),
            "requester": s.requester,
        });
    }
    map.insert("ext".into(), json!({ EXT_NS: ours }));
    out
}

/// Read a rendered response into a generated type, held to its schema.
pub(crate) fn conform<T: serde::de::DeserializeOwned>(value: Value) -> Result<T, AppError> {
    serde_json::from_value(value)
        .map_err(|e| AppError::Internal(format!("acl response does not conform: {e}")))
}

// ---------- reading ----------

/// The caller's own live entry, which every ACL read and write is answered
/// from. A caller with no live entry, or with no administrative role, may not
/// read the ACL.
pub(crate) async fn reader_entry(state: &AppState, did: &str) -> Result<VtcAclEntry, AppError> {
    match get_acl_entry(&state.acl_ks, did).await? {
        // A suspended entry reads nothing privileged (`vtc-action-list.md`
        // §8.2): it sees only its action and its notice.
        Some(e) if e.confers_nothing_by_departure() => {
            Err(e.departure_refusal().expect("confers nothing"))
        }
        Some(e) if e.is_administrator() && e.suspension.is_some() => {
            Err(e.suspension.as_ref().expect("checked").refusal(did))
        }
        Some(e) if e.is_administrator() => Ok(e),
        _ => Err(AppError::Forbidden(format!(
            "{did} holds no administrative role, so it may not read this community's ACL"
        ))),
    }
}

/// One page of entries, in subject order, under a cursor bound to `binding`.
struct Page {
    entries: Vec<VtcAclEntry>,
    cursor: Option<String>,
}

/// Rows read from the ACL per step while a page is being filled.
const SCAN_CHUNK: usize = 256;

/// The page of entries `keep` admits, after the cursor's subject.
///
/// Seeks to the cursor and reads the ACL in key (= subject) order only until
/// the page and one further match are found — never the whole ACL decoded,
/// sorted and filtered per page, which made walking every page quadratic in
/// the member count (#2601). The cursor is unchanged on the wire (the last
/// subject returned, bound to `binding`), so one issued before this resumes.
async fn page(
    state: &AppState,
    keep: impl Fn(&VtcAclEntry) -> bool,
    page_size: Option<usize>,
    cursor: Option<&str>,
    binding: &[u8],
) -> Result<Page, AppError> {
    let limit = page_size.unwrap_or(50).clamp(1, MAX_LIMIT);
    // Cursors are signed with the audit key, but the audit writer is optional:
    // without a key the whole set is one page and a supplied cursor is refused
    // rather than trusted unverified.
    let audit_key = match state.audit_writer.as_ref() {
        Some(w) => Some(w.active_key().await?),
        None => None,
    };
    let after = match (cursor, &audit_key) {
        (Some(wire), Some(key)) => Some(Cursor::decode_bound(wire, &key.key, binding)?.last_key),
        (Some(_), None) => return Err(AppError::InvalidCursor),
        (None, _) => None,
    };
    let take = if audit_key.is_some() {
        limit
    } else {
        usize::MAX
    };
    let mut opts = vti_common::store::ScanOpts::new(b"acl:".to_vec(), SCAN_CHUNK);
    if let Some(did) = &after {
        let mut key = b"acl:".to_vec();
        key.extend_from_slice(did);
        opts = opts.after(key);
    }
    let mut pager = state.acl_ks.scan_pager(opts);
    let mut entries: Vec<VtcAclEntry> = Vec::new();
    let mut truncated = false;
    'walk: loop {
        let rows = pager.next_page().await?;
        if rows.is_empty() {
            break;
        }
        let mut chunk: Vec<VtcAclEntry> = Vec::with_capacity(rows.len());
        for (k, v) in &rows {
            match serde_json::from_slice::<VtcAclEntry>(v) {
                Ok(e) => chunk.push(e),
                Err(err) => tracing::warn!(
                    key = %String::from_utf8_lossy(k),
                    error = %err,
                    "skipping unparseable acl entry"
                ),
            }
        }
        crate::acl::storage::resolve_entries(&state.acl_ks, &mut chunk).await?;
        for e in chunk {
            if !keep(&e) {
                continue;
            }
            if entries.len() == take {
                truncated = true;
                break 'walk;
            }
            entries.push(e);
        }
    }
    let cursor = match (&audit_key, truncated) {
        (Some(key), true) => entries.last().map(|e| {
            // `snapshotId` is opaque and no longer the matching count, which
            // a seek never learns.
            Cursor::new(e.did.as_bytes().to_vec(), 0).encode_bound(&key.key, binding)
        }),
        _ => None,
    };
    Ok(Page { entries, cursor })
}

fn bind(fields: &[Option<&str>]) -> Vec<u8> {
    let mut out = Vec::new();
    for v in fields {
        let b = v.unwrap_or("").as_bytes();
        out.extend_from_slice(&(b.len() as u32).to_be_bytes());
        out.extend_from_slice(b);
    }
    out
}

/// `acl/list/0.3`: every entry the filters match, rendered with every axis.
pub(crate) async fn list_entries(
    state: &AppState,
    actor_did: &str,
    q: &vti_specs::acl::list::v0_3::Payload,
) -> Result<Value, AppError> {
    reader_entry(state, actor_did).await?;
    let capability: Option<Capability> = q.capability.as_deref().map(|c| c.parse()).transpose()?;
    let resource: Option<crate::acl::ResourceQualifier> =
        q.resource.as_deref().map(|r| r.parse()).transpose()?;
    // The spec's own spelling (`actingIn` / `subtree` / `any`).
    let direction_owned = q.direction.map(|d| d.to_string());
    let direction = direction_owned.as_deref();
    let role = q.role.as_deref().map(String::as_str);
    let subject_prefix = q.subject_prefix.as_deref().map(String::as_str);
    let keep = |e: &VtcAclEntry| -> bool {
        ({
            role.is_none_or(|r| {
                e.admin
                    .admin_role
                    .as_ref()
                    .map(|a| a.to_string())
                    .unwrap_or_else(|| NO_ADMIN_ROLE.into())
                    == r
            })
        })
            // A VTC has no contexts: only an unrestricted act scope "acts in" one,
            // and nothing holds a grant beneath one.
            && ({
            q.context.is_none()
                || (matches!(direction, Some("actingIn" | "any")) && e.admin.act.is_all())
        })
            && ({
            let mut held: Vec<CapRef> = if e.admin.act.is_all() {
                e.admin.effective()
            } else {
                vec![]
            };
            // Resource grants (phase C3) answer for the capability they hold
            // in full; a maintainer's or creator's grade is not the capability
            // (`crate::acl::resource_grant`).
            let now = SystemTime::now();
            held.extend(
                e.resource_grants
                    .iter()
                    .filter(|g| {
                        g.is_live(now)
                            && matches!(
                                g.grade,
                                None | Some(crate::acl::resource_grant::RepoGrade::Own)
                            )
                    })
                    .map(crate::acl::resource_grant::ResourceGrant::cap_ref),
            );
            let of_kind = |c: &&CapRef| capability.is_none_or(|k| c.capability == k);
            match &resource {
                None => capability.is_none() || held.iter().any(|c| of_kind(&c)),
                Some(r) => held.iter().filter(of_kind).any(|c| {
                    let acting_in = c.resource.as_ref().is_none_or(|h| h.covers(r));
                    let beneath = c.resource.as_ref().is_some_and(|h| r.covers(h));
                    match direction {
                        Some("actingIn") => acting_in,
                        Some("subtree") => beneath,
                        _ => acting_in || beneath,
                    }
                }),
            }
        })
            && (subject_prefix.is_none_or(|p| e.did.starts_with(p)))
    };
    let binding = bind(&[
        Some("0.2"),
        role,
        q.context.as_deref().map(String::as_str),
        q.capability.as_deref().map(String::as_str),
        q.resource.as_deref().map(String::as_str),
        direction,
        subject_prefix,
    ]);
    let page_size = q
        .limit
        .map(|n| usize::try_from(n.get()).unwrap_or(usize::MAX));
    let cursor = q.cursor.as_deref().map(String::as_str);
    let p = page(state, keep, page_size, cursor, &binding).await?;
    let reviews = delegation::list(state).await?;
    let mut entries: Vec<Value> = Vec::with_capacity(p.entries.len());
    for e in &p.entries {
        let mut v = render_v0_2(e, reviews.iter().find(|r| r.subject == e.did));
        with_membership(state, &mut v, &e.did).await?;
        entries.push(v);
    }
    let mut out = json!({ "entries": entries });
    if let Some(c) = p.cursor {
        out["nextCursor"] = json!(c);
    }
    info!(caller = %actor_did, count = entries.len(), "ACL listed (0.2)");
    Ok(out)
}

/// `acl/show/0.2`: `{entry}`, `entry: null` when absent.
pub(crate) async fn show_entry(
    state: &AppState,
    actor_did: &str,
    did: &str,
) -> Result<Value, AppError> {
    reader_entry(state, actor_did).await?;
    let entry = get_acl_entry(&state.acl_ks, did).await?;
    let review = delegation::review_for(state, did).await?;
    let entry = match entry {
        Some(e) => {
            let mut v = render_v0_2(&e, review.as_ref());
            with_membership(state, &mut v, &e.did).await?;
            Some(v)
        }
        None => None,
    };
    Ok(json!({ "entry": entry }))
}

/// `ext["org.openvtc"].membership` on a rendered entry: whether its subject is
/// a member — `active` (a live member record), `none` (no record: an
/// administrator or integration with access but no membership, which
/// `vtc/members/make-membership` can make one) or `removed` (a former member's
/// record). Read here rather than by the console from the member list, which
/// pages, so an entry is never shown without its answer.
///
/// An `ext` member, so a reader that does not know it ignores it, and the
/// published `acl/*/0.2` responses are unchanged for everyone else.
pub(crate) const MEMBERSHIP_EXT: &str = "membership";

async fn with_membership(
    state: &AppState,
    rendered: &mut Value,
    did: &str,
) -> Result<(), AppError> {
    let membership = match crate::members::get_member(&state.members_ks, did).await? {
        Some(m) if m.is_removed() => "removed",
        Some(_) => "active",
        None => "none",
    };
    if let Some(ours) = rendered
        .get_mut("ext")
        .and_then(|e| e.get_mut(EXT_NS))
        .and_then(Value::as_object_mut)
    {
        ours.insert(MEMBERSHIP_EXT.into(), json!(membership));
    }
    Ok(())
}

// ---------- writing ----------

/// What an approver is shown for a grant conferring `conferred` on `subject`.
pub(crate) fn conferral_summary(subject: &str, conferred: &[CapRef]) -> String {
    format!(
        "Give {subject} {} — authority to create authority in this community",
        conferred
            .iter()
            .map(CapRef::display)
            .collect::<Vec<_>>()
            .join(", ")
    )
}

/// What an approver is shown for a grant of community administrator — kept
/// for the invite door, which makes one.
pub(crate) fn unrestricted_grant_summary(subject: &str) -> String {
    format!("Make {subject} a community administrator of this community")
}

/// Why a planned write is refused. The door renders each in its version's
/// codes.
#[derive(Debug)]
pub(crate) enum WriteError {
    /// The granter's bound or the role's ceiling (§6.3).
    Refused(GrantRefusal),
    Task(TaskError),
}

impl From<AppError> for WriteError {
    fn from(e: AppError) -> Self {
        WriteError::Task(TaskError::App(e))
    }
}

impl From<TaskError> for WriteError {
    fn from(e: TaskError) -> Self {
        WriteError::Task(e)
    }
}

impl From<WriteError> for TaskError {
    fn from(e: WriteError) -> Self {
        match e {
            WriteError::Task(t) => t,
            WriteError::Refused(r) => TaskError::App(AppError::Forbidden(r.to_string())),
        }
    }
}

/// An ACL write that has passed every check deciding whether it may happen,
/// and has not yet been written.
///
/// The split exists for the gate: the door runs [`plan_write`], settles the
/// gesture and any consent, then [`commit_grant`].
#[derive(Debug)]
pub(crate) struct GrantPlan {
    pub(crate) entry: VtcAclEntry,
    pub(crate) prior: Option<VtcAclEntry>,
    status: StatusCode,
    /// The authority-conferring capabilities this write gives that the subject
    /// did not hold — the consent trigger (**VTI-APV-018**).
    pub(crate) conferred: Vec<CapRef>,
    /// Whether this write gives administrative authority the subject did not
    /// hold — a capability, approve authority, or a longer life — which needs
    /// the requester's gesture.
    pub(crate) widens: bool,
    /// The entry as it stands, when the write takes authority away from a live
    /// administrator — which needs the gesture, and for authority-conferring
    /// capabilities their other holders' consent (**VTI-APV-019**).
    pub(crate) reduces_admin: Option<VtcAclEntry>,
    /// Whether the subject stops being a holder of `vtc.roles.assign` — the
    /// attrition check under the admin-set lock.
    ends_assigner: bool,
    /// Whether anything is taken away: the subject's live sessions go.
    reduces: bool,
    event: PlanEvent,
    reason: Option<String>,
    /// Whether, and under which exception, the writer is the subject
    /// (**VTI-ACL-052**).
    pub(crate) self_edit: SelfEdit,
    /// The writer's own entry as it was read when the plan was checked
    /// against it; `None` when the writer is the subject (`prior` is then the
    /// same entry). The commit applies only while it is still stored.
    granter: Option<VtcAclEntry>,
}

/// A subject writing its own entry, under one of the exceptions
/// **VTI-ACL-052** makes to "a subject MUST NOT modify its own entry". The
/// first, the self-service rotation, is `acl/swap-key` ([`swap_key`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SelfEdit {
    /// The writer is not the subject.
    No,
    /// Item 2: the label and nothing else. The label confers no authority
    /// (VTI-ACL-001), so nothing gates it; it is audited and marked self-set.
    Label,
    /// Item 3: single-administrator mode (VTI-APV-022), the writer's entry
    /// unrestricted. Authorized by the writer's step-up bound to this
    /// operation (VTI-APV-015), audited at `Critical`
    /// ([`crate::acl::single_admin::authorize_self_edit`]); the write never
    /// leaves the community without an unrestricted entry.
    UnrestrictedInSingleAdminMode,
}

/// Whether `next` differs from `prev` in its label alone — every axis of
/// authority, the community role and the expiry as they were (VTI-ACL-052
/// item 2).
#[must_use]
pub(crate) fn only_label_differs(prev: &VtcAclEntry, next: &VtcAclEntry) -> bool {
    prev.role == next.role && prev.admin == next.admin && prev.expires_at == next.expires_at
}

/// How many live entries other than `did`'s have unrestricted act scope — a
/// `community-admin` acting everywhere with its full ceiling
/// ([`granting::is_unrestricted`]). VTI-ACL-052 item 3 refuses a self-edit
/// that would leave none at all.
pub(crate) async fn other_unrestricted(
    state: &AppState,
    did: &str,
    now: u64,
) -> Result<usize, AppError> {
    Ok(crate::acl::list_authority_entries(&state.acl_ks)
        .await?
        .iter()
        .filter(|e| e.did != did && granting::is_unrestricted(e, now))
        .count())
}

/// The refusal for a subject changing its own entry beyond what VTI-ACL-052
/// lets it — saying what it may do instead.
pub(crate) fn self_edit_refusal(what: &str, single_admin_mode: bool) -> AppError {
    let mode = if single_admin_mode {
        " In single-administrator mode an administrator whose entry is unrestricted (a \
         community-admin acting everywhere with its full ceiling) may edit its own entry with \
         a passkey gesture bound to the change; yours is not."
    } else {
        ""
    };
    AppError::Forbidden(format!(
        "you cannot {what} (VTI-ACL-052) — you may change your entry's label yourself, but \
         any other change must be made by another administrator holding vtc.roles.assign.{mode}"
    ))
}

/// The refusal for a subject moving its own role on a door that carries
/// neither exception of VTI-ACL-052 (`vtc/members/role/set/0.1`,
/// `vtc/members/update`), naming the doors that do.
pub(crate) fn own_role_refusal(single_admin_mode: bool) -> AppError {
    let mode = if single_admin_mode {
        " In single-administrator mode, an administrator whose entry is unrestricted edits its \
         own entry with acl/update/0.2 or acl/change-role/0.2, on a passkey gesture bound to \
         the change."
    } else {
        " Another administrator holding vtc.roles.assign can make this change."
    };
    AppError::Forbidden(format!(
        "you cannot change your own role here (VTI-ACL-052) — you may change your entry's label \
         yourself.{mode}"
    ))
}

/// The task a [`GrantPlan`] was made for, for the audit row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PlanEvent {
    Granted,
    Updated,
}

/// The actor's own live entry — what bounds every entry it writes
/// (**VTI-ACL-053**). A caller with no live entry writes nothing
/// (**VTI-ACL-001**).
async fn actor_entry(state: &AppState, did: &str) -> Result<VtcAclEntry, AppError> {
    match get_acl_entry(&state.acl_ks, did).await? {
        Some(e) if e.is_expired(now_epoch()) => Err(AppError::Forbidden(format!(
            "your ACL entry ({did}) has expired; an expired entry confers no authority to grant \
             (VTI-ACL-004)"
        ))),
        Some(e) => Ok(e),
        None => Err(AppError::Forbidden(format!(
            "{did} has no ACL entry of its own, so there is no authority to bound this write by \
             (VTI-ACL-001, VTI-ACL-053)"
        ))),
    }
}

/// The refusal for an entry the caller does not wholly administer
/// (**VTI-ACL-050**).
fn not_covered(did: &str, verb: &str) -> AppError {
    AppError::Forbidden(format!(
        "{did} holds authority outside yours — only an administrator holding vtc.roles.assign \
         over everything it holds can {verb} it (VTI-ACL-050)"
    ))
}

/// Every check an ACL write makes, and the entry it would write. Writes
/// nothing.
///
/// `next` is the whole resulting entry: its community role, administrative
/// authority, label and expiry. Provenance (`created*`, `updated*`,
/// `delegatedBy`) is set here, never taken from the caller. `existing` is the
/// subject's entry as read by the caller, `None` for a creation.
pub(crate) async fn plan_write(
    state: &AppState,
    actor_did: &str,
    mut next: VtcAclEntry,
    existing: Option<VtcAclEntry>,
    event: PlanEvent,
    reason: Option<String>,
) -> Result<GrantPlan, WriteError> {
    let now = now_epoch();
    next.role.refuse_unassignable()?;
    // A suspended dependant of a departed writer is amended by nobody: only
    // `acl/suspended/re-establish` lifts a suspension, with its eligibility
    // check and its event (VTI-ACL-077). The `acl/*` 0.2 tasks declare no
    // code for it, so it answers as a conflict.
    if let Some(prev) = existing.as_ref()
        && let Some(s) = &prev.lineage.suspension
    {
        return Err(AppError::Conflict(format!(
            "entrySuspended: {}. A suspended entry cannot be amended",
            s.message(&prev.did)
        ))
        .into());
    }
    // VTI-ACL-052 / VTI-OPS-050, before anything that would leak whether the
    // caller's own entry is coverable.
    if next.did == actor_did {
        return plan_self_write(state, next, existing, event, reason, now).await;
    }
    let actor = actor_entry(state, actor_did).await?;
    if let Some(prev) = existing.as_ref()
        && !granting::covers_entry(&actor, prev, now)
    {
        return Err(not_covered(&prev.did, "rewrite").into());
    }
    // A custom role is bounded by its stored definition, read now — never by
    // anything the caller sent (VTI-ACL-011, VTI-VTC-022).
    crate::acl::roles::resolve(&state.acl_ks, &mut next).await?;
    granting::check_write(&actor, &next, now).map_err(WriteError::Refused)?;

    let (created_at, created_by, status) = match existing.as_ref() {
        Some(prev) => (prev.created_at, prev.created_by.clone(), StatusCode::OK),
        None => (now, actor.did.clone(), StatusCode::CREATED),
    };
    next.created_at = created_at;
    next.created_by = created_by;
    next.updated_at = (status == StatusCode::OK).then_some(now);
    next.updated_by = (status == StatusCode::OK).then(|| actor.did.clone());
    // A grant is a delegation (§6.3): the writer is the granter it is bounded
    // by. An entry with no administrative authority derives from nobody.
    next.delegated_by = next.admin.is_administrator().then(|| actor.did.clone());
    // Anyone but the subject setting the label clears its self-set mark
    // (VTI-ACL-052 item 2); a write that leaves the label alone keeps it.
    next.label_set_by_subject = existing
        .as_ref()
        .is_some_and(|p| p.label == next.label && p.label_set_by_subject);

    let prior_live = existing.as_ref().filter(|p| !p.is_expired(now));
    let conferred = crate::acl::admin_consent::newly_conferred(prior_live, &next, now);
    let extends_life = existing
        .as_ref()
        .is_some_and(|p| match (p.expires_at, next.expires_at) {
            (Some(_), None) => true,
            (Some(was), Some(now)) => now > was,
            (None, _) => false,
        });
    let shortens_life = existing
        .as_ref()
        .is_some_and(|p| match (p.expires_at, next.expires_at) {
            (None, Some(_)) => true,
            (Some(was), Some(now)) => now < was,
            (_, None) => false,
        });
    let widens = next.admin.is_administrator()
        && match prior_live {
            None => true,
            Some(p) => next.admin.widens_from(&p.admin) || extends_life,
        };
    let reduces = prior_live.is_some_and(|p| next.admin.narrows_from(&p.admin) || shortens_life);
    let reduces_admin = prior_live
        .filter(|p| reduces && p.admin.is_administrator())
        .cloned();
    let ends_assigner = prior_live
        .is_some_and(|p| crate::acl::admin_consent::is_live_role_assigner(p, now))
        && !crate::acl::admin_consent::is_live_role_assigner(&next, now);

    Ok(GrantPlan {
        entry: next,
        prior: existing,
        status,
        conferred,
        widens,
        reduces_admin,
        ends_assigner,
        reduces,
        event,
        reason,
        self_edit: SelfEdit::No,
        granter: Some(actor),
    })
}

/// [`plan_write`] for a subject writing its own entry: refused unless one of
/// the exceptions **VTI-ACL-052** makes applies.
///
/// - Item 2 — the label and nothing else ([`SelfEdit::Label`]). Nothing about
///   authority moves, so nothing is bounded or gated; the label is marked
///   self-set.
/// - Item 3 — single-administrator mode, the subject's entry unrestricted
///   ([`SelfEdit::UnrestrictedInSingleAdminMode`]). A holder of every axis
///   cannot widen itself past anyone, and the mode states that every
///   administrator is the same person (VTI-APV-022), so there is nobody else
///   to make the edit. The entry must still fit its role's ceiling, and the
///   write is refused if it would leave no unrestricted entry: where no other
///   is live, the subject's must stay unrestricted and its life may not
///   shorten. Ending the subject's `vtc.roles.assign` is attrition, checked
///   under the admin-set lock like any other. The gesture and the `Critical`
///   audit row are the door's
///   ([`crate::acl::single_admin::authorize_self_edit`]).
///
/// Anything else is refused, naming what the subject may do instead.
async fn plan_self_write(
    state: &AppState,
    mut next: VtcAclEntry,
    existing: Option<VtcAclEntry>,
    event: PlanEvent,
    reason: Option<String>,
    now: u64,
) -> Result<GrantPlan, WriteError> {
    let mode = crate::acl::admin_consent::single_admin_mode(state).await;
    // A caller always has an entry of its own to amend; one that has none
    // creates nothing for itself.
    let Some(prev) = existing else {
        return Err(self_edit_refusal("write your own ACL entry", mode).into());
    };
    let actor = actor_entry(state, &next.did).await?;
    crate::acl::roles::resolve(&state.acl_ks, &mut next).await?;

    // A rewrite that changes nothing is no label change: refused as before.
    let self_edit = if prev.label != next.label && only_label_differs(&prev, &next) {
        SelfEdit::Label
    } else if mode && granting::is_unrestricted(&prev, now) {
        SelfEdit::UnrestrictedInSingleAdminMode
    } else {
        return Err(self_edit_refusal("change your own ACL entry beyond its label", mode).into());
    };

    if self_edit == SelfEdit::UnrestrictedInSingleAdminMode {
        next.admin
            .validate_against_ceiling()
            .map_err(|e| WriteError::Refused(GrantRefusal::Ceiling(e)))?;
        let shortens_life = match (prev.expires_at, next.expires_at) {
            (None, Some(_)) => true,
            (Some(was), Some(will)) => will < was,
            (_, None) => false,
        };
        if (!granting::is_unrestricted(&next, now) || shortens_life)
            && other_unrestricted(state, &actor.did, now).await? == 0
        {
            return Err(AppError::Forbidden(format!(
                "this change would leave the community with no entry holding unrestricted act \
                 scope (VTI-ACL-052 item 3): yours is its only one, so it must stay a \
                 community-admin acting everywhere with its full ceiling, and its life may not \
                 shorten. It would become: {}. Make another community administrator first",
                crate::acl_cli::describe_authority(&next.admin)
            ))
            .into());
        }
    }

    next.created_at = prev.created_at;
    next.created_by = prev.created_by.clone();
    next.updated_at = Some(now);
    next.updated_by = Some(actor.did.clone());
    // Not a delegation: the subject derives nothing from itself.
    next.delegated_by = prev.delegated_by.clone();
    next.label_set_by_subject = if prev.label == next.label {
        prev.label_set_by_subject
    } else {
        next.label.is_some()
    };
    let reduces = next.admin.narrows_from(&prev.admin);
    let ends_assigner = crate::acl::admin_consent::is_live_role_assigner(&prev, now)
        && !crate::acl::admin_consent::is_live_role_assigner(&next, now);
    Ok(GrantPlan {
        entry: next,
        prior: Some(prev),
        status: StatusCode::OK,
        conferred: Vec::new(),
        widens: false,
        reduces_admin: None,
        ends_assigner,
        reduces,
        event,
        reason,
        self_edit,
        granter: None,
    })
}

/// Write a planned grant and audit it. Settling the gesture and any consent,
/// where the plan needs them, is the caller's job and must happen first.
pub(crate) async fn commit_grant(
    state: &AppState,
    actor_did: &str,
    plan: GrantPlan,
) -> Result<(StatusCode, VtcAclEntry), AppError> {
    let GrantPlan {
        entry,
        prior,
        status,
        reason,
        ends_assigner,
        reduces,
        event,
        self_edit,
        granter,
        ..
    } = plan;
    // A write renewing an entry past its expiry carries out its lapse first
    // (VTI-ACL-074); the store refuses the renewal otherwise.
    if prior.as_ref().is_some_and(|p| p.is_expired(now_epoch())) {
        crate::acl::departure::lapse_if_due(state, &entry.did).await?;
    }
    // Taking `vtc.roles.assign` away is attrition like any removal, checked and
    // written under the same admin-set lock (VTI-APV-009).
    let custom_role = match entry.admin.admin_role.as_ref() {
        Some(crate::acl::AdminRole::Custom(name)) => Some(name.clone()),
        _ => None,
    };
    let _admin_set = if ends_assigner || custom_role.is_some() {
        let guard = crate::ceremony::lock_admin_set().await;
        if ends_assigner {
            crate::acl::admin_consent::check_attrition(state, &entry.did).await?;
        }
        // A grant racing `vtc/roles/delete` of its role: the deletion holds the
        // same lock, so either it counted this holder and refused, or the role
        // is gone now and the grant is refused (`vtc/roles/delete/0.1` item 3).
        if let Some(name) = custom_role.as_deref()
            && crate::acl::roles::get(&state.acl_ks, name).await?.is_none()
        {
            return Err(AppError::Validation(format!(
                "'{name}' is not a role this community can grant — it was deleted \
                 (VTI-ACL-011)"
            )));
        }
        Some(guard)
    } else {
        None
    };
    // The entry's resource grants (git rights, phase C3) are not an `acl/*`
    // axis: each is a delegation of its own, written by `git-ns/*`. An ACL
    // write keeps whatever the stored entry holds now — read under the
    // git-namespace write lock, so a grant written between plan and commit is
    // not lost.
    //
    // Everything else the plan was checked against must still be what is
    // stored: the write is one conditional batch, applied only while the
    // subject's row is still the one planned on (absent, for a creation) and
    // the writer's own row is still the one whose authority bounded it. A
    // change landing meanwhile — another administrator's narrowing, a
    // creation, the writer's own demotion — refuses this write rather than
    // being overwritten or exceeded; nothing is written and the caller
    // re-reads and retries.
    let mut entry = entry;
    {
        let _git = crate::git_ns::store::write_lock().await;
        let changed = |what: &str| {
            AppError::Conflict(format!(
                "{what} changed while this ACL write for {} was being decided; nothing was \
                 written — re-read it and retry",
                entry.did
            ))
        };
        let granter_bytes = match granter.as_ref() {
            Some(g) => Some(
                crate::acl::bytes_if_still(&state.acl_ks, g)
                    .await?
                    .ok_or_else(|| changed("the writer's own ACL entry"))?,
            ),
            None => None,
        };
        let bound = granter_bytes.map(|b| (actor_did, b));
        match prior.as_ref() {
            None => {
                entry.resource_grants = Vec::new();
                entry.group_grants = Vec::new();
                crate::acl::create_acl_entry_if_absent(&state.acl_ks, &entry, bound)
                    .await?
                    .map_err(|r| crate::acl::create_refusal(&entry.did, r))?;
            }
            Some(prior) => {
                // So are the grants its groups provision (VTI-DIR-100): the
                // groups' own writer keeps them, under the same lock.
                let (stored, bytes) =
                    crate::acl::get_acl_entry_with_bytes(&state.acl_ks, &entry.did)
                        .await?
                        .ok_or_else(|| changed("the entry"))?;
                let mut as_planned = stored.clone();
                as_planned.resource_grants = prior.resource_grants.clone();
                as_planned.group_grants = prior.group_grants.clone();
                if serde_json::to_value(&as_planned)? != serde_json::to_value(prior)? {
                    return Err(changed("the entry"));
                }
                entry.resource_grants = stored.resource_grants;
                entry.group_grants = stored.group_grants;
                if !crate::acl::replace_acl_entry_if_unchanged(&state.acl_ks, bytes, &entry, bound)
                    .await?
                {
                    return Err(changed("the entry or the writer's own entry"));
                }
            }
        }
    }
    crate::admin_actions::record_effect(state).await;
    drop(_admin_set);

    // A reduced entry must bind now: the subject's live sessions go — unless
    // the subject asked for it itself, from the session it is acting in.
    if reduces && self_edit == SelfEdit::No {
        let revoked =
            crate::routes::auth::revoke_sessions_for_did(&state.sessions_ks, &entry.did).await?;
        info!(did = %entry.did, revoked, "subject sessions revoked after ACL privilege reduction");
    }
    // A write by a covering administrator re-affirms a delegation under review
    // (§6.3); a narrowed granter's own grants may no longer be covered. A
    // subject's write to its own entry (VTI-ACL-052) re-affirms nothing: a
    // review is another administrator's to settle, never the subject's.
    if self_edit == SelfEdit::No {
        delegation::clear(state, &entry.did).await?;
    }
    if reduces {
        delegation::on_granter_changed(state, &entry.did, Some(&entry)).await?;
    }

    if let Some(writer) = state.audit_writer.as_ref() {
        let event = if self_edit == SelfEdit::Label {
            // VTI-ACL-052 item 2: recorded as the subject's own label.
            AuditEvent::MemberUpdated(self_label_audit(prior.as_ref(), &entry))
        } else {
            let data = audit_data(&entry);
            match event {
                PlanEvent::Granted => AuditEvent::AclGranted(data),
                PlanEvent::Updated => AuditEvent::AclUpdated(data),
            }
        };
        writer.write(actor_did, Some(&entry.did), event).await?;
    }
    info!(
        caller = %actor_did,
        did = %entry.did,
        role = %entry.role,
        admin_role = ?entry.admin.admin_role,
        reason = reason.as_deref().unwrap_or(""),
        created = status == StatusCode::CREATED,
        was = prior.is_some(),
        task = ?event,
        "ACL entry written",
    );
    Ok((status, entry))
}

/// The audit row for a subject's change to its own label (**VTI-ACL-052**
/// item 2): the label before and after, and the self-set mark, so the row says
/// in itself that the subject set it.
pub(crate) fn self_label_audit(
    prior: Option<&VtcAclEntry>,
    entry: &VtcAclEntry,
) -> vtc_audit::MemberUpdatedData {
    use vtc_audit::{FieldChange, MemberUpdatedData};
    let old_label = prior.and_then(|p| p.label.clone());
    let old_mark = prior.is_some_and(|p| p.label_set_by_subject);
    let mut fields_changed = Vec::new();
    let mut changes = Vec::new();
    if old_label != entry.label {
        fields_changed.push("label".to_string());
        changes.push(FieldChange {
            field: "label".into(),
            old: old_label.map(Value::String),
            new: entry.label.clone().map(Value::String),
        });
    }
    fields_changed.push(LABEL_SET_BY_SUBJECT.to_string());
    changes.push(FieldChange {
        field: LABEL_SET_BY_SUBJECT.into(),
        old: Some(Value::Bool(old_mark)),
        new: Some(Value::Bool(entry.label_set_by_subject)),
    });
    MemberUpdatedData {
        fields_changed,
        changes,
    }
}

/// The name the self-set mark goes by on the wire (`ext["org.openvtc"]`) and
/// in audit rows.
pub(crate) const LABEL_SET_BY_SUBJECT: &str = "labelSetBySubject";

/// The audit row's view of an entry: its administrative role (or community
/// role, with none) and the capabilities it holds, in the slot that used to
/// carry context scopes.
fn audit_data(e: &VtcAclEntry) -> AclChangeData {
    AclChangeData {
        did: e.did.clone(),
        role: e
            .admin
            .admin_role
            .as_ref()
            .map(|r| r.to_string())
            .unwrap_or_else(|| e.role.to_string()),
        contexts: if e.admin.act.is_all() {
            e.admin.effective().iter().map(CapRef::display).collect()
        } else {
            Vec::new()
        },
        expires_at: e.expires_at.map(|x| x.to_string()),
    }
}

// ---------- 0.2 writes ----------

/// Read a 0.2 `AclEntry`-shaped value's administrative axes onto this
/// community's model. Refusals carry their declared codes' meaning.
pub(crate) enum EntryParseError {
    RoleNotRecognized(String),
    InvalidActScope(&'static str, Vec<String>),
    UnknownCapability(Vec<String>),
    Malformed(String),
}

/// Parse a 0.2 `role` string: `member` (no administrative role) or an
/// administrative role this community can grant.
pub(crate) fn parse_admin_role(role: &str) -> Result<Option<AdminRole>, EntryParseError> {
    if role == NO_ADMIN_ROLE {
        return Ok(None);
    }
    match role.parse::<AdminRole>() {
        Ok(r) => Ok(Some(r)),
        _ => Err(EntryParseError::RoleNotRecognized(role.to_string())),
    }
}

/// Parse an `AuthorityScope` onto `all` / `none`. A `contexts` scope cannot be
/// held at a community node (**VTI-VTC-010**; CONVENTIONS §4 rule 4).
pub(crate) fn parse_scope(v: &Value, member: &'static str) -> Result<VtcActScope, EntryParseError> {
    match v.get("scope").and_then(Value::as_str) {
        Some("all") => Ok(VtcActScope::All),
        Some("none") => Ok(VtcActScope::None),
        Some("contexts") => Err(EntryParseError::InvalidActScope(
            member,
            v.get("contexts")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(|c| c.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default(),
        )),
        _ => Err(EntryParseError::Malformed(format!(
            "`{member}` is not an explicit scope"
        ))),
    }
}

/// Parse a `CapabilityScope` / `ApproveCapabilityScope`. Unknown capabilities
/// are named, all of them, never dropped (VTI-ACL-032).
pub(crate) fn parse_capabilities(v: &Value) -> Result<CapabilityScope, EntryParseError> {
    if v.get("scope").and_then(Value::as_str) == Some("listed")
        && let Some(grants) = v.get("grants").and_then(Value::as_array)
    {
        let unknown: Vec<String> = grants
            .iter()
            .filter_map(|g| g.get("capability").and_then(Value::as_str))
            .filter(|c| c.parse::<Capability>().is_err())
            .map(str::to_string)
            .collect();
        if !unknown.is_empty() {
            return Err(EntryParseError::UnknownCapability(unknown));
        }
    }
    serde_json::from_value(v.clone()).map_err(|e| EntryParseError::Malformed(e.to_string()))
}

/// Refuse a key scope other than `none`: this community operates no signing
/// oracle (`acl/_shared/0.2` `keys`).
fn parse_keys(v: &Value) -> Result<(), EntryParseError> {
    match v.get("scope").and_then(Value::as_str) {
        Some("none") => Ok(()),
        _ => Err(EntryParseError::Malformed(
            "this community operates no signing oracle, so `keys` is {\"scope\": \"none\"}".into(),
        )),
    }
}

/// The community role a 0.2 write names in `ext["org.openvtc"].communityRole`,
/// or `None`.
pub(crate) fn ext_community_role(ext: Option<&Value>) -> Result<Option<VtcRole>, EntryParseError> {
    match ext
        .and_then(|e| e.get(EXT_NS))
        .and_then(|o| o.get("communityRole"))
    {
        None => Ok(None),
        Some(Value::String(s)) => s
            .parse()
            .map(Some)
            .map_err(|e: AppError| EntryParseError::Malformed(e.to_string())),
        Some(_) => Err(EntryParseError::Malformed(
            "ext.org.openvtc.communityRole is a string".into(),
        )),
    }
}

/// The resulting entry an `acl/grant/0.2` payload describes, before
/// provenance.
pub(crate) fn entry_from_v0_2(e: &Value) -> Result<VtcAclEntry, EntryParseError> {
    let subject = e
        .get("subject")
        .and_then(Value::as_str)
        .ok_or_else(|| EntryParseError::Malformed("entry.subject".into()))?;
    let role = parse_admin_role(e.get("role").and_then(Value::as_str).unwrap_or_default())?;
    let act = parse_scope(&e["act"], "act")?;
    parse_keys(&e["keys"])?;
    let capabilities = parse_capabilities(&e["capabilities"])?;
    // Absent approve and approveCapabilities mean none (CONVENTIONS §5).
    let approve = match e.get("approve") {
        None => VtcActScope::None,
        Some(v) => parse_scope(v, "approve")?,
    };
    let approve_capabilities = match e.get("approveCapabilities") {
        None => CapabilityScope::None,
        Some(v) => parse_capabilities(v)?,
    };
    if e.get("stepUp").is_some() {
        return Err(EntryParseError::Malformed(
            "this community keeps no per-entry step-up configuration — its step-up is bound to \
             each operation"
                .into(),
        ));
    }
    let community =
        ext_community_role(e.get("ext"))?.unwrap_or_else(|| VtcRole::implied_by(role.as_ref()));
    let mut entry = VtcAclEntry::new(
        subject,
        community,
        AdminAuthority {
            admin_role: role,
            act,
            capabilities,
            approve,
            approve_capabilities,
            // Resolved against the stored definition by `plan_write`, never
            // taken from the caller.
            custom: None,
        },
        "",
    );
    entry.label = e.get("label").and_then(Value::as_str).map(str::to_string);
    entry.expires_at = e
        .get("expiresAt")
        .and_then(Value::as_str)
        .map(|s| {
            affinidi_time::parse_rfc3339(s)
                .map(|t| clock::unix_secs(t) as u64)
                .map_err(|e| EntryParseError::Malformed(format!("expiresAt: {e}")))
        })
        .transpose()?;
    Ok(entry)
}

/// `acl/grant/0.2`: plan the entry the payload describes. A grant to an
/// existing subject with a different role is refused (`acl/change-role`), and
/// one that would narrow the existing entry is refused too: a grant never
/// narrows (`acl/grant/0.2` item 6).
pub(crate) async fn plan_grant_v0_2(
    state: &AppState,
    actor_did: &str,
    next: VtcAclEntry,
    reason: Option<String>,
) -> Result<GrantPlan, WriteError> {
    let existing = get_acl_entry(&state.acl_ks, &next.did).await?;
    if let Some(prev) = existing.as_ref() {
        if prev.admin.admin_role != next.admin.admin_role {
            return Err(AppError::Forbidden(format!(
                "{} already holds role {}; role changes use acl/change-role/0.2",
                next.did,
                role_string(prev)
            ))
            .into());
        }
        if next.admin.narrows_from(&prev.admin) {
            return Err(AppError::Forbidden(format!(
                "this grant would narrow {}'s entry; a grant never narrows — use acl/update/0.2 \
                 or acl/revoke/0.2",
                next.did
            ))
            .into());
        }
    }
    plan_write(state, actor_did, next, existing, PlanEvent::Granted, reason).await
}

/// The 0.2 role string of an entry.
pub(crate) fn role_string(e: &VtcAclEntry) -> String {
    e.admin
        .admin_role
        .as_ref()
        .map(|r| r.to_string())
        .unwrap_or_else(|| NO_ADMIN_ROLE.into())
}

/// The existing entry `acl/update` amends, or its declared `notFound`.
async fn existing_for_update(
    state: &AppState,
    actor_did: &str,
    subject: &str,
    not_found_code: &'static str,
) -> Result<VtcAclEntry, TaskError> {
    if let Some(entry) = get_acl_entry(&state.acl_ks, subject).await? {
        return Ok(entry);
    }
    let mut note = moved_note(state, actor_did, subject).await?;
    if note.is_empty() {
        note = " — acl/update amends an existing entry; use acl/grant to create one".into();
    }
    Err(TaskError::declared(
        not_found_code,
        AppError::NotFound(format!("ACL entry not found for DID: {subject}{note}")),
    ))
}

/// `acl/update/0.2`: the existing entry with the payload's replacements.
/// Narrowing the act scope is a revocation (`narrowingNotPermitted`); every
/// other axis may narrow here, and a narrowing is a privilege reduction.
pub(crate) async fn plan_update_v0_2(
    state: &AppState,
    actor_did: &str,
    payload: &Value,
) -> Result<GrantPlan, UpdateV03Error> {
    use vti_specs::acl::update::v0_2::error_codes;
    let subject = payload["subject"].as_str().unwrap_or_default().to_string();
    // A subject's own entry is decided by `plan_write` (VTI-ACL-052).
    let existing = existing_for_update(state, actor_did, &subject, error_codes::NOT_FOUND.code)
        .await
        .map_err(|e| UpdateV03Error::Write(e.into()))?;
    let mut next = existing.clone();
    if let Some(v) = payload.get("act") {
        let act = parse_scope(v, "act").map_err(UpdateV03Error::Parse)?;
        if existing.admin.act.is_all() && act == VtcActScope::None {
            return Err(UpdateV03Error::NarrowingNotPermitted);
        }
        next.admin.act = act;
    }
    if let Some(v) = payload.get("approve") {
        next.admin.approve = parse_scope(v, "approve").map_err(UpdateV03Error::Parse)?;
    }
    if let Some(v) = payload.get("capabilities") {
        next.admin.capabilities = parse_capabilities(v).map_err(UpdateV03Error::Parse)?;
    }
    if let Some(v) = payload.get("approveCapabilities") {
        next.admin.approve_capabilities = parse_capabilities(v).map_err(UpdateV03Error::Parse)?;
    }
    if let Some(v) = payload.get("keys") {
        parse_keys(v).map_err(UpdateV03Error::Parse)?;
    }
    if payload.get("stepUp").is_some() {
        return Err(UpdateV03Error::Parse(EntryParseError::Malformed(
            "this community keeps no per-entry step-up configuration".into(),
        )));
    }
    match payload.get("label") {
        None => {}
        Some(Value::Null) => next.label = None,
        Some(v) => next.label = v.as_str().map(str::to_string),
    }
    match payload.get("expiresAt") {
        None => {}
        Some(Value::Null) => next.expires_at = None,
        Some(v) => {
            next.expires_at = Some(
                v.as_str()
                    .and_then(|s| affinidi_time::parse_rfc3339(s).ok())
                    .map(|t| clock::unix_secs(t) as u64)
                    .ok_or_else(|| {
                        UpdateV03Error::Parse(EntryParseError::Malformed(
                            "expiresAt is an RFC 3339 date-time".into(),
                        ))
                    })?,
            )
        }
    }
    if let Some(role) = ext_community_role(payload.get("ext")).map_err(UpdateV03Error::Parse)? {
        next.role = role;
    }
    let reason = payload["reason"].as_str().map(str::to_string);
    plan_write(
        state,
        actor_did,
        next,
        Some(existing),
        PlanEvent::Updated,
        reason,
    )
    .await
    .map_err(UpdateV03Error::Write)
}

/// Why `acl/update/0.2` refused.
pub(crate) enum UpdateV03Error {
    Parse(EntryParseError),
    NarrowingNotPermitted,
    Write(WriteError),
}

// ---------- vtc/members/role/set ----------

/// What [`set_community_role`] produced.
#[derive(Debug)]
pub(crate) enum RoleSetOutcome {
    /// The move landed: the entry as it now stands, and what the ceremony
    /// returned (the role credential, how it was allowed).
    Changed {
        entry: Box<VtcAclEntry>,
        result: Box<crate::ceremony::RoleChangeResult>,
    },
    /// A move that needs a gesture bound to it, and has none yet. Nothing was
    /// written.
    StepUpRequired(Box<crate::acl::bound_step_up::ApproveRequest>),
    /// Refused for a reason the task declares a code for. Nothing was written.
    Refused(crate::ceremony::RoleChangeRefusal),
}

/// `vtc/members/role/set/0.1` items 8–18: the community role-change ceremony,
/// carrying the administrative authority the role implies where the entry's
/// authority is exactly the one its current role implies.
///
/// The caller has made items 1–7 (the requester's capability, no self-move,
/// the entry, the roles, the compare-and-swap, covering, the no-op). The
/// ceremony owns the bound, the last-role-assigner check, the role-change
/// policy, the gesture and consent bound to this document (**VTI-OPS-050/051**,
/// **VTI-APV-018**, **VTI-APV-019**), the serialised write and the role
/// credential ([`crate::ceremony::role_change_via_bound_step_up`]); this then
/// applies the move at once and audits it.
pub(crate) async fn set_community_role(
    state: &AppState,
    actor: &crate::acl::AdminActor,
    prior: &VtcAclEntry,
    to_role: &VtcRole,
    reason: Option<&str>,
    type_uri: &str,
    payload: &Value,
) -> Result<RoleSetOutcome, AppError> {
    let did = prior.did.as_str();
    let result = match crate::ceremony::role_change_via_bound_step_up(
        state,
        actor,
        did,
        &prior.role.to_string(),
        &to_role.to_string(),
        type_uri,
        payload,
    )
    .await?
    {
        crate::ceremony::RoleChangeOutcome::Changed(result) => result,
        crate::ceremony::RoleChangeOutcome::StepUpRequired(request) => {
            return Ok(RoleSetOutcome::StepUpRequired(request));
        }
        crate::ceremony::RoleChangeOutcome::Refused(refusal) => {
            return Ok(RoleSetOutcome::Refused(refusal));
        }
    };

    // The ceremony's executor owns the write; re-read and stamp provenance
    // (item 15: `updatedAt`, `updatedBy`).
    // Stamped on the entry as stored when the write lands, so a change made
    // to it since the ceremony's write is kept.
    let acl = state.acl_ks.clone();
    let now = now_epoch();
    let (written, ()) = crate::acl::modify_acl_entry(&acl, did, |written| {
        written.updated_at = Some(now);
        written.updated_by = Some(actor.did.clone());
        if written.admin.is_administrator() && written.admin != prior.admin {
            written.delegated_by = Some(actor.did.clone());
        }
        Ok(())
    })
    .await?
    .ok_or_else(|| AppError::NotFound(format!("ACL entry not found for DID: {did}")))?;

    if written.admin.is_administrator() {
        ensure_admin_sister_record(state, did).await?;
    }
    // Item 15: a withdrawal applies at the subject's next decision — its
    // sessions end now — and the entries it delegated are re-evaluated.
    let reduced = written.admin.narrows_from(&prior.admin);
    if reduced {
        let revoked = crate::routes::auth::revoke_sessions_for_did(&state.sessions_ks, did).await?;
        info!(did = %did, revoked, "subject sessions revoked after ACL privilege reduction");
        delegation::on_granter_changed(state, did, Some(&written)).await?;
    }
    delegation::clear(state, did).await?;

    // Item 18.
    if let Some(writer) = state.audit_writer.as_ref() {
        writer
            .write(
                &actor.did,
                Some(did),
                AuditEvent::AclUpdated(audit_data(&written)),
            )
            .await?;
        writer
            .write(
                &actor.did,
                Some(did),
                AuditEvent::CommunityRoleSet({
                    let mut data = CommunityRoleSetData::new(
                        result.previous_role.clone(),
                        result.new_role.clone(),
                        crate::acl_cli::describe_authority(&prior.admin),
                        crate::acl_cli::describe_authority(&written.admin),
                        result.approval.as_str(),
                    );
                    data.action_id = crate::admin_actions::executing().map(|e| e.action_id);
                    data.reason = reason.map(str::to_string);
                    data
                }),
            )
            .await?;
        if matches!(to_role, VtcRole::Admin) {
            writer
                .write(
                    &actor.did,
                    Some(did),
                    AuditEvent::AdminPromoted(AdminPromotedData {
                        previous_role: result.previous_role.clone(),
                        authorising_credential_id: String::new(),
                        // A signed document is not a session (#2580): there was
                        // never a session to name here.
                        authorising_session_id: String::new(),
                    }),
                )
                .await?;
        }
    }
    info!(
        did = %did,
        from = %result.previous_role,
        to = %result.new_role,
        approval = result.approval.as_str(),
        reason = reason.unwrap_or(""),
        "community role set",
    );
    Ok(RoleSetOutcome::Changed {
        entry: Box::new(written),
        result: Box::new(result),
    })
}

/// The admin sister record that lets a new administrator enrol a device for
/// the console. Empty credential list until `admin/passkeys/register` runs.
pub(crate) async fn ensure_admin_sister_record(
    state: &AppState,
    did: &str,
) -> Result<(), AppError> {
    use crate::acl::admin::{AdminEntry, get_admin_entry, store_admin_entry};
    if get_admin_entry(&state.passkey_ks, did).await?.is_none() {
        store_admin_entry(
            &state.passkey_ks,
            &AdminEntry {
                did: did.to_string(),
                passkeys: Vec::new(),
                extensions: Value::Null,
                created_at: SystemTime::now(),
            },
        )
        .await?;
    }
    Ok(())
}

/// `acl/change-role/0.2`: move the **administrative** role, with the current
/// role as a compare-and-swap. Every other axis is carried over and re-checked
/// against the new role's ceiling; the community role is unchanged.
pub(crate) async fn plan_change_role_v0_2(
    state: &AppState,
    actor_did: &str,
    subject: &str,
    from: &str,
    to: Option<AdminRole>,
) -> Result<GrantPlan, ChangeRoleV03Error> {
    let Some(existing) = get_acl_entry(&state.acl_ks, subject).await? else {
        let note = moved_note(state, actor_did, subject).await?;
        return Err(
            AppError::NotFound(format!("ACL entry not found for DID: {subject}{note}")).into(),
        );
    };
    let current = role_string(&existing);
    if current != from {
        return Err(ChangeRoleV03Error::StateMismatch(current));
    }
    let mut next = existing.clone();
    next.admin.admin_role = to;
    plan_write(
        state,
        actor_did,
        next,
        Some(existing),
        PlanEvent::Updated,
        None,
    )
    .await
    .map_err(ChangeRoleV03Error::Write)
}

/// Why `acl/change-role/0.2` refused.
pub(crate) enum ChangeRoleV03Error {
    StateMismatch(String),
    Write(WriteError),
}

impl From<AppError> for ChangeRoleV03Error {
    fn from(e: AppError) -> Self {
        ChangeRoleV03Error::Write(e.into())
    }
}

// ---------- acl/revoke ----------

/// Remove `did`'s entry: every door's full revocation.
///
/// Refused for the caller's own entry, an entry it does not wholly cover
/// (**VTI-ACL-050**), a member (the leave ceremony removes members), and the
/// last holder of `vtc.roles.assign` (**VTI-APV-009**). Removing an
/// administrator takes the requester's gesture, and taking authority-conferring
/// capabilities away takes the consent of their other holders
/// (**VTI-APV-019**).
pub(crate) async fn remove_entry(
    state: &AppState,
    actor_did: &str,
    did: &str,
    reason: Option<&str>,
    op: crate::acl::admin_consent::Operation<'_>,
    removal: Removal,
) -> Result<Vec<crate::acl::departure::DependantOutcome>, TaskError> {
    let not_present_code = removal.codes.not_present;
    let last_authority_code = removal.codes.last_authority;
    let did = did.to_string();
    if actor_did == did {
        return Err(AppError::Conflict("cannot delete your own ACL entry".into()).into());
    }
    let acl = state.acl_ks.clone();
    let not_present = |note: &str| {
        TaskError::declared(
            not_present_code,
            AppError::NotFound(format!("ACL entry not found for DID: {did}{note}")),
        )
    };
    let Some(entry) = get_acl_entry(&acl, &did).await? else {
        let note = moved_note(state, actor_did, &did).await?;
        return Err(not_present(&note));
    };
    let actor = actor_entry(state, actor_did).await?;
    if !granting::covers_entry(&actor, &entry, now_epoch()) {
        return Err(not_covered(&did, "revoke").into());
    }
    let prior = entry.clone();

    // Revoking the ACL of a **member** would orphan their member row and leave
    // their credentials unrevoked; the leave ceremony removes members.
    if let Some(member) = get_member(&state.members_ks, &did).await?
        && !member.is_removed()
    {
        return Err(AppError::Conflict(format!(
            "{did} is a member of this community — revoking their ACL entry would leave the \
             member row with no authorization and their membership credentials unrevoked. \
             To remove them from the community, use the leave ceremony instead: \
             vtc/members/admin-remove for {did}"
        ))
        .into());
    }

    let attrition = |e: AppError| match e {
        AppError::Conflict(_) => TaskError::declared(last_authority_code, e),
        other => TaskError::App(other),
    };
    let now = now_epoch();

    // VTI-ACL-076: what the entry wrote — entries, appointments, grants, group
    // bindings — needs a stated disposition, or the removal is refused.
    let infos = crate::acl::departure::binding_infos(state).await?;
    let dependants = crate::acl::departure::dependants_of(&acl, &prior, &infos).await?;
    if !dependants.is_empty()
        && matches!(removal.disposition, Disposition::Unstated)
        && !removal.compromised
    {
        let e = AppError::Conflict(format!(
            "{did} wrote {} dependant(s) — entries, appointments or group bindings — that must \
             be transferred to an adopting administrator or suspended when it is removed \
             (VTI-ACL-075, VTI-ACL-076); nothing was removed. Send acl/revoke/0.4 with \
             `disposition` {{\"kind\": \"adopt\", \"adopter\": <DID>}} or {{\"kind\": \"suspend\"}}",
            dependants.len()
        ));
        return Err(match removal.codes.disposition_required {
            Some(code) => TaskError::declared(code, e),
            None => TaskError::App(e),
        });
    }
    let adopter_did = match &removal.disposition {
        Disposition::Adopt(a) if !removal.compromised => Some(a.clone()),
        _ => None,
    };
    let adopter_not_entry = |m: String| {
        let e = AppError::Conflict(m);
        match removal.codes.adopter_not_entry {
            Some(code) => TaskError::declared(code, e),
            None => TaskError::App(e),
        }
    };
    if let Some(a) = &adopter_did {
        let eligible = match get_acl_entry(&acl, a).await? {
            Some(e) => {
                a != &did
                    && crate::acl::departure::holds_adopting_role(&e)
                    && (e.lineage.writer_entry.is_none()
                        || e.lineage.writer_entry != prior.lineage.entry_id)
            }
            None => false,
        };
        if !eligible {
            return Err(adopter_not_entry(format!(
                "{a} holds no live, unsuspended entry with an administrative role here, or is \
                 the entry being removed or one of its dependants; nothing was removed"
            )));
        }
    }
    if crate::acl::admin_consent::is_live_role_assigner(&prior, now) {
        crate::acl::admin_consent::check_attrition(state, &did)
            .await
            .map_err(attrition)?;
    }
    let agreement = crate::acl::admin_consent::settle_reduction(
        state,
        actor_did,
        &prior,
        None,
        op,
        &format!("Remove administrator {did} from this community's ACL"),
        &format!("Remove administrator {did}"),
    )
    .await?;

    let _admin_set = crate::ceremony::lock_admin_set().await;
    if let Some(live) = get_acl_entry(&acl, &did).await?
        && crate::acl::admin_consent::is_live_role_assigner(&live, now_epoch())
    {
        crate::acl::admin_consent::check_attrition(state, &did)
            .await
            .map_err(attrition)?;
    }
    // Removed only while the entry is still the one checked, gated and
    // consented to above, and the writer's own entry still the one that
    // covered it: changed meanwhile, nothing is removed and the caller
    // re-reads and retries.
    let changed = || {
        TaskError::App(AppError::Conflict(format!(
            "the ACL entry for {did}, or the revoking administrator's own, changed while the \
             revocation was being decided; nothing was removed — re-read it and retry"
        )))
    };
    let bytes = crate::acl::bytes_if_still(&acl, &prior)
        .await?
        .ok_or_else(changed)?;
    let actor_bytes = crate::acl::bytes_if_still(&acl, &actor)
        .await?
        .ok_or_else(changed)?;
    let adopter = match &adopter_did {
        Some(a) => Some(
            crate::acl::get_acl_entry_with_bytes(&acl, a)
                .await?
                .ok_or_else(changed)?,
        ),
        None => None,
    };
    // One batch (VTI-ACL-075): the entry goes, and every dependant is
    // transferred to the adopter where it could write it or suspended.
    let departure = crate::acl::departure::Departure::new(
        &did,
        bytes,
        crate::acl::departure::DepartureKind::Revocation {
            compromised: removal.compromised,
        },
        actor_did,
    )
    .with_bound(Some((actor_did, actor_bytes)))
    .with_adopter(adopter);
    let Some(outcomes) = crate::acl::departure::depart(state, departure).await? else {
        return Err(changed());
    };
    crate::admin_actions::record_effect(state).await;
    drop(_admin_set);
    // Whatever admissions to the community's rooms the entry's holder still has are owed a
    // removal (`crate::rooms::departures`).
    crate::rooms::departures::on_departure(
        state,
        &did,
        crate::rooms::community::DepartureCause::AclRemoved,
    )
    .await?;

    let revoked = crate::routes::auth::revoke_sessions_for_did(&state.sessions_ks, &did).await?;
    delegation::clear(state, &did).await?;
    delegation::on_granter_changed(state, &did, None).await?;

    if let Some(writer) = state.audit_writer.as_ref() {
        writer
            .write(
                actor_did,
                Some(&did),
                AuditEvent::AclRevoked(AclRevokedData {
                    did: did.clone(),
                    prior_role: Some(role_string(&entry)),
                }),
            )
            .await?;
    }

    // The removed administrator is told — `revoked`, and whether anyone else
    // agreed — and an unopposed removal is recorded at the highest severity
    // (VTI-APV-019). After the write, so a refusal under the lock leaves no row
    // or notice claiming it happened. A member is never revoked here (refused
    // above in favour of the leave ceremony), so this is never a removal from
    // the community and never sent beside the removal notice.
    if let Some(agreement) = agreement {
        crate::acl::admin_consent::after_reduction(
            state,
            actor_did,
            &prior,
            None,
            agreement,
            op.type_uri,
            reason,
            true,
        )
        .await?;
    }
    info!(
        caller = %actor_did,
        did = %did,
        revoked,
        reason = reason.unwrap_or(""),
        "ACL entry revoked",
    );
    Ok(outcomes)
}

/// What becomes of a removed entry's dependants (`acl/revoke/0.4`
/// `disposition`, VTI-ACL-076).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Disposition {
    /// None stated: refused when the entry has any (`acl/revoke/0.2` can state
    /// none).
    Unstated,
    Suspend,
    Adopt(String),
}

/// The declared codes of the revoke task answered; `None` where it declares
/// none, which then answers as a conflict.
#[derive(Debug, Clone, Copy)]
pub(crate) struct RevokeCodes {
    pub not_present: &'static str,
    pub last_authority: &'static str,
    pub disposition_required: Option<&'static str>,
    pub adopter_not_entry: Option<&'static str>,
}

/// A removal's request: its disposition, whether the entry is stated
/// compromised, and the codes to refuse in.
#[derive(Debug, Clone)]
pub(crate) struct Removal {
    pub disposition: Disposition,
    pub compromised: bool,
    pub codes: RevokeCodes,
}

/// `acl/revoke/0.2` with `{kind: act}`: narrow the act scope. At a community
/// node that is `all` → `none`.
pub(crate) async fn plan_narrow_act(
    state: &AppState,
    actor_did: &str,
    did: &str,
    act: VtcActScope,
) -> Result<GrantPlan, NarrowActError> {
    let existing = get_acl_entry(&state.acl_ks, did)
        .await?
        .ok_or(NarrowActError::NotPresent)?;
    if !(existing.admin.act.is_all() && act == VtcActScope::None) {
        return Err(NarrowActError::NotNarrowing);
    }
    let mut next = existing.clone();
    next.admin.act = act;
    plan_write(
        state,
        actor_did,
        next,
        Some(existing),
        PlanEvent::Updated,
        None,
    )
    .await
    .map_err(NarrowActError::Write)
}

/// Why an act narrowing was refused.
pub(crate) enum NarrowActError {
    NotPresent,
    NotNarrowing,
    Write(WriteError),
}

impl From<AppError> for NarrowActError {
    fn from(e: AppError) -> Self {
        NarrowActError::Write(e.into())
    }
}

/// May `caller` act on `target` as an administrator of it — revoke its
/// sessions, read its standing? The caller's own entry must cover the target's
/// (**VTI-ACL-050**).
pub(crate) async fn caller_covers_target(
    state: &AppState,
    caller_did: &str,
    target: &VtcAclEntry,
) -> Result<bool, AppError> {
    Ok(match get_acl_entry(&state.acl_ks, caller_did).await? {
        Some(c) => granting::covers_entry(&c, target, now_epoch()),
        None => false,
    })
}

// ---------- acl/swap-key ----------

/// Why `acl/swap-key/0.1` refused — its declared codes, plus the generic ones.
#[derive(Debug)]
pub(crate) enum SwapError {
    /// `notHolder`: the signer is not `currentSubject` (VTI-CLT-027, -030).
    NotHolder(String),
    /// `subjectNotFound`: no live entry for `currentSubject`.
    SubjectNotFound(String),
    /// `subjectAlreadyInUse`: `newSubject` already has an entry or a
    /// membership.
    SubjectAlreadyInUse(String),
    /// `linkProofRequired`: this community requires the new key's consent.
    LinkProofRequired,
    /// `linkProofInvalid`, with the spec's `details.reason`.
    LinkProofInvalid(&'static str, String),
    /// `newSubject`'s DID document could not be fetched now, so its link proof
    /// was not checked. Nothing was changed: the caller may try again.
    NotFetched(String),
    App(AppError),
}

impl From<AppError> for SwapError {
    fn from(e: AppError) -> Self {
        SwapError::App(e)
    }
}

/// The longest a link proof may live (VTI-CLT-026: short-lived).
const LINK_PROOF_MAX_TTL_SECS: u64 = 900;

/// What [`hold_for_move`] holds, released when it is dropped.
pub(crate) struct MoveHold {
    _actions: tokio::sync::MutexGuard<'static, ()>,
    _git: tokio::sync::MutexGuard<'static, ()>,
    _admin_set: tokio::sync::MutexGuard<'static, ()>,
}

/// Hold off what decides about `did`'s authority while its entry moves to a new
/// key: the admin set, the grants on the entry and the action list, in the
/// order every other writer takes them. Refused while a reduction of `did` is
/// undecided ([`crate::admin_actions::hold_for_move`]), and while the entry is
/// suspended, by a cooling-off or by its writer's departure (VTI-ACL-075).
///
/// Refused also while the entry has moved too often to move again
/// ([`crate::acl::moves`]).
///
/// Every caller of [`crate::acl::move_acl_entry`] takes this, then reads the
/// entry and moves it. A move also calls it once, and drops it, before it looks
/// the new DID up, so a refusal costs no look-up.
pub(crate) async fn hold_for_move(state: &AppState, did: &str) -> Result<MoveHold, AppError> {
    let admin_set = crate::ceremony::lock_admin_set().await;
    let git = crate::git_ns::store::write_lock().await;
    let actions = crate::admin_actions::hold_for_move(state, did).await?;
    if let Some(s) = crate::acl::storage::get_suspension(&state.acl_ks, did).await? {
        return Err(s.refusal(did));
    }
    // Asked here as well as in the move itself: a refused move writes no audit
    // row and copies no ticket.
    if let Some(e) = get_acl_entry(&state.acl_ks, did).await?
        && let Some(s) = &e.lineage.suspension
    {
        return Err(AppError::Forbidden(s.message(did)));
    }
    crate::acl::moves::check_interval(&state.acl_ks, did).await?;
    Ok(MoveHold {
        _actions: actions,
        _git: git,
        _admin_set: admin_set,
    })
}

/// What a "not found" about `did` adds when its entry has moved to a new key:
/// the DID it has now, for a caller who may read entries; nothing for others.
pub(crate) async fn moved_note(
    state: &AppState,
    caller_did: &str,
    did: &str,
) -> Result<String, AppError> {
    let Some(now) = crate::acl::moves::moved_to(&state.acl_ks, did).await? else {
        return Ok(String::new());
    };
    Ok(match reader_entry(state, caller_did).await {
        Ok(_) => format!(
            " — that entry has moved to a new key and is now {now}; send the request again for \
             that DID"
        ),
        Err(_) => String::new(),
    })
}

/// `did`'s live entry and the bytes it was read from, for [`swap_key`].
async fn live_entry_to_roll(
    state: &AppState,
    did: &str,
    now: u64,
) -> Result<(VtcAclEntry, Vec<u8>), SwapError> {
    let Some((entry, bytes)) = crate::acl::get_acl_entry_with_bytes(&state.acl_ks, did).await?
    else {
        return Err(SwapError::SubjectNotFound(format!(
            "{did} has no ACL entry"
        )));
    };
    if entry.is_expired(now) {
        return Err(SwapError::SubjectNotFound(format!(
            "{did}'s ACL entry has expired; an expired entry confers nothing to roll \
             (VTI-ACL-004)"
        )));
    }
    Ok((entry, bytes))
}

/// Roll `current`'s ACL entry to `new` — the subject's own self-service
/// rotation (**VTI-CLT-025 – 032**; the one exception **VTI-ACL-052** makes to
/// "no subject modifies its own entry").
///
/// - Only the subject itself, signing as `current` (no delegated console key):
///   a rotation is a change of name, and a name is changed only by its holder
///   (VTI-CLT-027, -030).
/// - `link_proof` — a VP-JWT signed by `new`, addressed to this community, and
///   short-lived — proves the new key consents and is held (VTI-CLT-026,
///   -028). It is **required**: without it a stolen `current` key could move
///   the entry to a key the thief holds.
/// - The successor carries **exactly** the predecessor's authority: role,
///   capabilities, approve scope, label, expiry and provenance are copied, not
///   re-derived, so a rotation can never be a grant (VTI-CLT-029). Delegations
///   naming `current` as their granter are re-pointed to `new`, so a rotation
///   is not a departure (§6.3).
/// - The entry is read **after** the new DID was looked up, under
///   [`hold_for_move`], and moves only as read. While it is suspended or a
///   reduction of it is undecided it does not move: both name `current`.
/// - The rotation is audited **before** it commits, and not committed if it
///   cannot be (VTI-CLT-032), then committed as one move of the row that
///   succeeds only while the entry is exactly as read (VTI-CLT-025; concurrent
///   swaps serialise — one wins, the rest find `subjectNotFound`).
/// - Afterwards `current` has no standing: its sessions are revoked
///   (VTI-CLT-031).
pub(crate) async fn swap_key(
    state: &AppState,
    signer: &str,
    current: &str,
    new: &str,
    link_proof: Option<&Value>,
    reason: Option<&str>,
) -> Result<(VtcAclEntry, u32), SwapError> {
    if signer != current {
        return Err(SwapError::NotHolder(format!(
            "the document is signed by {signer}, not by {current}: only an entry's own subject \
             rolls it to a new key (VTI-CLT-027)"
        )));
    }
    if current == new {
        return Err(
            AppError::Validation("newSubject must differ from currentSubject".into()).into(),
        );
    }
    let now = now_epoch();
    // Asked first so that a refusal costs no look-up; what decides is asked
    // again below, once the new DID has been looked up.
    live_entry_to_roll(state, current, now).await?;
    drop(hold_for_move(state, current).await?);
    if get_acl_entry(&state.acl_ks, new).await?.is_some()
        || get_member(&state.members_ks, new).await?.is_some()
    {
        return Err(SwapError::SubjectAlreadyInUse(format!(
            "{new} already has an ACL entry or a membership in this community"
        )));
    }

    // The new key's consent (VTI-CLT-026, -028).
    let proof = match link_proof {
        None => return Err(SwapError::LinkProofRequired),
        Some(Value::String(s)) => s.clone(),
        Some(_) => {
            return Err(SwapError::LinkProofInvalid(
                "format_unsupported",
                "this community accepts a link proof as a compact VP-JWT (an \
                 AclSwapRequest presentation signed by newSubject)"
                    .into(),
            ));
        }
    };
    verify_link_proof(state, &proof, new, now).await?;

    // VTI-VOT-022: no ticket is issued from here until the rotation has committed.
    let issuance = state.elections.hold_issuance().await?;
    let hold = hold_for_move(state, current).await?;
    // Asked again now that no entry can be created.
    if get_acl_entry(&state.acl_ks, new).await?.is_some()
        || get_member(&state.members_ks, new).await?.is_some()
    {
        return Err(SwapError::SubjectAlreadyInUse(format!(
            "{new} gained an ACL entry or a membership concurrently"
        )));
    }
    if crate::directory::cards::entry_of(state.directory.ks(), new)
        .await?
        .is_some()
    {
        return Err(SwapError::SubjectAlreadyInUse(format!(
            "{new} already has a directory entry in this community"
        )));
    }
    crate::acl::moves::check_target(&state.acl_ks, current, new).await?;
    // The look-up may have taken long: the time and the entry are read now.
    let now = now_epoch();
    let (entry, expected) = live_entry_to_roll(state, current, now).await?;
    // VTI-CLT-029: everything but the subject is the predecessor's, verbatim.
    let mut successor = entry.clone();
    successor.did = new.to_string();
    successor.updated_at = Some(now);
    successor.updated_by = Some(current.to_string());
    // VTI-CLT-032: durably audited
    // before the commit, and not committed if it cannot be.
    let writer = state.audit_writer.as_ref().ok_or_else(|| {
        AppError::Internal("the audit log is not available, so nothing was rotated".into())
    })?;
    writer
        .write(
            current,
            Some(new),
            AuditEvent::AclKeyRotated(vtc_audit::AclKeyRotatedData {
                old_did: current.to_string(),
                new_did: new.to_string(),
                role: role_string(&entry),
                reason: reason.map(str::to_string),
            }),
        )
        .await
        .map_err(|e| {
            AppError::Internal(format!(
                "the rotation could not be audited, so it was not made: {e}"
            ))
        })?;
    // VTI-VOT-022: the member's tickets follow them, before the rotation commits — and only once
    // nothing is left that could refuse it, so a refused one leaves none with the new DID.
    state
        .elections
        .carry_tickets_held(&issuance, current, new)
        .await?;
    // With its authority and grant-holder index rows, in the same batch.
    match crate::acl::move_acl_entry(&state.acl_ks, current, Some(expected), &successor).await? {
        vti_common::store::MoveOutcome::Moved => {}
        vti_common::store::MoveOutcome::SourceMissing => {
            return Err(SwapError::SubjectNotFound(format!(
                "{current}'s entry was moved or removed concurrently"
            )));
        }
        vti_common::store::MoveOutcome::SourceChanged => {
            return Err(AppError::Conflict(format!(
                "{current}'s entry changed while it was being rotated; nothing was moved — send \
                 it again"
            ))
            .into());
        }
        vti_common::store::MoveOutcome::TargetExists => {
            return Err(SwapError::SubjectAlreadyInUse(format!(
                "{new} gained an ACL entry concurrently"
            )));
        }
    }

    // The membership row follows the entry, as a member's own rotation moves it.
    if crate::members::storage::move_member(&state.members_ks, current, new).await?
        == crate::members::storage::MemberMove::TargetExists
    {
        tracing::warn!(
            current,
            new,
            "the member row could not follow the rotated entry"
        );
    }
    // So does the directory card, keeping its entry identifier: the member's
    // groups, and what those provision, name the card (VTI-DIR-122).
    crate::directory::cards::rotate(state.directory.ks(), current, new).await?;
    // Held until here, so nobody is removed under one DID and kept under the other.
    drop(hold);
    let repointed = delegation::repoint(state, current, new).await?;
    // VTI-CLT-031: the previous key has no standing.
    let revoked = crate::routes::auth::revoke_sessions_for_did(&state.sessions_ks, current).await?;
    crate::acl::moves::settle(&state.acl_ks, current, new).await?;
    info!(
        old = %current,
        new = %new,
        repointed,
        revoked,
        "ACL entry rolled to a new key (acl/swap-key)"
    );
    let mut written = successor;
    crate::acl::roles::resolve(&state.acl_ks, &mut written).await?;
    Ok((written, repointed))
}

/// Verify an `acl/swap-key` link proof: a VP-JWT (`AclSwapRequest`) signed by
/// `new`, addressed to this community, live and short-lived.
async fn verify_link_proof(
    state: &AppState,
    jws: &str,
    new: &str,
    now: u64,
) -> Result<(), SwapError> {
    use vta_sdk::protocols::acl_management::swap::{AclSwapError, AclSwapPresentation};
    let invalid = |reason: &'static str, m: String| SwapError::LinkProofInvalid(reason, m);
    let presentation = AclSwapPresentation::new(jws);
    let holder = presentation
        .peek_holder()
        .map_err(|e| invalid("format_unsupported", e.to_string()))?;
    if holder != new {
        return Err(invalid(
            "subject_mismatch",
            format!("the link proof is {holder}'s, not newSubject {new}'s"),
        ));
    }
    if let Some(exp) = link_proof_exp(jws)
        && exp > now.saturating_add(LINK_PROOF_MAX_TTL_SECS)
    {
        return Err(invalid(
            "expired",
            format!(
                "the link proof is valid until {exp}, longer than the {LINK_PROOF_MAX_TTL_SECS} s \
                 this community accepts (VTI-CLT-026: short-lived)"
            ),
        ));
    }
    let audience = state
        .config
        .read()
        .await
        .vtc_did
        .clone()
        .filter(|d| !d.is_empty())
        .ok_or_else(|| AppError::Internal("this community has no DID to be addressed by".into()))?;
    let doc = new_subject_document(state, new).await?;
    presentation
        .verify(&doc, &audience, now)
        .map(|_| ())
        .map_err(|e| match e {
            AclSwapError::Expired { .. } => invalid("expired", e.to_string()),
            AclSwapError::WrongAudience { .. } => invalid("nonce_mismatch", e.to_string()),
            AclSwapError::HolderMismatch => invalid("subject_mismatch", e.to_string()),
            AclSwapError::Signature(_) => invalid("signature_invalid", e.to_string()),
            other => invalid("format_unsupported", other.to_string()),
        })
}

/// The `exp` a VP-JWT claims, unverified — only to bound its lifetime.
fn link_proof_exp(jws: &str) -> Option<u64> {
    use base64::Engine as _;
    let payload = jws.split('.').nth(1)?;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .ok()?;
    serde_json::from_slice::<Value>(&bytes).ok()?["exp"].as_u64()
}

/// Whether a failed resolution is an answer about the DID: it is malformed, of
/// an unsupported method or does not verify, or its host says that there is no
/// such document (404, 410). Anything else, a kind of error not known here
/// included, is about reaching it.
pub(crate) fn says_did_is_unusable(e: &DIDCacheError) -> bool {
    match e {
        DIDCacheError::NetworkFetch(fetch) => matches!(fetch.status, Some(404 | 410)),
        DIDCacheError::UnsupportedMethod(_) | DIDCacheError::ParsingError(_) => true,
        // By its text: from 0.11.9 on the resolver has a kind of its own for a
        // deactivated DID, which reads the same.
        e => e.to_string().starts_with("DID error: "),
    }
}

/// `new`'s DID document — built locally for a `did:key`, resolved otherwise.
async fn new_subject_document(state: &AppState, new: &str) -> Result<Value, SwapError> {
    if let Some(mb) = new.strip_prefix("did:key:") {
        return Ok(json!({
            "id": new,
            "verificationMethod": [{
                "id": format!("{new}#{mb}"),
                "type": "Multikey",
                "controller": new,
                "publicKeyMultibase": mb,
            }],
        }));
    }
    let resolver = state.did_resolver.as_ref().ok_or_else(|| {
        SwapError::LinkProofInvalid(
            "format_unsupported",
            format!("{new} cannot be resolved here: this community has no DID resolver"),
        )
    })?;
    let resolved = resolver.resolve(new).await.map_err(|e| {
        let why = format!("resolve {new}: {e}");
        if says_did_is_unusable(&e) {
            SwapError::LinkProofInvalid("signature_invalid", why)
        } else {
            SwapError::NotFetched(why)
        }
    })?;
    serde_json::to_value(&resolved.doc)
        .map_err(|e| AppError::Internal(format!("serialise {new}'s DID document: {e}")).into())
}

#[cfg(test)]
mod tests {
    //! Wire-shape tests for the ACL bodies and renderings.
    use super::*;

    fn entry(role: VtcRole, admin: AdminAuthority) -> VtcAclEntry {
        VtcAclEntry {
            did: "did:key:zABC".into(),
            role,
            label: Some("test".into()),
            admin,
            delegated_by: None,
            created_at: 1_700_000_000,
            created_by: "did:key:zSetup".into(),
            updated_at: None,
            updated_by: None,
            expires_at: Some(1_800_000_000),
            resource_grants: Vec::new(),
            group_grants: Vec::new(),
            label_set_by_subject: false,
            lineage: Default::default(),
            suspension: None,
        }
    }

    /// CONVENTIONS §8: an entry renders to 0.1 only when its role says
    /// everything about its authority.
    #[test]
    fn only_a_conventional_entry_is_expressible_in_0_1() {
        assert!(expressible_in_v0_1(&entry(
            VtcRole::Admin,
            AdminAuthority::community_admin()
        )));
        assert!(expressible_in_v0_1(&entry(
            VtcRole::Member,
            AdminAuthority::none()
        )));
        assert!(expressible_in_v0_1(&entry(
            VtcRole::Issuer,
            AdminAuthority::for_role(AdminRole::CredentialOfficer)
        )));
        // A member holding the auditor role: 0.1 cannot say it.
        assert!(!expressible_in_v0_1(&entry(
            VtcRole::Member,
            AdminAuthority::for_role(AdminRole::Auditor)
        )));
        // A narrowed community-admin: 0.1 cannot say it.
        let mut narrow = AdminAuthority::community_admin();
        narrow.capabilities =
            CapabilityScope::listed(vec![CapRef::all(Capability::AuditRead).into()]).unwrap();
        assert!(!expressible_in_v0_1(&entry(VtcRole::Admin, narrow)));
    }

    #[test]
    fn a_0_1_rendering_has_canonical_names_and_no_scopes() {
        let json = serde_json::to_value(AclEntryResponse::v0_1(entry(
            VtcRole::Admin,
            AdminAuthority::community_admin(),
        )))
        .unwrap();
        assert_eq!(json["subject"], "did:key:zABC");
        assert_eq!(json["role"], "admin");
        assert_eq!(json["scopes"], json!([]));
        assert_eq!(json["createdAt"], "2023-11-14T22:13:20Z");
        assert_eq!(json["expiresAt"], "2027-01-15T08:00:00Z");
        for old in ["did", "allowed_contexts", "created_at", "expires_at"] {
            assert!(json.get(old).is_none(), "{old} should not be emitted");
        }
    }

    /// The 0.2 rendering conforms to the generated `acl/show/0.2` response,
    /// with every axis explicit.
    #[test]
    fn a_0_2_rendering_conforms_and_states_every_axis() {
        use vti_specs::acl::show::v0_2 as show;
        let mut admin = AdminAuthority::for_role(AdminRole::RepoManager);
        admin.capabilities = CapabilityScope::listed(vec![
            "git.repo.manage@git-ns:github.com/acme"
                .parse::<CapRef>()
                .unwrap()
                .into(),
        ])
        .unwrap();
        let mut e = entry(VtcRole::Member, admin);
        e.delegated_by = Some("did:key:zGranter".into());
        let review = DelegationReview {
            subject: e.did.clone(),
            granter: "did:key:zGranter".into(),
            raised_at: 1,
            deadline: 2,
        };
        let v = render_v0_2(&e, Some(&review));
        assert_eq!(v["role"], "repo-manager");
        assert_eq!(v["act"], json!({"scope": "all"}));
        assert_eq!(v["keys"], json!({"scope": "none"}));
        assert_eq!(v["approve"], json!({"scope": "all"}));
        assert_eq!(v["delegatedBy"], "did:key:zGranter");
        assert_eq!(v["ext"]["org.openvtc"]["communityRole"], "member");
        assert_eq!(
            v["ext"]["org.openvtc"]["delegationReview"]["granter"],
            "did:key:zGranter"
        );
        let _: show::Response = conform(json!({ "entry": v })).expect("conforms");
        // No administrative role renders as `member`.
        let plain = render_v0_2(&entry(VtcRole::Member, AdminAuthority::none()), None);
        assert_eq!(plain["role"], "member");
        let _: show::Response = conform(json!({ "entry": plain })).expect("conforms");
    }

    /// Phase C3: an entry's git rights render as resource grants in `ext`,
    /// each with its granter and grade — never the granter's reason, which
    /// only those governing the resource see (`git-ns/view`).
    #[test]
    fn resource_grants_render_in_ext_without_their_reason() {
        use vti_specs::acl::show::v0_2 as show;
        let mut e = entry(VtcRole::Member, AdminAuthority::none());
        e.resource_grants
            .push(crate::acl::resource_grant::ResourceGrant {
                capability: Capability::GitRepoManage,
                resource: "git-repo:github.com/acme/repo_1".parse().unwrap(),
                grade: Some(crate::acl::resource_grant::RepoGrade::Own),
                delegated_by: "did:key:zGranter".into(),
                granted_at: affinidi_time::parse_rfc3339("2026-10-01T00:00:00Z").unwrap(),
                expires_at: None,
                reason: Some("private reason".into()),
                subject_was_member: true,
                granter_was_member: true,
                break_glass: None,
                review: None,
                single_admin: None,
                delegator_entry: None,
                suspension: None,
                delegator_departed: false,
            });
        let v = render_v0_2(&e, None);
        let g = &v["ext"]["org.openvtc"]["resourceGrants"][0];
        assert_eq!(g["capability"], "git.repo.manage");
        assert_eq!(g["resource"], "git-repo:github.com/acme/repo_1");
        assert_eq!(g["grade"], "own");
        assert_eq!(g["delegatedBy"], "did:key:zGranter");
        assert!(!v.to_string().contains("private reason"));
        let _: show::Response = conform(json!({ "entry": v })).expect("conforms");
    }

    #[test]
    fn a_0_2_entry_parses_onto_the_model() {
        let e = entry_from_v0_2(&json!({
            "subject": "did:key:zS",
            "role": "vetting-lead",
            "act": {"scope": "all"},
            "keys": {"scope": "none"},
            "capabilities": {"scope": "listed", "grants": [
                {"capability": "vtc.vetting.manage", "resource": "criterion:age-over-18"}
            ]},
        }))
        .ok()
        .unwrap();
        assert_eq!(e.admin.admin_role, Some(AdminRole::VettingLead));
        assert_eq!(e.admin.approve, VtcActScope::None, "absent approve is none");
        assert_eq!(e.role, VtcRole::Member);

        // A name that is no built-in reads as a custom role, and is
        // recognised only once resolved against a stored definition
        // (`plan_write`); unresolved, it is refused (VTI-ACL-011).
        let custom = entry_from_v0_2(&json!({
            "subject": "did:key:zS", "role": "godmode",
            "act": {"scope": "all"}, "keys": {"scope": "none"},
            "capabilities": {"scope": "ceiling"},
        }))
        .ok()
        .unwrap();
        assert_eq!(
            custom.admin.admin_role,
            Some(AdminRole::Custom("godmode".into()))
        );
        assert!(matches!(
            custom.admin.validate_against_ceiling(),
            Err(crate::acl::capability::CeilingError::RoleNotRecognized(_))
        ));
        assert!(matches!(
            entry_from_v0_2(&json!({
                "subject": "did:key:zS", "role": "Not A Role",
                "act": {"scope": "all"}, "keys": {"scope": "none"},
                "capabilities": {"scope": "ceiling"},
            })),
            Err(EntryParseError::RoleNotRecognized(_))
        ));
        assert!(matches!(
            entry_from_v0_2(&json!({
                "subject": "did:key:zS", "role": "auditor",
                "act": {"scope": "contexts", "contexts": ["a"]}, "keys": {"scope": "none"},
                "capabilities": {"scope": "ceiling"},
            })),
            Err(EntryParseError::InvalidActScope("act", _))
        ));
        assert!(matches!(
            entry_from_v0_2(&json!({
                "subject": "did:key:zS", "role": "auditor",
                "act": {"scope": "all"}, "keys": {"scope": "none"},
                "capabilities": {"scope": "listed", "grants": [{"capability": "vtc.everything"}]},
            })),
            Err(EntryParseError::UnknownCapability(_))
        ));
    }
}
