use affinidi_did_resolver_cache_sdk::DIDCacheClient;
use tracing::{info, warn};

use crate::audit::{self, audit};
use vta_sdk::protocols::acl_management::{
    create::{CreateAclResponseBody, CreateAclResultBody},
    swap::AclSwapPresentation,
};

use crate::acl::{
    AclEntry, ApproveScope, Capability, PurposeScope, Role, capabilities_beyond_role,
    effective_capabilities, get_acl_entry, is_acl_entry_auditable, is_acl_entry_visible,
    validate_acl_modification, validate_additive_capability_grant, validate_approve_scope_grant,
    validate_role_assignment,
};
use crate::auth::AuthClaims;
use crate::auth::session::now_epoch;
use crate::contexts::get_context;
use crate::error::AppError;
use crate::store::KeyspaceHandle;
use vti_common::auth::step_up::StepUpMode;

#[derive(Clone)]
pub struct UpdateAclParams {
    pub role: Option<Role>,
    pub label: Option<String>,
    pub allowed_contexts: Option<Vec<String>>,
    /// `Some` sets the delegated step-up approver; `None` leaves it unchanged.
    pub step_up_approver: Option<String>,
    /// `Some` sets the per-entry step-up override (empty string clears); `None`
    /// leaves it unchanged.
    pub step_up_require: Option<String>,
    /// `Some` sets the approve scope to exactly that value; `None` leaves it
    /// unchanged.
    ///
    /// The patch-semantics question this settles: **clear is
    /// `Some(ApproveScope::None)`, not absence.** Reusing the wire enum rather
    /// than mirroring create's `approve_all_contexts: bool` +
    /// `approve_contexts: Vec<String>` pair is what makes that expressible —
    /// with two independent fields there is no way to distinguish "revoke this
    /// approver's authority" from "don't touch it", and revoking is the case
    /// that matters most.
    pub approve_scope: Option<ApproveScope>,
    /// `Some` sets the expiry (Unix epoch seconds — the wire carries RFC 3339,
    /// converted at the transport boundary); `None` leaves it unchanged.
    pub expires_at: Option<u64>,
    /// Make the entry permanent (`acl/update/0.3` `expiresAt: null`) — a
    /// privilege increase, judged like a grant by the whole-entry bound below
    /// (VTI-ACL-053), so it is refused where the caller's own entry expires.
    /// Ignored when `expires_at` is `Some`.
    pub clear_expiry: bool,
    /// Optional human-readable rationale, recorded with the audit entry.
    pub reason: Option<String>,
    /// Replace this entry's capability narrowing.
    ///
    /// Three intentions, and the middle one is the reason this is a nested
    /// option rather than a `Vec`:
    ///
    /// - `None` — leave the narrowing unchanged;
    /// - `Some(vec![])` — **clear** it, so the entry holds everything its role
    ///   implies. A privilege *increase*, and the only way to undo a narrowing;
    /// - `Some(caps)` — narrow to exactly these, which must be a subset of what
    ///   the role carries.
    ///
    /// A `Vec` alone would make "clear it" and "leave it alone" the same wire
    /// value, and the one an operator reaches for in a hurry is the one they
    /// would silently not get.
    pub capabilities: Option<Vec<Capability>>,
    /// Replace the signing-oracle key filter (#818). `None` leaves it
    /// unchanged; `Some(None)` clears it (back to every key in the entry's
    /// contexts — a privilege *increase*); `Some(Some(keys))` sets it to
    /// exactly those ids, **the empty set meaning no keys at all**.
    ///
    /// A narrowing replacement is a privilege reduction. No session
    /// revocation is needed to make it bind: `sign_payload` gate 4 reads the
    /// stored entry on every request, so the narrowed set applies to the
    /// subject's next sign call even while its access token stays valid.
    pub allowed_keys: Option<Option<std::collections::BTreeSet<String>>>,
    /// Replace the entry's room scope (`ext["org.openvtc.rooms"]`). `None` leaves
    /// it unchanged; `Some(None)` clears it, so every room is allowed again;
    /// `Some(Some(rooms))` sets exactly those rooms, **the empty set meaning no
    /// room**. It is read from the stored entry on every room task, so a
    /// narrowing binds the next request.
    pub presentation_rooms: Option<Option<std::collections::BTreeSet<String>>>,
    /// The end times of the rooms in a [`Self::presentation_rooms`] replacement
    /// (`{ "roomId", "until" }` items, Unix-epoch seconds). Read only when that
    /// replacement is `Some(Some(_))`, and replaced with it: a room the
    /// replacement names without an end has none afterwards.
    pub presentation_room_until: std::collections::BTreeMap<String, u64>,
    /// Replace the entry's presentation lifetime cap
    /// (`ext["org.openvtc.presentation-lifetime-secs"]`). `None` leaves it;
    /// `Some(None)` clears it; `Some(Some(secs))` sets it, within
    /// [`validate_presentation_lifetime`]'s bounds.
    pub presentation_lifetime_secs: Option<Option<u64>>,
    /// Replace the entry's purposes wholesale (`acl/update/0.3` `purposes`).
    /// `None` leaves them unchanged. A replacement is bounded by the caller's
    /// own purposes (VTI-ACL-107); one that narrows is a privilege reduction,
    /// and binds at the subject's next purpose-bound read, which reads the
    /// stored entry.
    pub purposes: Option<PurposeScope>,
    /// `Some` replaces the entry's DID-qualified `sign-attestation` grants
    /// ([`AclEntry::attestation_grants`]) with exactly these; `None` leaves
    /// them. Each new one must already have been judged against its writer
    /// (`acl_v0_3::attestation_grants_to_write`, Appendix C.2). This layer
    /// holds them to an `initiator` or `application` entry (VTI-ACL-111), and
    /// reconciles them against the row each attempt reads (VTI-ACL-112): one
    /// for an identity the entry already carries keeps its stored writer, one
    /// for an identity it does not carry takes the writing party.
    pub attestation_grants: Option<Vec<vti_common::acl::AttestationGrant>>,
    /// Whether the caller stated everything the entry may do but its role, which
    /// no update carries: `act`, `keys`, `capabilities`, `approve` and
    /// `purposes`. Such an update that changes none of it vouches for the entry
    /// ([`vti_common::acl::AclEntry::vouched`]).
    pub states_all: bool,
}

fn digest_of(entry: &AclEntry) -> Result<String, AppError> {
    entry
        .authority_digest()
        .map_err(|e| AppError::Internal(format!("an ACL entry could not be digested: {e}")))
}

impl UpdateAclParams {
    /// A patch that changes nothing; set the members to replace.
    pub fn unchanged() -> Self {
        Self {
            role: None,
            label: None,
            allowed_contexts: None,
            step_up_approver: None,
            step_up_require: None,
            approve_scope: None,
            expires_at: None,
            clear_expiry: false,
            reason: None,
            capabilities: None,
            allowed_keys: None,
            presentation_rooms: None,
            presentation_room_until: Default::default(),
            presentation_lifetime_secs: None,
            purposes: None,
            attestation_grants: None,
            states_all: false,
        }
    }
}

/// Refuse end times for rooms the room list does not name: an end time is a
/// property of a listed room, and one stored for an unlisted room (or for an
/// entry with no list, which reaches every room) would read as a limit that
/// limits nothing.
fn validate_room_until(
    rooms: Option<&std::collections::BTreeSet<String>>,
    until: &std::collections::BTreeMap<String, u64>,
) -> Result<(), AppError> {
    let stray: Vec<&String> = until
        .keys()
        .filter(|r| !rooms.is_some_and(|rooms| rooms.contains(*r)))
        .collect();
    if stray.is_empty() {
        Ok(())
    } else {
        Err(AppError::Validation(format!(
            "end times for rooms {stray:?} that the entry's room list does not name"
        )))
    }
}

/// The shortest presentation lifetime cap an entry may carry, in seconds. A
/// leaf has to live long enough to be used; anything shorter is far more
/// likely a unit mistake (milliseconds, minutes) than a real choice.
pub const MIN_PRESENTATION_LIFETIME_SECS: u64 = 60;

/// Refuse a presentation lifetime cap outside
/// [`MIN_PRESENTATION_LIFETIME_SECS`] ..= the VTA's own leaf lifetime
/// ([`PRESENTATION_LIFETIME`](crate::operations::room_oracle::PRESENTATION_LIFETIME)).
/// The cap only shortens: a value above the VTA's lifetime is refused rather
/// than clamped, so nobody reads a cap back that was never applied.
pub fn validate_presentation_lifetime(secs: Option<u64>) -> Result<(), AppError> {
    let Some(secs) = secs else {
        return Ok(());
    };
    let max = crate::operations::room_oracle::PRESENTATION_LIFETIME.as_secs();
    if (MIN_PRESENTATION_LIFETIME_SECS..=max).contains(&secs) {
        Ok(())
    } else {
        Err(AppError::Validation(format!(
            "a presentation lifetime cap is {MIN_PRESENTATION_LIFETIME_SECS} to {max} seconds; \
             it can only shorten the VTA's own leaf lifetime, found {secs}"
        )))
    }
}

/// Parse a wire `stepUp.require` value for a write (create or update).
///
/// An entry may carry a step-up requirement (VTI-ACL-002) and a node applies
/// it (VTI-CTX-036; `trust_tasks::entry_step_up`). This VTA satisfies one mode:
///
/// - `self` — the subject re-authenticates its own session (VTI-APV-003) for a
///   bounded window before it acts. Accepted and stored.
/// - `none`, empty, or absent — no requirement. `None`: on an update the
///   caller maps this to clearing the field.
/// - `delegated`, `delegated-any` — a third party ratifies the subject's
///   elevation, which VTI-APV-005 forbids. Refused on every write, with the
///   rule that replaces them: a stored one would be refused on every request
///   (`entry_step_up::check`), so accepting it would lock the subject out.
/// - anything else — not a mode; refused.
///
/// History: the override used to raise an `[auth.step_up]` floor; #914
/// retired the floors and every write was refused until the requirement was
/// enforced on its own again (#3504).
pub fn parse_step_up_require(s: Option<&str>) -> Result<Option<StepUpMode>, AppError> {
    match s.map(str::trim) {
        None | Some("" | "none") => Ok(None),
        Some("self") => Ok(Some(StepUpMode::SelfApprove)),
        Some(other @ ("delegated" | "delegated-any")) => Err(AppError::Validation(format!(
            "stepUp.require ('{other}') is not accepted on a new write: this VTA will \
             not store a step-up another party ratifies (VTI-APV-005). Gating on \
             another party's approval is expressed as a rule: \
             `pnm approvals require <task-uri> --consent` (or `--reauth`), which \
             `pnm approvals list` can show you. Re-send this request without the \
             field, or with `self` to require the subject's own re-authentication."
        ))),
        Some(other) => Err(AppError::Validation(format!(
            "stepUp.require ('{other}') is not a step-up mode: use `self` to require the \
             subject's own re-authentication, or `none` (or an empty value) for no \
             requirement"
        ))),
    }
}

/// Whether this ACL entry can **confer** authority over `ctx` in a consented
/// delegation — either an explicit approve-scope covering it, or admin standing
/// over it. Set *membership* alone is deliberately not enough: being in an
/// approver set lets a holder *approve*, but conferring the authority the task
/// actually needs requires holding it. This is the single predicate behind both
/// the consent gate's fail-fast pre-check (is this task even satisfiable?) and
/// grant-time `compute_delegated_contexts` (did the actual approvers confer it?),
/// so the two can never diverge.
pub(crate) fn acl_entry_can_confer(entry: &AclEntry, ctx: &str) -> bool {
    if entry.approve_scope.covers(ctx) {
        return true;
    }
    let claims = AuthClaims {
        did: entry.did.clone(),
        role: entry.role.clone(),
        allowed_contexts: entry.allowed_contexts.clone(),
        ..Default::default()
    };
    claims.role == Role::Admin && claims.has_context_access(ctx)
}

/// Whether this ACL entry holds approve authority covering `reach`
/// (VTI-APV-006): for a reach of every context, approve scope `all`; otherwise
/// authority over each context it names, as [`acl_entry_can_confer`] decides
/// it.
pub(crate) fn acl_entry_can_approve(
    entry: &AclEntry,
    reach: &vti_common::task_consent::ApprovalReach,
) -> bool {
    if reach.all || reach.contexts.is_empty() {
        return entry.approve_scope == ApproveScope::All;
    }
    reach
        .contexts
        .iter()
        .all(|c| acl_entry_can_confer(entry, c))
}

/// Build an [`ApproveScope`] from the two wire fields. `all` wins over an
/// explicit context list; both absent ⇒ [`ApproveScope::None`] (confers
/// nothing, the default).
pub fn approve_scope_from_wire(all: bool, contexts: Vec<String>) -> ApproveScope {
    if all {
        ApproveScope::All
    } else if !contexts.is_empty() {
        ApproveScope::Contexts(contexts)
    } else {
        ApproveScope::None
    }
}

/// Render a stored [`StepUpMode`] requirement as its wire token for echo in
/// responses (`self` / `delegated` / `delegated-any`). A stored
/// [`StepUpMode::None`] is no requirement, and renders as absent.
pub(crate) fn step_up_require_to_wire(m: Option<StepUpMode>) -> Option<String> {
    m.and_then(|m| {
        match m {
            StepUpMode::SelfApprove => Some("self"),
            StepUpMode::Delegated => Some("delegated"),
            StepUpMode::DelegatedAny => Some("delegated-any"),
            StepUpMode::None => None,
        }
        .map(str::to_string)
    })
}

/// Compute the symmetric difference of two context lists — every
/// element that appears in one but not the other. Used by `update_acl`
/// to enforce that a context-admin can only add or remove contexts
/// they themselves admin: removing a context the caller has no scope
/// over would otherwise silently evict the target from a context the
/// caller can't see.
///
/// Order doesn't matter; duplicates within a list are ignored. The
/// resulting Vec is deduped but unordered (a HashSet would do, but
/// the caller wants to iterate + format errors, so Vec is friendlier).
fn symmetric_difference_contexts(old: &[String], new: &[String]) -> Vec<String> {
    use std::collections::HashSet;
    let old_set: HashSet<&str> = old.iter().map(String::as_str).collect();
    let new_set: HashSet<&str> = new.iter().map(String::as_str).collect();
    old_set
        .symmetric_difference(&new_set)
        .map(|s| (*s).to_string())
        .collect()
}

/// Reject ACL entries that reference contexts which don't exist in
/// the contexts keyspace. Without this check a super-admin's typo
/// (`ctx-prod-1` instead of `ctx-prod1`) silently creates a grant
/// against a non-existent realm; if `ctx-prod-1` is later created,
/// the dangling grant springs to life unauthorized. The fix is
/// symmetric to the cascade in `delete_context`, which prunes ACL
/// entries when their context goes away.
///
/// Empty `contexts` (super-admin-shaped entry) is accepted — the
/// loop short-circuits and the empty-shape guard lives in
/// `validate_acl_modification`.
async fn require_contexts_exist(
    contexts_ks: &KeyspaceHandle,
    contexts: &[String],
) -> Result<(), AppError> {
    for ctx in contexts {
        if get_context(contexts_ks, ctx).await?.is_none() {
            return Err(AppError::NotFound(format!(
                "context '{ctx}' is not registered on this VTA — create it first via \
                 'vta contexts create --id {ctx}' (offline) or 'pnm contexts create' (online)"
            )));
        }
    }
    Ok(())
}

/// Error for a mutation the caller may not perform on `entry`.
///
/// Conflates to `NotFound` in the normal case — a caller who cannot see an
/// entry must not learn it exists by watching the error change. But an entry
/// that is *auditable* (it confers into a context the caller administers) is
/// already readable by this caller through `acl get` / `acl list`, so there is
/// nothing left to conceal, and "not found" would be a lie about a row they
/// can list. Those get a `Forbidden` naming why managing it is a different
/// question from seeing it.
fn not_manageable(auth: &AuthClaims, entry: &AclEntry, did: &str, verb: &str) -> AppError {
    if is_acl_entry_auditable(auth, entry) {
        AppError::Forbidden(format!(
            "{did} is visible to you because it may confer in a context you administer, \
             but it acts outside your contexts — only an admin of the contexts it acts in \
             can {verb} it"
        ))
    } else {
        AppError::NotFound(format!("ACL entry not found for DID: {did}"))
    }
}

/// The caller's own stored entry: the bound every entry it writes is measured
/// against.
///
/// Read from the ACL rather than the token because the token carries only the
/// role and contexts. The capability narrowing, the key filter, the approve
/// scope and the expiry — every axis an entry can be narrowed on besides those
/// two — live only on the row, and a grant measured against the token alone
/// could hand another subject every one of them back (VTI-ACL-053).
///
/// A caller with no entry of its own, or an expired one, writes nothing: there
/// is no authority to bound the grant by, and VTI-ACL-001 derives every
/// decision from an entry.
///
/// The one principal bounded otherwise is the on-host offline CLI
/// ([`AuthClaims::is_local_cli_principal`]). It is not a caller on the
/// operation surface: it runs with the node stopped, as the OS account that
/// holds the store and the seed, and the offline writers that store an entry
/// directly (`vta acl create`, `vta import-did`) answer to nothing more. Its
/// bound is the node's whole authority. Refusing it here refused the admin
/// grant of every offline `vta bootstrap provision-integration`.
///
/// Returned with the stored bytes of the caller's row, for a write conditional
/// on it — `None` for the local CLI principal, which has no row.
async fn caller_entry_with_bytes(
    acl_ks: &KeyspaceHandle,
    auth: &AuthClaims,
) -> Result<(AclEntry, Option<Vec<u8>>), AppError> {
    if auth.is_local_cli_principal() {
        return Ok((
            AclEntry::new(&auth.did, Role::Admin, &auth.did).with_approve_scope(ApproveScope::All),
            None,
        ));
    }
    match vti_common::acl::get_acl_entry_with_bytes(acl_ks, &auth.did).await? {
        Some((entry, _)) if entry.is_expired(now_epoch()) => Err(AppError::Forbidden(format!(
            "your ACL entry ({}) has expired; an expired entry confers no authority to grant \
             (VTI-ACL-004)",
            auth.did
        ))),
        // A suspended writer writes nothing (VTI-ACL-075 item 2, CONVENTIONS
        // §9): its entry confers no authority to grant.
        Some((entry, _)) if entry.is_suspended() => Err(vti_common::acl::suspended(&auth.did)),
        // Nor does one whose own writer has departed (VTI-ACL-075).
        Some((entry, _))
            if vti_common::acl::writer_departed(acl_ks, &entry, now_epoch()).await? =>
        {
            Err(vti_common::acl::writer_gone(&auth.did))
        }
        Some((entry, bytes)) => {
            crate::auth::standing::require_unchanged(auth, &entry)?;
            Ok((entry, Some(bytes)))
        }
        None => Err(AppError::Forbidden(format!(
            "{} has no ACL entry of its own, so there is no authority to bound this change by \
             (VTI-ACL-001, VTI-ACL-053)",
            auth.did
        ))),
    }
}

/// Refuse a caller whose own entry no longer says what its claims do.
#[cfg_attr(not(feature = "webvh"), allow(dead_code))]
pub(crate) async fn require_caller_unchanged(
    acl_ks: &KeyspaceHandle,
    auth: &AuthClaims,
) -> Result<(), AppError> {
    caller_entry_with_bytes(acl_ks, auth).await.map(|_| ())
}

/// Refuse a change to the caller's own entry (VTI-ACL-052).
///
/// A subject cannot raise its own authority by editing its row, and it cannot
/// lower a control on it either — dropping its own key filter, extending its
/// own expiry, pointing its step-up at a different approver. The only
/// self-service write is the rotation (`acl/swap-key`), which moves the entry
/// to a new subject and preserves its authority exactly (VTI-CLT-029).
fn refuse_self_modification(auth: &AuthClaims, did: &str, verb: &str) -> Result<(), AppError> {
    if auth.did == did {
        return Err(AppError::Forbidden(format!(
            "you cannot {verb} your own ACL entry (VTI-ACL-052) — another administrator whose \
             scope covers it must make this change; to move your entry to a new key, rotate \
             with acl/swap-key"
        )));
    }
    Ok(())
}

/// Whether `auth` administers **all** of `entry`'s authority, not merely some
/// of it.
///
/// Overlap (VTI-ACL-050's necessary condition, [`is_acl_entry_visible`]) is
/// what lets a caller *see* an entry. Changing it is another matter: an entry
/// acting in `[a, b]` edited by an administrator of `a` alone changes what the
/// subject may do in `b` — its capabilities, keys and expiry apply there too —
/// and so does deleting it. So every context the entry acts in, and every
/// context it may approve in, must be one the caller holds. A super-admin holds
/// them all; an unrestricted or approve-all entry is a super-admin's to manage.
fn caller_covers_entry(auth: &AuthClaims, entry: &AclEntry) -> bool {
    use vti_common::acl::ActScope;
    if auth.is_super_admin() {
        return true;
    }
    let act = entry.act_scope();
    let acts = match &act {
        ActScope::Contexts(cs) => cs.iter().all(|c| auth.has_context_access(c)),
        // Acts nowhere: its authority is whatever it may approve, checked below.
        ActScope::None => true,
        ActScope::All => false,
    };
    let approves = match &entry.approve_scope {
        ApproveScope::None => true,
        ApproveScope::Contexts(cs) => cs.iter().all(|c| auth.has_context_access(c)),
        ApproveScope::All => false,
    };
    // An entry that neither acts nor approves anywhere names nothing for a
    // scoped caller to hold, so it stays a super-admin's to manage.
    let names_something =
        !matches!(act, ActScope::None) || !matches!(entry.approve_scope, ApproveScope::None);
    acts && approves && names_something
}

/// The refusal for an entry the caller can see but does not wholly administer.
fn not_covered(did: &str, verb: &str) -> AppError {
    AppError::Forbidden(format!(
        "{did} holds authority outside your contexts — only an administrator whose scope covers \
         every context it acts or approves in can {verb} it"
    ))
}

/// Refuse a create or modify of another subject's entry by a caller whose own
/// stored entry still carries a bootstrap claim deadline (VTI-ACL-053): until
/// the caller rotates with `acl/swap-key` (VTI-CLT-025), which clears it,
/// authority it writes could outlive its claim window. Evaluated against the
/// stored entry, never a credential summarising it. The offline CLI principal
/// has no stored entry and no claim window.
fn refuse_unclaimed_writer(
    auth: &AuthClaims,
    caller: &AclEntry,
    subject: &str,
) -> Result<(), AppError> {
    if caller.is_unclaimed() && subject != auth.did {
        return Err(writer_unclaimed(auth));
    }
    Ok(())
}

/// The `writerUnclaimed` refusal (VTI-ACL-053, VTI-CLT-014).
fn writer_unclaimed(auth: &AuthClaims) -> AppError {
    AppError::Forbidden(format!(
        "writerUnclaimed: your entry ({}) is a bootstrap entry not yet claimed — rotate it \
         onto a key you minted with acl/swap-key first; until then it writes, revokes or \
         removes no entry of another subject and ends no other subject's sessions \
         (VTI-ACL-053, VTI-CLT-014)",
        auth.did
    ))
}

/// Refuse an access-control write by an unclaimed caller (one whose entry
/// still carries `claimBy`) that reaches any subject but itself: revoking or
/// removing entries, ending sessions, deleting a context's entries. A
/// bootstrap credential must not remove the node's other administrators
/// before it is claimed (VTI-ACL-053, VTI-CLT-014). The local CLI principal
/// has no entry and is never unclaimed; a caller with no entry is refused by
/// the write's own checks.
pub(crate) async fn refuse_if_unclaimed_for_others<'a>(
    acl_ks: &KeyspaceHandle,
    auth: &AuthClaims,
    subjects: impl IntoIterator<Item = &'a str>,
) -> Result<(), AppError> {
    if auth.is_local_cli_principal() || !subjects.into_iter().any(|s| s != auth.did) {
        return Ok(());
    }
    match get_acl_entry(acl_ks, &auth.did).await? {
        Some(me) if me.is_unclaimed() => Err(writer_unclaimed(auth)),
        _ => Ok(()),
    }
}

/// Check a bootstrap claim deadline before it is written (VTI-CLT-014): in the
/// future, so the entry is not born lapsed, and earlier than the entry's
/// expiry where it has one, so the claim window sits inside the grant's life.
pub fn validate_claim_by(
    claim_by: Option<u64>,
    expires_at: Option<u64>,
    now: u64,
) -> Result<(), AppError> {
    let Some(claim_by) = claim_by else {
        return Ok(());
    };
    if claim_by <= now {
        return Err(AppError::Validation(format!(
            "claimBy ({claim_by}) is not in the future; an entry whose claim window has already              closed would confer nothing (VTI-CLT-014)"
        )));
    }
    if let Some(expires_at) = expires_at
        && claim_by >= expires_at
    {
        return Err(AppError::Validation(format!(
            "claimBy ({claim_by}) must be earlier than expiresAt ({expires_at}): the claim              window is the start of the grant's life, not past its end (VTI-CLT-014)"
        )));
    }
    Ok(())
}

/// Refuse an entry that would hold authority its writer does not (VTI-ACL-053,
/// the general form of VTI-ACL-042 and VTI-ACL-071).
///
/// Role and act scope are checked where they always were
/// ([`validate_role_assignment`], [`validate_acl_modification`]). This covers
/// every other axis an entry can be narrowed on, each measured against the
/// caller's own stored entry:
///
/// - **capabilities** — the target's effective set must sit inside the
///   caller's. Additive capabilities are the exception: no role derives them,
///   and VTI-ACL-033 gates their grant on unrestricted act authority instead
///   ([`validate_additive_capability_grant`]);
/// - **keys** — a caller narrowed to a key set cannot write an entry reaching
///   a key outside it, nor one with no filter at all;
/// - **expiry** — a caller whose entry expires cannot write one that outlives
///   it, nor one that never expires;
/// - **approve scope** — every context granted must be one the caller could
///   itself confer in: by its own approve scope, or by administrative standing
///   there with the rights an approval carries (`operations::key_authority`).
///
/// Without this a narrowed administrator widens itself in one step: it cannot
/// edit its own entry, but it can create one for another DID it controls,
/// scoped to the same context, with none of the narrowing.
/// The refusal message of a purpose scope wider than the caller's own
/// (VTI-ACL-107). The 0.3 tasks answer it as `purposeOutsideDelegator`.
pub(crate) const PURPOSE_OUTSIDE_CALLER: &str = "purposes outside your own";

/// Refuse a purpose scope wider than the caller's own (VTI-ACL-107): `any`
/// from a caller holding a list, a purpose the caller's list does not name,
/// or `modelTraining` from a caller whose list does not name it.
pub(crate) fn validate_purposes_within_caller(
    caller: &AclEntry,
    purposes: &PurposeScope,
) -> Result<(), AppError> {
    let beyond = purposes.beyond(&caller.purposes);
    if beyond.is_empty() {
        return Ok(());
    }
    Err(AppError::Forbidden(format!(
        "{PURPOSE_OUTSIDE_CALLER}: {beyond:?} — an entry you write may state only purposes your \
         own entry grants, and `any` never grants modelTraining (VTI-ACL-107)"
    )))
}

/// How strict an entry's step-up requirement is, for the VTI-ACL-053
/// comparison. Absent and `none` require nothing; then, least to most strict,
/// `self` < `delegated-any` < `delegated` (the order [`StepUpMode`] documents).
fn step_up_strictness(m: Option<StepUpMode>) -> u8 {
    match m {
        None | Some(StepUpMode::None) => 0,
        Some(StepUpMode::SelfApprove) => 1,
        Some(StepUpMode::DelegatedAny) => 2,
        Some(StepUpMode::Delegated) => 3,
    }
}

/// Whether `auth`, whose stored entry is `me`, may write `entry` — the whole
/// of it, as it stands — under VTI-ACL-052 and VTI-ACL-053: the write
/// authority a create of exactly that entry is judged by, and the one test of
/// who may adopt a departed writer's dependant (VTI-ACL-075 item 1, VTI-ACL-077
/// item 4, through [`could_write`]).
///
/// - Not the caller's own entry (VTI-ACL-052).
/// - A caller that may manage entries, whose own stored entry is claimed.
/// - The entry's role is one the caller may assign, and its contexts are ones
///   the caller may write (`validate_role_assignment`,
///   `validate_acl_modification`).
/// - Its capabilities narrow its role; any additive capability
///   (`context-secrets-release`, `context-create`, `persona-holder`) needs
///   unrestricted act authority (VTI-ACL-033); its approve authority is the
///   caller's to grant; its `sign-attestation` grants are ones its role may
///   carry.
/// - No axis exceeds the caller's own stored entry, and its purposes are
///   within the caller's (VTI-ACL-053, VTI-ACL-107).
///
/// Widening who may write an entry widens who may adopt one: change it here.
///
/// `service_root` is the caller's standing service root, when it writes as a
/// service owner (VTI-CTX-041): the entry must then lie wholly within that
/// reach and never hold the administrator role, and the additive capabilities
/// it carries are judged by VTI-CTX-042 rather than VTI-ACL-033.
pub(crate) fn validate_entry_write(
    auth: &AuthClaims,
    me: &AclEntry,
    entry: &AclEntry,
    service_root: Option<&str>,
) -> Result<(), AppError> {
    refuse_self_modification(auth, &entry.did, "write")?;
    auth.require_manage()?;
    refuse_unclaimed_writer(auth, me, &entry.did)?;
    let service_root = service_root.filter(|_| !auth.is_super_admin());
    if let Some(root) = service_root {
        super::acl_service::validate_role_in_service(&entry.role)?;
        if !super::acl_service::within_reach(root, entry) {
            return Err(AppError::Forbidden(format!(
                "a service owner writes only entries whose reach lies wholly within its service \
                 root `{root}` and beneath it (VTI-CTX-040, VTI-CTX-041)"
            )));
        }
    }
    validate_role_assignment(auth, &entry.role)?;
    validate_acl_modification(auth, &entry.role, &entry.allowed_contexts)?;
    super::attestation_grants::require_grants_admitted(&entry.role, &entry.attestation_grants)?;
    // A narrowing that named something the role never had would be silently
    // dropped, and the operator would believe the entry held less than it does.
    let beyond = capabilities_beyond_role(&entry.role, &entry.capabilities);
    if !beyond.is_empty() {
        return Err(AppError::Validation(format!(
            "role {} does not carry {beyond:?}; an entry's capabilities can only \
             narrow what its role allows, never widen it",
            entry.role
        )));
    }
    // Additive capabilities pass the check above by construction — no role
    // carries them — so their gate is a privilege check on the granter: an
    // unrestricted one, or a service owner delegating within its service.
    match service_root {
        Some(root) => super::acl_service::validate_additive_in_service(me, root, entry)?,
        None => validate_additive_capability_grant(auth, &entry.capabilities)?,
    }
    // Granting approve-authority is its own privilege check: `all` is
    // super-admin-only, a scoped grant requires the caller to hold each context.
    validate_approve_scope_grant(auth, &entry.approve_scope)?;
    // No entry the caller writes may hold more than the caller does, on any
    // axis. The checks above bound role and contexts from the token; this
    // bounds the rest from the caller's own row (VTI-ACL-053), and its
    // purposes from the caller's (VTI-ACL-107).
    validate_within_caller(auth, me, entry)?;
    validate_purposes_within_caller(me, &entry.purposes)
}

fn validate_within_caller(
    auth: &AuthClaims,
    caller: &AclEntry,
    target: &AclEntry,
) -> Result<(), AppError> {
    // The ceiling is the *acting* role — the token's, so a consented per-task
    // delegation (`with_delegated_authority`) is honoured — narrowed by the
    // caller's own stored list.
    let ceiling = effective_capabilities(&auth.role, &caller.capabilities);
    let beyond: Vec<Capability> = effective_capabilities(&target.role, &target.capabilities)
        .into_iter()
        .filter(|c| !vti_common::acl::is_additive(*c) && !ceiling.contains(c))
        .collect();
    if !beyond.is_empty() {
        return Err(AppError::Forbidden(format!(
            "this entry would hold {beyond:?}, which your own entry does not — you can grant only \
             capabilities you hold (VTI-ACL-053); narrow its capabilities to a subset of yours"
        )));
    }

    if let Some(mine) = &caller.allowed_keys {
        match &target.allowed_keys {
            None => {
                return Err(AppError::Forbidden(
                    "your entry is narrowed to a set of keys, so you cannot write an entry with \
                     no key filter — name the keys it may use, within your own (VTI-ACL-053)"
                        .into(),
                ));
            }
            Some(theirs) => {
                let outside: Vec<&String> = theirs.difference(mine).collect();
                if !outside.is_empty() {
                    return Err(AppError::Forbidden(format!(
                        "keys {outside:?} are outside your own key filter (VTI-ACL-053)"
                    )));
                }
            }
        }
    }

    // The room scope, like the key filter, can only narrow: an entry may present
    // in no room its granter cannot (VTI-ACL-053).
    if let Some(mine) = &caller.presentation_rooms {
        match &target.presentation_rooms {
            None => {
                return Err(AppError::Forbidden(
                    "your entry is scoped to a set of rooms, so you cannot write an entry with no \
                     room scope — name the rooms it may present in, within your own (VTI-ACL-053)"
                        .into(),
                ));
            }
            Some(theirs) => {
                let outside: Vec<&String> = theirs.difference(mine).collect();
                if !outside.is_empty() {
                    return Err(AppError::Forbidden(format!(
                        "rooms {outside:?} are outside your own room scope (VTI-ACL-053)"
                    )));
                }
                // A room's end time narrows like the entry's expiry: where the
                // caller's reach into a room ends, the entry it writes ends
                // there too, or sooner (VTI-ACL-053).
                for room in theirs {
                    let Some(mine) = caller.presentation_room_until(room) else {
                        continue;
                    };
                    match target.presentation_room_until(room) {
                        None => {
                            return Err(AppError::Forbidden(format!(
                                "your entry's reach into room `{room}` ends at {mine}, so you \
                                 cannot write one with no end there — give it an end time no \
                                 later than yours (VTI-ACL-053)"
                            )));
                        }
                        Some(theirs) if theirs > mine => {
                            return Err(AppError::Forbidden(format!(
                                "this entry's reach into room `{room}` would end at {theirs}, \
                                 after your own ({mine}) (VTI-ACL-053)"
                            )));
                        }
                        Some(_) => {}
                    }
                }
            }
        }
    }

    // The leaf lifetime cap narrows the same way: a caller whose leaves live
    // at most C cannot write an entry whose leaves outlive C.
    if let Some(mine) = caller.presentation_lifetime_secs {
        match target.presentation_lifetime_secs {
            None => {
                return Err(AppError::Forbidden(format!(
                    "your entry caps its presentations at {mine}s, so you cannot write one with \
                     no cap — give it a cap no longer than yours (VTI-ACL-053)"
                )));
            }
            Some(theirs) if theirs > mine => {
                return Err(AppError::Forbidden(format!(
                    "this entry's presentation cap ({theirs}s) would be longer than your own \
                     ({mine}s) (VTI-ACL-053)"
                )));
            }
            Some(_) => {}
        }
    }

    if let Some(mine) = caller.expires_at {
        match target.expires_at {
            None => {
                return Err(AppError::Forbidden(format!(
                    "your entry expires at {mine}, so you cannot write a permanent one — give it \
                     an expiry no later than yours (VTI-ACL-053)"
                )));
            }
            Some(theirs) if theirs > mine => {
                return Err(AppError::Forbidden(format!(
                    "this entry would expire at {theirs}, after your own ({mine}) — an entry you \
                     write cannot outlive your authority (VTI-ACL-053)"
                )));
            }
            Some(_) => {}
        }
    }

    // Where the caller's entry carries a step-up requirement, the entry it
    // writes carries one at least as strict (VTI-ACL-053): otherwise a writer
    // held to step-up could mint a second identifier that is not.
    let mine = step_up_strictness(caller.step_up_require);
    if mine > 0 && step_up_strictness(target.step_up_require) < mine {
        return Err(AppError::Forbidden(format!(
            "your entry requires step-up ({}), so an entry you write must require step-up at \
             least as strict — you cannot write one that drops or weakens it (VTI-ACL-053)",
            step_up_require_to_wire(caller.step_up_require).unwrap_or_default()
        )));
    }

    // Approve authority carries any change to a context's DIDs and keys, so an
    // administrator gives it only with the rights to make one; `all` is asked
    // for an unrestricted role already ([`validate_approve_scope_grant`]).
    let administers = || {
        use super::key_authority::{Change, lacks};
        lacks(auth, Some(caller), Change::TakesIn).is_none()
    };
    // The caller as it acts now: the token's role and contexts, with the
    // row's approve scope.
    let acting = AclEntry {
        role: auth.role.clone(),
        allowed_contexts: auth.allowed_contexts.clone(),
        ..caller.clone()
    };
    let cannot = match &target.approve_scope {
        ApproveScope::None => Vec::new(),
        ApproveScope::All if caller.approve_scope == ApproveScope::All || administers() => {
            Vec::new()
        }
        ApproveScope::All => vec!["all contexts"],
        ApproveScope::Contexts(cs) => cs
            .iter()
            .filter(|c| {
                !(caller.approve_scope.covers(c)
                    || acl_entry_can_confer(&acting, c) && administers())
            })
            .map(String::as_str)
            .collect(),
    };
    if !cannot.is_empty() {
        return Err(AppError::Forbidden(format!(
            "you cannot confer approve authority in {cannot:?}: you neither approve there \
             yourself nor administer it with key-export and key-mint (VTI-ACL-042)"
        )));
    }
    Ok(())
}

/// What the long-term administrator a node-side claim rotation moves an
/// unclaimed bootstrap entry onto may hold: provision-integration's
/// VTA-minted admin ([`rotate_claim_onto`]).
#[derive(Debug, Clone)]
pub struct ClaimSuccessor {
    pub did: String,
    pub role: Role,
    pub label: Option<String>,
    /// Empty is unrestricted for an admin, as everywhere else.
    pub allowed_contexts: Vec<String>,
    /// Capability narrowing, and any additive capabilities to keep from the
    /// bootstrap entry.
    pub capabilities: Vec<Capability>,
}

/// Whether `did`'s entry is an unclaimed bootstrap entry: it still carries a
/// `claimBy` deadline (VTI-CLT-014). A hint for choosing a path only:
/// [`rotate_claim_onto`] re-checks everything itself.
pub async fn holds_claim_window(acl_ks: &KeyspaceHandle, did: &str) -> Result<bool, AppError> {
    Ok(get_acl_entry(acl_ks, did)
        .await?
        .is_some_and(|e| e.is_unclaimed()))
}

/// Serialises claim rotations in this process. The store's compare-and-move
/// is what makes one exactly-once on the local backend; this also covers the
/// vsock backend, whose move is not atomic across round-trips.
static CLAIM_ROTATION_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Move the caller's unclaimed bootstrap entry onto `successor` and clear its
/// `claimBy`, in one atomic step: the node-side form of the rotation
/// (VTI-CLT-025, VTI-CLT-029) for a provisioning whose long-term
/// administrator the VTA minted and sealed to the client.
///
/// It is the same entry under a new subject: role, expiry, key filter, room
/// scope, approve scope, step-up, purposes, provenance and entry id are kept,
/// so grants it wrote follow it (VTI-ACL-112). The one change it admits is a
/// narrowing the provisioning asks for — the act scope to the provisioned
/// context, a capability set without persona signing — checked here never to
/// exceed the bootstrap entry on any axis. The caller must be the entry's own
/// subject (VTI-CLT-030) and the entry live and unclaimed; the successor is
/// never a DID document's key (VTI-KEY-021) nor a revoked subject
/// (VTI-ACL-086). Replaces the withdrawn hand-off rollover (VTI-ACL-054 –
/// 058): no successor ever outlives the bootstrap entry's own `expiresAt`.
#[allow(clippy::too_many_arguments)]
pub async fn rotate_claim_onto(
    acl_ks: &KeyspaceHandle,
    audit: &vta_audit::SharedAuditSink,
    keys_ks: &KeyspaceHandle,
    contexts_ks: &KeyspaceHandle,
    auth: &AuthClaims,
    successor: ClaimSuccessor,
    channel: &str,
    context_id: Option<&str>,
) -> Result<CreateAclResultBody, AppError> {
    let _serialised = CLAIM_ROTATION_LOCK.lock().await;
    let (entry, expected) = prepare_claim_rotation(
        acl_ks,
        audit,
        keys_ks,
        contexts_ks,
        auth,
        &successor,
        channel,
    )
    .await?;

    let outcome = audit_revoked_refusal(
        audit,
        "acl.swap",
        &auth.did,
        &entry.did,
        channel,
        super::acl_move::move_entry(acl_ks, &auth.did, expected, &entry, now_epoch()).await,
    )
    .await;
    let refusal = match outcome {
        Ok(crate::store::MoveOutcome::Moved) => None,
        Ok(crate::store::MoveOutcome::SourceMissing) => Some(AppError::Conflict(
            "the bootstrap entry was rotated or revoked concurrently".into(),
        )),
        Ok(crate::store::MoveOutcome::SourceChanged) => Some(AppError::Conflict(
            "the bootstrap entry changed while the rotation was prepared; retry".into(),
        )),
        Ok(crate::store::MoveOutcome::TargetExists) => Some(AppError::Conflict(format!(
            "ACL entry already exists for DID: {}",
            entry.did
        ))),
        Err(e) => Some(e),
    };
    let detail = "bootstrap entry claimed: rotated onto the administrator the provisioning \
                  minted, claimBy cleared (VTI-CLT-025, VTI-CLT-029)";
    if let Some(e) = refusal {
        audit::record_with_detail_best_effort(
            audit,
            "acl.swap",
            &auth.did,
            Some(&entry.did),
            "failure",
            Some(channel),
            context_id,
            Some(detail),
        )
        .await;
        return Err(e);
    }

    info!(
        channel,
        from = %auth.did,
        to = %entry.did,
        expires_at = ?entry.expires_at,
        "bootstrap entry claimed onto its long-term administrator (VTI-CLT-029)"
    );
    audit!(
        "acl.swap",
        actor = &auth.did,
        resource = &entry.did,
        outcome = "success"
    );
    audit::record_with_detail_best_effort(
        audit,
        "acl.swap",
        &auth.did,
        Some(&entry.did),
        "success",
        Some(channel),
        context_id,
        Some(detail),
    )
    .await;
    Ok(to_result_body(&entry))
}

/// Every check [`rotate_claim_onto`] makes, writing nothing: whether the
/// caller's bootstrap entry may be claimed onto `successor` now. For a caller
/// that commits the rotation later, after a remote effect it must not precede
/// (R2.1) — provision-integration's key-role path, which rotates only once its
/// answer is recorded. Not a reservation: [`rotate_claim_onto`] checks
/// everything again when it commits.
#[allow(clippy::too_many_arguments)]
pub async fn check_claim_rotation(
    acl_ks: &KeyspaceHandle,
    audit: &vta_audit::SharedAuditSink,
    keys_ks: &KeyspaceHandle,
    contexts_ks: &KeyspaceHandle,
    auth: &AuthClaims,
    successor: &ClaimSuccessor,
    channel: &str,
) -> Result<(), AppError> {
    prepare_claim_rotation(
        acl_ks,
        audit,
        keys_ks,
        contexts_ks,
        auth,
        successor,
        channel,
    )
    .await
    .map(|_| ())
}

/// The rotated entry and the bootstrap entry's bytes as read.
#[allow(clippy::too_many_arguments)]
async fn prepare_claim_rotation(
    acl_ks: &KeyspaceHandle,
    audit: &vta_audit::SharedAuditSink,
    keys_ks: &KeyspaceHandle,
    contexts_ks: &KeyspaceHandle,
    auth: &AuthClaims,
    successor: &ClaimSuccessor,
    channel: &str,
) -> Result<(AclEntry, Vec<u8>), AppError> {
    use vti_common::acl::ActScope;
    let now = now_epoch();
    let Some((me, expected)) = vti_common::acl::get_acl_entry_with_bytes(acl_ks, &auth.did).await?
    else {
        return Err(AppError::Forbidden(format!(
            "{} has no ACL entry, so there is no bootstrap entry to claim — it may already have \
             been rotated",
            auth.did
        )));
    };
    if !me.is_unclaimed() {
        return Err(AppError::Forbidden(format!(
            "{} is not a bootstrap entry awaiting its claim (it carries no claimBy), so the \
             provisioning cannot rotate it onto the administrator it mints (VTI-CLT-014) — \
             re-grant it with a claim window, e.g. `--claim-by 1h`",
            auth.did
        )));
    }
    if me.is_expired(now) {
        return Err(AppError::Forbidden(format!(
            "the bootstrap entry for {} has lapsed; a lapsed entry confers nothing and cannot \
             be claimed (VTI-ACL-004)",
            auth.did
        )));
    }
    crate::auth::standing::require_unchanged(auth, &me)?;
    if successor.did == auth.did {
        return Err(AppError::Validation(
            "a claim rotation's successor must be a different subject".into(),
        ));
    }
    // Never a DID document's key as the successor's credential (VTI-KEY-021).
    super::acl_subject::refuse_a_did_documents_key(
        keys_ks,
        audit,
        &auth.did,
        &successor.did,
        channel,
    )
    .await?;
    super::acl_subject::refuse_a_key_of_another_context(
        keys_ks,
        audit,
        auth,
        &successor.did,
        channel,
    )
    .await?;
    // A rotation changes the name, never the role (VTI-CLT-029).
    if successor.role != me.role {
        return Err(AppError::Forbidden(format!(
            "a claim rotation keeps the bootstrap entry's role ({}), and cannot make it {} \
             (VTI-CLT-029)",
            me.role, successor.role
        )));
    }
    let beyond = capabilities_beyond_role(&successor.role, &successor.capabilities);
    if !beyond.is_empty() {
        return Err(AppError::Validation(format!(
            "role {} does not carry {beyond:?}",
            successor.role
        )));
    }
    require_contexts_exist(contexts_ks, &successor.allowed_contexts).await?;

    // The long-term entry is the bootstrap entry renamed, so it keeps every
    // axis not narrowed below — its `stepUp.require` included: a claim
    // continues the subject and must not shed a `self` requirement its
    // granter set (VTI-ACL-002, VTI-ACL-053).
    let mut entry = me.clone();
    entry.did = successor.did.clone();
    if successor.label.is_some() {
        entry.label = successor.label.clone();
    }
    entry.allowed_contexts = successor.allowed_contexts.clone();
    entry.capabilities = successor.capabilities.clone();
    entry.claim_by = None;

    // Only ever a narrowing of the bootstrap entry: its act scope reaches no
    // context the bootstrap entry does not, and every other axis is within
    // it (VTI-ACL-053), the expiry unchanged.
    let within = match (entry.act_scope(), me.act_scope()) {
        (_, ActScope::All) | (ActScope::None, _) => true,
        (ActScope::All, _) => false,
        (ActScope::Contexts(cs), mine) => cs.iter().all(|c| mine.covers(c)),
    };
    if !within {
        return Err(AppError::Forbidden(
            "the long-term administrator would act where the bootstrap entry does not; a claim \
             rotation only narrows (VTI-CLT-029, VTI-ACL-053)"
                .into(),
        ));
    }
    validate_acl_modification(auth, &entry.role, &entry.allowed_contexts)?;
    validate_within_caller(auth, &me, &entry)?;
    // A claim rotation writes the entry under a different subject, and
    // `context-secrets-release` is bound to the entry that holds it: never
    // carried to the long-term administrator, whatever the bootstrap entry
    // held (VTI-CTX-031 item 4). The successor asks for a grant of its own.
    if let Some(c) = entry
        .capabilities
        .iter()
        .find(|c| !vti_common::acl::is_carried_by_handoff(**c) && vti_common::acl::is_additive(**c))
    {
        return Err(AppError::Forbidden(format!(
            "a claimed successor never holds {c:?}: it is bound to the entry that was granted \
             it, and a claim writes a different entry (VTI-CTX-031). Grant it to the \
             successor separately"
        )));
    }
    if let Some(c) = entry
        .capabilities
        .iter()
        .find(|c| vti_common::acl::is_additive(**c) && !me.capabilities.contains(c))
    {
        return Err(AppError::Forbidden(format!(
            "the long-term administrator would hold {c:?}, which the bootstrap entry does not \
             (VTI-ACL-053)"
        )));
    }
    Ok((entry, expected))
}

/// Audit a write a revocation record refused (VTI-ACL-086, VTI-AUD-003) and
/// pass the result through. The refusal is the one the spec requires to be
/// distinguishable from a refusal of the caller's authority, so it is logged
/// as a security event: a revoked key being offered again is either a tool
/// reusing a stale credential or someone holding a key that was taken away.
async fn audit_revoked_refusal<T>(
    audit: &vta_audit::SharedAuditSink,
    action: &str,
    actor: &str,
    subject: &str,
    channel: &str,
    result: Result<T, AppError>,
) -> Result<T, AppError> {
    if let Err(AppError::SubjectRevoked(_)) = &result {
        warn!(
            security_alert = true,
            channel,
            actor,
            subject,
            action,
            "refused: the subject was revoked within this scope (VTI-ACL-086)"
        );
        audit::record_with_detail_best_effort(
            audit,
            action,
            actor,
            Some(subject),
            "refused",
            Some(channel),
            None,
            Some("subject revoked within this scope (VTI-ACL-086)"),
        )
        .await;
    }
    result
}

/// Whether the caller carries `cap`: its ACL entry's effective set, or — with no
/// entry — its role's.
///
/// The fallback is for callers no entry describes: the offline CLI synthesizes
/// claims under a `cli:<channel>` DID that is deliberately in no ACL, and DIDs
/// authenticated before an entry existed behave as they always did. An
/// additive capability is never role-derived, so it is held only through an
/// entry that names it.
///
/// A store error answers `false`: not being able to confirm a capability is
/// not the same as the caller lacking one, and the safe reading of "I cannot
/// tell" is no. The operator gets the real reason in the log.
pub async fn caller_has_capability(
    acl_ks: &KeyspaceHandle,
    auth: &AuthClaims,
    cap: Capability,
) -> bool {
    match get_acl_entry(acl_ks, &auth.did).await {
        Ok(entry) => auth.holds(entry.as_ref(), cap),
        Err(e) => {
            tracing::error!(
                error = %e, did = %auth.did, capability = ?cap,
                "could not read the ACL entry for a capability check; refusing"
            );
            false
        }
    }
}

/// Parse wire capability names into the enum, refusing any it does not know.
///
/// Every transport goes through this, so a name is spelled one way and refused
/// the same way everywhere. An unknown name is an error rather than a skip: the
/// caller is narrowing an entry, and dropping a name they meant to include
/// would leave the entry holding an authority they had just tried to remove —
/// while telling them it worked.
pub fn parse_capability_names(names: &[String]) -> Result<Vec<Capability>, AppError> {
    names
        .iter()
        .map(|n| {
            serde_json::from_value::<Capability>(serde_json::Value::String(n.clone())).map_err(
                |_| {
                    AppError::Validation(format!(
                        "unknown capability `{n}`; this VTA does not recognise it, and narrowing \
                     an entry to a capability nobody enforces would grant more than intended"
                    ))
                },
            )
        })
        .collect()
}

fn to_result_body(e: &AclEntry) -> CreateAclResultBody {
    let (approve_all_contexts, approve_contexts) = match &e.approve_scope {
        ApproveScope::All => (true, Vec::new()),
        ApproveScope::Contexts(cs) => (false, cs.clone()),
        ApproveScope::None => (false, Vec::new()),
    };
    CreateAclResultBody {
        did: e.did.clone(),
        role: e.role.to_string(),
        label: e.label.clone(),
        allowed_contexts: e.allowed_contexts.clone(),
        created_at: e.created_at,
        created_by: e.created_by.clone(),
        expires_at: e.expires_at,
        step_up_approver: e.step_up_approver.clone(),
        step_up_require: step_up_require_to_wire(e.step_up_require),
        approve_all_contexts,
        approve_contexts,
        // `Some(∅)` must echo as an empty list, never collapse to `None` —
        // the two are opposite grants (see `KeyScope`).
        allowed_keys: e
            .allowed_keys
            .as_ref()
            .map(|keys| keys.iter().cloned().collect()),
        // Serialized through serde so the names on the wire are the canonical
        // kebab-case ones a caller sends back, rather than a second spelling
        // invented here.
        claim_by: e.claim_by,
        capabilities: e
            .capabilities
            .iter()
            .filter_map(|c| serde_json::to_value(c).ok())
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect(),
    }
}

/// Shape-check a signing-key filter before storing it: every id must be
/// non-empty after trimming. The `--contexts ''` lesson one axis over — an
/// empty id is not an identifier, matches no key, and an entry holding one
/// looks filtered while being inert (or, worse, looks narrower than it is).
fn validate_allowed_keys(
    allowed_keys: Option<&std::collections::BTreeSet<String>>,
) -> Result<(), AppError> {
    if let Some(keys) = allowed_keys {
        for key in keys {
            if key.trim().is_empty() {
                return Err(AppError::Validation(
                    "allowedKeys must not contain an empty key id — pass an empty \
                     list to authorize no keys, or omit the member for no filter"
                        .into(),
                ));
            }
        }
    }
    Ok(())
}

/// Everything a new ACL entry can carry, beside the four arguments every ACL
/// operation takes (store, audit, contexts, caller).
///
/// A struct rather than a positional list because this grew to fourteen
/// arguments, and the fifteenth — the capability narrowing — was the one that
/// tipped it: a caller reading `create_acl(.., None, None, None, scope, None,
/// caps, "rest")` cannot tell which `None` is the label. Named fields also mean
/// a test states the two or three members it cares about and defaults the rest,
/// instead of spelling every one to reach the last.
///
/// Mirrors [`UpdateAclParams`] on the other side of the pair.
#[derive(Debug, Default, Clone)]
pub struct CreateAclParams {
    /// VID the entry is for.
    pub did: String,
    pub role: Role,
    pub label: Option<String>,
    /// **Empty is not neutral.** It means *unrestricted* for `Role::Admin` and
    /// *authorized nowhere* for every other role, which is why this is a stated
    /// field rather than something a builder defaults quietly.
    pub allowed_contexts: Vec<String>,
    /// Unix epoch seconds; `None` is permanent.
    pub expires_at: Option<u64>,
    pub step_up_approver: Option<String>,
    /// `"self"` | `"delegated"`; `None` leaves the system floor.
    pub step_up_require: Option<String>,
    pub approve_scope: ApproveScope,
    /// Signing-oracle key filter. `None` = no filter; `Some(∅)` = **no keys** —
    /// opposite grants, so this stays an `Option` rather than a plain set.
    pub allowed_keys: Option<std::collections::BTreeSet<String>>,
    /// The rooms the entry may present in as the person
    /// ([`AclEntry::presentation_rooms`]). `None` = every room; `Some(∅)` = none.
    pub presentation_rooms: Option<std::collections::BTreeSet<String>>,
    /// End times (Unix-epoch seconds) of rooms in [`Self::presentation_rooms`]
    /// ([`AclEntry::presentation_room_until`]). A key naming a room outside the
    /// list is refused.
    pub presentation_room_until: std::collections::BTreeMap<String, u64>,
    /// Cap on each presentation leaf's lifetime, in seconds
    /// ([`AclEntry::presentation_lifetime_secs`]).
    pub presentation_lifetime_secs: Option<u64>,
    /// Capability narrowing, applied at creation so the entry is never briefly
    /// wider than intended. Empty = whatever the role implies; a name the role
    /// does not carry is refused, never dropped ([`capabilities_beyond_role`]).
    pub capabilities: Vec<Capability>,
    /// Bootstrap claim deadline (`claimBy`, VTI-CLT-014), Unix-epoch seconds:
    /// a short window for the subject to rotate the entry onto a key its
    /// client minted (`acl/swap-key`), beside [`Self::expires_at`], the
    /// grant's steady-state life, which the rotation keeps. Must be in the
    /// future and earlier than `expires_at` where both are set.
    pub claim_by: Option<u64>,
    /// What the subject may use what it reads for (VTI-ACL-100), within the
    /// caller's own purposes (VTI-ACL-107).
    pub purposes: PurposeScope,
    /// DID-qualified `sign-attestation` grants ([`AclEntry::attestation_grants`]),
    /// already judged against their writer (Appendix C.2, VTI-ACL-112). Refused
    /// on any role but `initiator` and `application` (VTI-ACL-111).
    pub attestation_grants: Vec<vti_common::acl::AttestationGrant>,
}

pub async fn create_acl(
    acl_ks: &KeyspaceHandle,
    audit: &vta_audit::SharedAuditSink,
    keys_ks: &KeyspaceHandle,
    contexts_ks: &KeyspaceHandle,
    auth: &AuthClaims,
    params: CreateAclParams,
    channel: &str,
) -> Result<CreateAclResultBody, AppError> {
    let CreateAclParams {
        attestation_grants,
        did,
        role,
        label,
        allowed_contexts,
        expires_at,
        step_up_approver,
        step_up_require,
        approve_scope,
        allowed_keys,
        presentation_rooms,
        presentation_room_until,
        presentation_lifetime_secs,
        capabilities,
        claim_by,
        purposes,
    } = params;
    let did = did.as_str();
    validate_claim_by(claim_by, expires_at, now_epoch())?;

    auth.require_manage()?;
    // The key filter can only narrow (it intersects with the context scope in
    // `sign_payload` gate 4), so granting it needs no privilege check beyond
    // the write authority below — only a shape check.
    validate_allowed_keys(allowed_keys.as_ref())?;
    validate_room_until(presentation_rooms.as_ref(), &presentation_room_until)?;
    validate_presentation_lifetime(presentation_lifetime_secs)?;
    let step_up_require = parse_step_up_require(step_up_require.as_deref())?;
    let contexts_named = allowed_contexts.clone();
    let approve_named = approve_scope.clone();

    if get_acl_entry(acl_ks, did).await?.is_some() {
        return Err(AppError::Conflict(format!(
            "ACL entry already exists for DID: {did}"
        )));
    }
    super::acl_move::require_free(acl_ks, auth, did).await?;
    // One whose keys cannot be read could be any key, and holds back the
    // release of keys in contexts the caller may have nothing to do with.
    if !super::context_secrets_release::subject_decodes(did) {
        return Err(AppError::Validation(format!(
            "`{did}` cannot be decoded, so nobody can sign in as it. Give a `did:peer:4` in its \
             long form, and check any other for a missing part"
        )));
    }
    // An entry's subject is a credential of its own, never a DID document's
    // key the VTA holds (VTI-KEY-021). Audited when refused.
    super::acl_subject::refuse_a_did_documents_key(keys_ks, audit, &auth.did, did, channel).await?;
    super::acl_subject::refuse_a_key_of_another_context(keys_ks, audit, auth, did, channel).await?;

    let entry = AclEntry::new(did, role, auth.did.clone())
        .with_label(label)
        .with_contexts(allowed_contexts)
        .with_expires_at(expires_at)
        .with_claim_by(claim_by)
        .with_step_up_approver(step_up_approver)
        .with_step_up_require(step_up_require)
        .with_approve_scope(approve_scope)
        .with_allowed_keys(allowed_keys)
        .with_capabilities(capabilities)
        .with_purposes(purposes);
    let entry = AclEntry {
        presentation_rooms,
        presentation_room_until,
        presentation_lifetime_secs,
        attestation_grants,
        ..entry
    };

    // The caller's write authority over the whole entry (VTI-ACL-052,
    // VTI-ACL-053), judged from its own stored row.
    let (me, me_bytes) = caller_entry_with_bytes(acl_ks, auth).await?;
    let service_root = super::acl_service::service_root_for(acl_ks, auth).await?;
    validate_entry_write(auth, &me, &entry, service_root.as_deref())?;
    require_contexts_exist(contexts_ks, &contexts_named).await?;
    // Written by a service owner as a sub-service, the entry is a delegation
    // that stands only while its writer holds the service (VTI-CTX-042).
    let mut entry = entry;
    if let Some(root) = service_root.as_deref()
        && super::acl_service::is_sub_service_of(root, &entry)
    {
        entry.sub_service = true;
    }
    if let ApproveScope::Contexts(cs) = &approve_named {
        require_contexts_exist(contexts_ks, cs).await?;
    }
    // The entry that wrote it (VTI-ACL-074), so its dependants can be found
    // when it departs. The local CLI principal has no stored entry: an offline
    // writer writes an entry with no writer.
    let entry = if me_bytes.is_some() {
        entry.written_by(&me)
    } else {
        entry
    };

    // One conditional write: the subject still has no entry, and the caller's
    // row is still the one its authority was checked against above. A plain
    // write let a create land after the caller was demoted or revoked, bounded
    // by authority it no longer held, and let two creates of one DID both pass
    // the absence check (VTI-B173).
    match audit_revoked_refusal(
        audit,
        "acl.create",
        &auth.did,
        did,
        channel,
        vti_common::acl::create_acl_entry_if_absent(
            acl_ks,
            &entry,
            me_bytes.map(|b| (auth.did.as_str(), b)),
        )
        .await,
    )
    .await?
    {
        Ok(()) => {}
        Err(vti_common::acl::CreateRefused::Exists) => {
            return Err(AppError::Conflict(format!(
                "ACL entry already exists for DID: {did}"
            )));
        }
        Err(vti_common::acl::CreateRefused::GranterChanged) => {
            return Err(AppError::Conflict(
                "your own ACL entry changed while this grant was prepared; re-check your \
                 authority and retry"
                    .into(),
            ));
        }
    }

    info!(channel, caller = %auth.did, did = %entry.did, role = %entry.role, "ACL entry created");
    audit!(
        "acl.create",
        actor = &auth.did,
        resource = did,
        outcome = "success"
    );
    audit::record_best_effort(
        audit,
        "acl.create",
        &auth.did,
        Some(did),
        "success",
        Some(channel),
        None,
    )
    .await;
    audit_context_secrets_release_change(acl_ks, audit, auth, None, Some(&entry), channel).await;
    super::acl_service::audit_service_change(audit, auth, None, Some(&entry), channel).await;
    Ok(to_result_body(&entry))
}

// The stored-shape reads the 0.1 adapters used, kept for the tests below that
// exercise authorization through them. `acl_v0_3::{show, list}` serve the wire.
/// Read one entry in the maintainer's **stored** shape.
///
/// Deliberately not `pub`: [`CreateAclResultBody`] is the internal view, and a
/// transport handler that returns it emits the pre-fold flat JSON while every
/// other surface — and the SDK client — speaks canonical `{ entry }`. That is
/// exactly how `acl-management/1.0/get-acl` came to answer a shape no client
/// could parse (#884). Transports go through [`show_by_subject`].
#[cfg(test)]
async fn get_acl(
    acl_ks: &KeyspaceHandle,
    auth: &AuthClaims,
    did: &str,
    channel: &str,
) -> Result<CreateAclResultBody, AppError> {
    auth.require_manage()?;

    let entry = get_acl_entry(acl_ks, did)
        .await?
        .ok_or_else(|| AppError::NotFound(format!("ACL entry not found for DID: {did}")))?;
    // Read path: an entry that can *confer* into a context the caller
    // administers is authority in that context, so its admin can audit it.
    if !is_acl_entry_auditable(auth, &entry) {
        return Err(AppError::NotFound(format!(
            "ACL entry not found for DID: {did}"
        )));
    }
    info!(channel, did = %did, "ACL entry retrieved");
    Ok(to_result_body(&entry))
}

/// List the ACL entries the caller may audit, optionally filtered to one
/// context.
///
/// `direction` says which way `context_filter` reads along the hierarchy;
/// it is inert without a context, and supplying one there is an error rather
/// than a silent no-op — a caller that asked for a subtree sweep and got the
/// unfiltered ACL back would believe it had swept.
///
/// Stored shape, so not `pub` — see [`get_acl`]. Transports go through
/// [`list_entries`].
#[cfg(test)]
async fn list_acl(
    acl_ks: &KeyspaceHandle,
    auth: &AuthClaims,
    context_filter: Option<&str>,
    direction: crate::acl::ContextDirection,
    channel: &str,
) -> Result<Vec<CreateAclResultBody>, AppError> {
    auth.require_manage()?;

    if context_filter.is_none() && direction != crate::acl::ContextDirection::default() {
        return Err(AppError::Validation(format!(
            "`direction={direction}` filters a context and there is no context to filter — \
             pass a context as well, or drop the direction to list every visible entry"
        )));
    }

    let all_entries = crate::acl::list_acl_entries(acl_ks).await?;
    let entries: Vec<CreateAclResultBody> = all_entries
        .iter()
        .filter(|e| is_acl_entry_auditable(auth, e))
        // Shared with the offline `vta acl list` so the two surfaces cannot
        // answer the same question differently. The previous `contains()`
        // omitted super-admin entries, which do hold every context — an
        // operator auditing "who can reach context X" never saw them — and
        // missed entries scoped to an ancestor of X.
        //
        // The direction is what makes the question answerable at all: the
        // ancestor-or-self reading cannot express "what is granted beneath
        // this context", and a sweep asking that with this filter got back the
        // entries it was *not* revoking (#822).
        .filter(|e| match context_filter {
            Some(ctx) => crate::acl::acl_entry_matches_context(e, ctx, direction),
            None => true,
        })
        .map(to_result_body)
        .collect();
    info!(
        channel,
        caller = %auth.did,
        context = context_filter.unwrap_or("-"),
        direction = %direction,
        count = entries.len(),
        "ACL listed"
    );
    Ok(entries)
}

/// A test's hook into the window between an ACL read-modify-write's read and
/// its conditional write, where another writer's change lands in a race.
#[cfg(test)]
pub(crate) mod write_hook {
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::Arc;

    pub(crate) type Hook = Arc<dyn Fn() -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync>;

    tokio::task_local! {
        pub(crate) static BEFORE_WRITE: Hook;
    }

    /// Run the hook this task set, if any.
    pub(crate) async fn run() {
        if let Ok(hook) = BEFORE_WRITE.try_with(Arc::clone) {
            hook().await;
        }
    }
}

/// [`update_acl_as`] as a rewrite judged with no attestation-grant writer
/// (tests).
#[cfg(test)]
async fn update_acl(
    acl_ks: &KeyspaceHandle,
    audit: &vta_audit::SharedAuditSink,
    contexts_ks: &KeyspaceHandle,
    auth: &AuthClaims,
    did: &str,
    params: UpdateAclParams,
    channel: &str,
) -> Result<CreateAclResultBody, AppError> {
    update_acl_as(
        acl_ks,
        audit,
        contexts_ks,
        auth,
        did,
        params,
        None,
        super::attestation_grants::EntryWrite::Rewrite,
        channel,
    )
    .await
}

/// Stored shape, so not `pub`. Transports go through [`update_from_params`]
/// (and `acl_v0_3::update` / `acl_v0_3::revoke` above it). `attestation` and
/// `kind` judge the `sign-attestation` grants the resulting entry carries
/// (VTI-ACL-112).
#[allow(clippy::too_many_arguments)]
async fn update_acl_as(
    acl_ks: &KeyspaceHandle,
    audit: &vta_audit::SharedAuditSink,
    contexts_ks: &KeyspaceHandle,
    auth: &AuthClaims,
    did: &str,
    params: UpdateAclParams,
    attestation: Option<&super::acl_v0_3::AttestationGrantWriter<'_>>,
    kind: super::attestation_grants::EntryWrite,
    channel: &str,
) -> Result<CreateAclResultBody, AppError> {
    // Modifying an ACL entry can downgrade an existing admin's role or
    // shrink their `allowed_contexts`. That's a privilege-tamper surface
    // — narrow it to Admin callers (creation still accepts Initiator via
    // `require_manage` so operators can grant Reader/Application access).
    // A service owner may modify entries whose reach lies wholly within its
    // own (VTI-CTX-041 item 2) — never holding the administrator role itself
    // (VTI-CTX-039 item 2), so it is the one non-administrator let through.
    let service_root = match auth.require_admin() {
        Ok(()) => None,
        Err(refused) => match super::acl_service::service_root_for(acl_ks, auth).await? {
            Some(root) => Some(root),
            None => return Err(refused),
        },
    };
    refuse_self_modification(auth, did, "update")?;

    // The patch is applied to the entry as read and written only while the row
    // is still those bytes. When another writer (a device heartbeat, another
    // administrator) lands in between, the entry is read again and the whole
    // patch — its checks included — is judged and applied again on the fresh
    // row. A plain store wrote the patched entry back over whatever had landed,
    // and a stale writer could equally put back what this update narrowed.
    // The write is bound to the caller's own row as well (as a create is, by
    // `GranterChanged`): a caller demoted or revoked after its authority was
    // checked writes nothing. In-process writers of this entry take turns.
    let _lock = vti_common::acl::lock_acl_entry(did).await;
    let mut retry = vti_common::acl::AclWriteRetry::privilege_reducing();
    let (entry, purposes_narrowed, landed_over, vouched) = loop {
        let params = params.clone();
        let Some((mut entry, expected)) =
            vti_common::acl::get_acl_entry_with_bytes(acl_ks, did).await?
        else {
            return Err(super::acl_move::not_found(acl_ks, auth, did).await);
        };

        if !is_acl_entry_visible(auth, &entry) {
            return Err(not_manageable(auth, &entry, did, "update"));
        }
        if !caller_covers_entry(auth, &entry) {
            return Err(not_covered(did, "update"));
        }
        if let Some(root) = service_root.as_deref()
            && !super::acl_service::within_reach(root, &entry)
        {
            return Err(not_covered(did, "update"));
        }
        let (me, me_bytes) = caller_entry_with_bytes(acl_ks, auth).await?;
        refuse_unclaimed_writer(auth, &me, did)?;
        let before = entry.clone();

        if let Some(ref role) = params.role {
            validate_role_assignment(auth, role)?;
            if service_root.is_some() {
                super::acl_service::validate_role_in_service(role)?;
            }
            entry.role = role.clone();
        }
        if let Some(label) = params.label {
            // Empty clears (`acl/update/0.3` `label: null`).
            entry.label = (!label.is_empty()).then_some(label);
        }
        if let Some(capabilities) = params.capabilities {
            // Checked against the *post-patch* role, so narrowing and a role change
            // in one request are judged against the role the entry ends up with —
            // not the one it happened to start from.
            let beyond = capabilities_beyond_role(&entry.role, &capabilities);
            if !beyond.is_empty() {
                // Refused rather than intersected. Silently dropping what the role
                // cannot carry would store a narrower grant than the operator asked
                // for and report success, and they would only find out by reading
                // the entry back.
                return Err(AppError::Validation(format!(
                    "role {} does not carry {beyond:?}; an entry's capabilities can only \
                 narrow what its role allows, never widen it",
                    entry.role
                )));
            }
            // Same gate as the create path, and needed independently: an update is
            // the other way an entry could acquire holder authority. A service
            // owner's delegation is judged whole below (VTI-CTX-042).
            if service_root.is_none() {
                validate_additive_capability_grant(auth, &capabilities)?;
            }
            entry.capabilities = capabilities;
        }
        let grants_stated = params.attestation_grants.is_some();
        if let Some(grants) = params.attestation_grants {
            // Judged against the row as read in this attempt, not the read the
            // grants were prepared from: a retry after a concurrent removal
            // states the grant anew, with this party as its writer, rather than
            // putting back the removed one (VTI-ACL-112).
            entry.attestation_grants =
                super::attestation_grants::reconcile_stated_grants(grants, &before, &me, auth);
        }
        // Against the post-patch role: a `sign-attestation` grant is held by an
        // `initiator` or `application` entry alone (Appendix C.2, VTI-ACL-031,
        // VTI-ACL-111), so a role change that would leave one on any other role
        // is refused rather than leaving an inert grant on the row; one that
        // removes the grants in the same write passes.
        super::attestation_grants::require_grants_admitted(&entry.role, &entry.attestation_grants)?;
        if let Some(approver) = params.step_up_approver {
            // Empty clears (`acl/update/0.3` `stepUp.approver: null`).
            entry.step_up_approver = (!approver.is_empty()).then_some(approver);
        }
        if let Some(require) = params.step_up_require {
            // Empty or `none` clears the requirement; `self` sets it;
            // `delegated`/`delegated-any` and anything else are refused.
            entry.step_up_require = parse_step_up_require(Some(&require))?;
        }
        if let Some(allowed_contexts) = params.allowed_contexts {
            // Validate the *symmetric difference* of (old, new), not just
            // the new set. A ctx-A-admin updating an entry whose existing
            // `allowed_contexts` is `[ctx-A, ctx-B]` would otherwise be
            // allowed to PATCH it down to `[ctx-A]` — silently evicting
            // the target from ctx-B, which the caller has no admin over.
            // Validating only the new set treats removal as a free
            // operation; symmetric difference forces every context being
            // added *or* removed to be in caller scope. Super admins
            // short-circuit inside `validate_acl_modification`, so they
            // remain unaffected.
            let changes = symmetric_difference_contexts(&entry.allowed_contexts, &allowed_contexts);
            if !changes.is_empty() {
                // Validate the *changes* against caller scope. The
                // empty-target carve-out in `validate_acl_modification`
                // (which forbids non-super-admins from creating
                // unrestricted entries) doesn't apply here — we're
                // validating a delta, not a final shape — so call
                // `require_context` directly per changed context.
                if !auth.is_super_admin() {
                    for ctx in &changes {
                        auth.require_context(ctx)?;
                    }
                }
            }
            // Also keep the full-shape check so the *resulting* entry is one
            // the caller could have created directly: `entry.role` is the
            // post-patch role, so an admin+empty result stays super-admin-only
            // while a non-admin+empty (acts-nowhere) result is allowed — the same
            // rule as create.
            validate_acl_modification(auth, &entry.role, &allowed_contexts)?;
            // Validate only the *added* contexts. Removals are fine
            // (they only narrow scope); pre-existing contexts were
            // already validated at their original insertion point and
            // re-checking them would cause spurious failures if the
            // contexts keyspace evolved underneath in some other path.
            let old_set: std::collections::HashSet<&str> =
                entry.allowed_contexts.iter().map(String::as_str).collect();
            let added: Vec<String> = allowed_contexts
                .iter()
                .filter(|c| !old_set.contains(c.as_str()))
                .cloned()
                .collect();
            require_contexts_exist(contexts_ks, &added).await?;
            entry.allowed_contexts = allowed_contexts;
        }

        if let Some(replacement) = params.allowed_keys {
            // Replacement, not merge, per `acl/update/0.1`: the stored filter
            // becomes exactly this value. `Some(None)` clears it (privilege
            // increase — admin-gated like everything on this path); `Some(∅)`
            // is "no keys at all", never a wildcard. A narrowing replacement is
            // a privilege reduction, and it binds without any session revocation
            // because `sign_payload` gate 4 reads this row live on every sign
            // request — the narrowed set applies to the subject's next call even
            // while its access token stays valid.
            validate_allowed_keys(replacement.as_ref())?;
            entry.allowed_keys = replacement;
        }

        if let Some(replacement) = params.presentation_rooms {
            // Replacement, as for the key filter. `Some(None)` clears it (every room
            // again); `Some(∅)` is no room at all, never a wildcard.
            validate_room_until(replacement.as_ref(), &params.presentation_room_until)?;
            entry.presentation_rooms = replacement;
            entry.presentation_room_until = params.presentation_room_until;
        }

        if let Some(cap) = params.presentation_lifetime_secs {
            validate_presentation_lifetime(cap)?;
            entry.presentation_lifetime_secs = cap;
        }

        if let Some(scope) = params.approve_scope {
            // The same grant check `create` applies, unchanged: `All` stays
            // super-admin-only and a scoped grant still requires the caller to hold
            // each context. Nothing about reaching this by update rather than by
            // create relaxes who may confer what.
            validate_approve_scope_grant(auth, &scope)?;
            // Contexts named in an approve scope must exist, as on create — a scope
            // naming a context that was never provisioned confers nothing and reads
            // as though it does.
            if let ApproveScope::Contexts(ref cs) = scope {
                require_contexts_exist(contexts_ks, cs).await?;
            }
            entry.approve_scope = scope;
        }

        if let Some(expires_at) = params.expires_at {
            entry.expires_at = Some(expires_at);
        } else if params.clear_expiry {
            entry.expires_at = None;
        }

        // A purposes replacement is bounded by the caller's own (VTI-ACL-107); an
        // amendment that leaves them alone is not judged on them. A narrowing is
        // a privilege reduction, recorded as one below.
        let mut purposes_narrowed = None;
        if let Some(purposes) = params.purposes {
            purposes
                .validate()
                .map_err(|e| AppError::Validation(e.to_string()))?;
            validate_purposes_within_caller(&me, &purposes)?;
            if purposes.is_within(&entry.purposes) && purposes != entry.purposes {
                purposes_narrowed = Some(format!(
                    "purposes narrowed from {} to {purposes}",
                    entry.purposes
                ));
            }
            entry.purposes = purposes;
        }

        // The patched entry, judged whole: one the caller could have created
        // directly, holding nothing the caller does not (VTI-ACL-053). Clearing a
        // capability narrowing or a key filter, or extending an expiry, is a grant
        // like any other. Role and act scope are re-judged on the result too: a
        // role change alone (no `allowed_contexts` in the patch) can still turn an
        // entry's contexts from "nowhere" into "everywhere".
        validate_role_assignment(auth, &entry.role)?;
        validate_acl_modification(auth, &entry.role, &entry.allowed_contexts)?;
        validate_within_caller(auth, &me, &entry)?;
        if let Some(root) = service_root.as_deref() {
            super::acl_service::validate_role_in_service(&entry.role)?;
            if !super::acl_service::within_reach(root, &entry) {
                return Err(not_covered(did, "update"));
            }
            super::acl_service::validate_additive_in_service(&me, root, &entry)?;
            if super::acl_service::is_sub_service_of(root, &entry) {
                entry.sub_service = true;
            }
        }
        // A change to an entry holding an entry-bound capability that alters
        // what the grant was decided over is a new grant (VTI-CTX-031 item 2,
        // VTI-CTX-039 item 3).
        require_entry_bound_change_authority(auth, service_root.as_deref(), &me, &before, &entry)?;
        // Whoever writes the grantee's entry must hold sign-attestation for
        // every grant it goes on carrying (VTI-ACL-053, VTI-ACL-112).
        super::attestation_grants::require_rewriter_holds_every_grant(
            attestation,
            acl_ks,
            auth,
            &me,
            &before,
            &entry,
            kind,
            grants_stated,
        )
        .await?;
        // An entry renewed after it expired is a new grant of authority, not
        // the expired one revived: it takes a new entry id, so grants the
        // expired entry wrote are never honoured again (VTI-ACL-112).
        if before.is_expired(now_epoch()) {
            // It departed at its expiry (VTI-ACL-074): what it wrote is to be
            // suspended with it, not left standing behind a renewed entry that
            // never wrote it. The sweep performs that departure; a renewal
            // that lands first would orphan them, so it waits for the sweep.
            let dependants = vti_common::acl::acl_dependants_of(acl_ks, &before).await?;
            if !dependants.is_empty() {
                return Err(AppError::Conflict(format!(
                    "{did}'s entry lapsed at its expiry and stands behind {} dependant(s); its \
                     departure (which suspends them, VTI-ACL-075) is pending. Grant it anew \
                     once the ACL sweep has removed it, then re-establish what it wrote with \
                     acl/suspended/re-establish",
                    dependants.len()
                )));
            }
            entry.entry_id = Some(vti_common::acl::new_entry_id());
        }

        // The caller states all this entry may do, and changes none of it: it
        // vouches for the entry, where its own stored entry holds the rights.
        let mut vouched = false;
        if params.states_all
            && let Some(by_entry) = me.entry_id.clone()
        {
            let authority = digest_of(&entry)?;
            if authority == digest_of(&before)?
                && could_write(&me, &entry, now_epoch())
                && super::key_authority::may_vouch(&me)
            {
                entry.vouched = Some(vti_common::acl::Vouched {
                    by_entry,
                    authority,
                    at: now_epoch(),
                });
                vouched = true;
            }
        }

        // What the approval rules were asked about is still what this does.
        crate::trust_tasks::same_act::require_still(
            crate::auth::standing::noted(),
            &before,
            &entry,
        )?;

        // An update is a policy change, so it moves the version (and the
        // entry's `etag`) as the other policy writers do.
        entry.version = entry.version.saturating_add(1);
        let bound = me_bytes.map(|bytes| (auth.did.as_str(), bytes));
        #[cfg(test)]
        write_hook::run().await;
        if audit_revoked_refusal(
            audit,
            "acl.update",
            &auth.did,
            did,
            channel,
            vti_common::acl::replace_acl_entry_if_unchanged(acl_ks, expected, &entry, bound).await,
        )
        .await?
        {
            break (entry, purposes_narrowed, before, vouched);
        }
        if !retry.another() {
            return Err(retry.exhausted(did));
        }
    };

    // A grant the landed write keeps that is not honoured is reported here,
    // once, against the row the write replaced: never by an attempt that lost
    // a race, nor by a write that was refused (VTI-ACL-112). Best effort.
    super::attestation_grants::warn_kept_dead_grants(
        attestation,
        acl_ks,
        auth,
        &landed_over,
        &entry,
        kind,
        params.attestation_grants.is_some(),
    )
    .await;

    info!(channel, did = %did, "ACL entry updated");
    audit!(
        "acl.update",
        actor = &auth.did,
        resource = did,
        outcome = "success"
    );
    // A narrowing of purposes is a privilege reduction, distinguishable in the
    // trail from a cosmetic amendment (`acl/update/0.3` item 8).
    let detail = match (&purposes_narrowed, params.reason.as_deref()) {
        (Some(n), Some(r)) => Some(format!("{r}; {n}")),
        (Some(n), None) => Some(n.clone()),
        (None, r) => r.map(str::to_string),
    };
    audit::record_with_detail_best_effort(
        audit,
        "acl.update",
        &auth.did,
        Some(did),
        "success",
        Some(channel),
        None,
        detail.as_deref(),
    )
    .await;
    if vouched {
        info!(channel, did = %did, by = %auth.did, "ACL entry vouched for");
        audit::record_with_detail_best_effort(
            audit,
            "acl.vouch",
            &auth.did,
            Some(did),
            "success",
            Some(channel),
            None,
            params.reason.as_deref(),
        )
        .await;
    }
    audit_context_secrets_release_change(
        acl_ks,
        audit,
        auth,
        Some(&landed_over),
        Some(&entry),
        channel,
    )
    .await;
    super::acl_service::audit_service_change(
        audit,
        auth,
        Some(&landed_over),
        Some(&entry),
        channel,
    )
    .await;
    if vti_common::acl::holds_service_owner(&landed_over)
        && !vti_common::acl::holds_service_owner(&entry)
    {
        super::acl_service::depart_sub_services(acl_ks, did, &auth.did).await?;
    }
    Ok(to_result_body(&entry))
}

/// Refuse a change to an entry that holds `context-secrets-release` before and
/// after it, unless made under unrestricted act authority, where the change
/// alters the entry's act scope (another single context included), extends or
/// removes its expiry, changes or removes its `stepUp` (mode or approver), widens its key
/// narrowing or changes its role (VTI-CTX-031 item 2): the person who granted it decided over one
/// context, one expiry and one step-up requirement. A change removing the
/// capability in the same write is not refused here. Consent, where a rule
/// requires it, is the policy gate's, as for the grant (VTI-CTX-032).
pub(crate) fn require_context_secrets_release_change_authority(
    auth: &AuthClaims,
    before: &AclEntry,
    after: &AclEntry,
) -> Result<(), AppError> {
    let holds = vti_common::acl::holds_entry_bound_capability;
    if !holds(before) || !holds(after) || auth.is_super_admin() {
        return Ok(());
    }
    let mut changed: Vec<&str> = Vec::new();
    if before.allowed_contexts != after.allowed_contexts {
        changed.push("act scope");
    }
    match (before.expires_at, after.expires_at) {
        (Some(_), None) => changed.push("expiry removed"),
        (Some(a), Some(b)) if b > a => changed.push("expiry extended"),
        (None, Some(_)) | (None, None) | (Some(_), Some(_)) => {}
    }
    // Any change to `stepUp` — its mode or its approver — may remove or weaken
    // it, so every one is held to the grant's authority.
    if before.step_up_require != after.step_up_require
        || before.step_up_approver != after.step_up_approver
    {
        changed.push("stepUp");
    }
    let widened = match (&before.allowed_keys, &after.allowed_keys) {
        (Some(_), None) => true,
        (Some(b), Some(a)) => !a.is_subset(b),
        (None, _) => false,
    };
    if widened {
        changed.push("key narrowing widened");
    }
    if before.role != after.role {
        changed.push("role");
    }
    if before.did != after.did {
        changed.push("subject");
    }
    if changed.is_empty() {
        return Ok(());
    }
    Err(AppError::Forbidden(format!(
        "this entry holds an entry-bound capability (context-secrets-release, \
         context-messaging-release or service-owner), and a change to its {} is a new grant of \
         it, which needs the grant's authority (VTI-CTX-031 item 2, VTI-CTX-039 item 3, \
         VTI-CTX-044): unrestricted act authority, or the service owner that delegated it \
         (VTI-CTX-042); remove the capability in the same change, or have one of them make it",
        changed.join(", ")
    )))
}

/// [`require_context_secrets_release_change_authority`], where a service
/// owner (`service_root`, the caller's standing service root) changing a
/// sub-service it may write holds the grant's authority itself: it could
/// grant every additive capability the entry ends up with (VTI-CTX-042).
fn require_entry_bound_change_authority(
    auth: &AuthClaims,
    service_root: Option<&str>,
    me: &AclEntry,
    before: &AclEntry,
    after: &AclEntry,
) -> Result<(), AppError> {
    if let Some(root) = service_root
        && super::acl_service::is_sub_service_of(root, after)
        && super::acl_service::validate_additive_in_service(me, root, after).is_ok()
    {
        return Ok(());
    }
    require_context_secrets_release_change_authority(auth, before, after)
}

/// Audit a grant or removal of `context-secrets-release` by `granter` between
/// `before` and `after`, naming the entry, the context and the granter
/// (VTI-CTX-032). Nothing is written when neither side holds it, or both do.
/// Best effort: the write it reports has already landed.
pub(crate) async fn audit_context_secrets_release_change(
    acl_ks: &KeyspaceHandle,
    audit: &vta_audit::SharedAuditSink,
    granter: &AuthClaims,
    before: Option<&AclEntry>,
    after: Option<&AclEntry>,
    channel: &str,
) {
    let holds = |e: Option<&AclEntry>| e.is_some_and(vti_common::acl::holds_release_capability);
    let (action, entry) = match (holds(before), holds(after)) {
        (false, true) => ("acl.context_secrets_release.granted", after),
        // A removal is recorded by the entry write itself, whatever the path
        // (`vti_common::acl::CapabilityRemoval`); audit it now rather than at
        // the next sweep.
        (true, false) => {
            let removed_from = before.and_then(|e| e.entry_id.as_deref());
            let _ = crate::operations::context_secrets_release::audit_capability_removals(
                acl_ks,
                audit,
                removed_from.map(|entry| (entry, granter.did.as_str())),
            )
            .await;
            return;
        }
        _ => return,
    };
    let Some(entry) = entry else { return };
    let context = entry.allowed_contexts.first().map(String::as_str);
    // Which release capabilities the entry holds (VTI-CTX-044 shares this
    // record with VTI-CTX-030): the action names the grant, the detail which.
    let held: Vec<String> = entry
        .capabilities
        .iter()
        .filter(|c| vti_common::acl::RELEASE_CAPABILITIES.contains(c))
        .filter_map(|c| serde_json::to_value(c).ok()?.as_str().map(str::to_string))
        .collect();
    let detail = format!(
        "entry={}; subject={}; context={}; granter={}; capabilities={}",
        entry.entry_id.as_deref().unwrap_or("-"),
        entry.did,
        context.unwrap_or("-"),
        granter.did,
        held.join(",")
    );
    info!(channel, %detail, "{action} (VTI-CTX-032, VTI-CTX-044)");
    audit::record_with_detail_best_effort(
        audit,
        action,
        &granter.did,
        Some(&entry.did),
        "success",
        Some(channel),
        context,
        Some(&detail),
    )
    .await;
}

/// [`change_role_as`] with no attestation-grant writer (tests).
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
async fn change_role(
    acl_ks: &KeyspaceHandle,
    audit: &vta_audit::SharedAuditSink,
    auth: &AuthClaims,
    subject: &str,
    from_role: &str,
    to_role: &str,
    reason: Option<&str>,
    channel: &str,
) -> Result<CreateAclResultBody, AppError> {
    change_role_as(
        acl_ks, audit, auth, subject, from_role, to_role, reason, None, channel,
    )
    .await
}

/// `acl/change-role/0.1` — transition a subject's role, compare-and-swapped
/// against the role the caller believes they hold.
///
/// Split out of [`update_acl`] because role is the one ACL attribute where a
/// lost update is a privilege change. Two admins acting on the same stale read
/// — one demoting to `reader`, one promoting to `admin` — would both succeed
/// under a blind write, and whichever landed second would silently win. The
/// demotion would vanish with no error anywhere. Declaring `from_role` turns
/// that race into a refusal.
///
/// Two guards run *after* the compare-and-swap, and both matter:
///
/// - [`validate_role_assignment`] — may this caller hand out the target role
///   at all (only an admin may confer admin).
/// - [`validate_acl_modification`] — is the *resulting* entry one the caller
///   could have created directly. This is what stops promotion being an
///   escalation route: an entry with an empty `allowed_contexts` is authorized
///   *nowhere* while its role is non-admin, but flipping that same entry to
///   `admin` makes it **unrestricted** — a super-admin. Only a caller who is
///   already unrestricted may do that.
///
/// Stored shape, so not `pub` — see [`get_acl`]. Transports go through
/// [`change_role_by_subject`].
#[allow(clippy::too_many_arguments)]
async fn change_role_as(
    acl_ks: &KeyspaceHandle,
    audit: &vta_audit::SharedAuditSink,
    auth: &AuthClaims,
    subject: &str,
    from_role: &str,
    to_role: &str,
    reason: Option<&str>,
    attestation: Option<&super::acl_v0_3::AttestationGrantWriter<'_>>,
    channel: &str,
) -> Result<CreateAclResultBody, AppError> {
    auth.require_admin()?;
    refuse_self_modification(auth, subject, "change the role of")?;

    let _lock = vti_common::acl::lock_acl_entry(subject).await;
    let mut retry = vti_common::acl::AclWriteRetry::privilege_reducing();
    let entry = loop {
        let Some((mut entry, expected)) =
            vti_common::acl::get_acl_entry_with_bytes(acl_ks, subject).await?
        else {
            return Err(super::acl_move::not_found(acl_ks, auth, subject).await);
        };

        if !is_acl_entry_visible(auth, &entry) {
            return Err(not_manageable(auth, &entry, subject, "change-role"));
        }
        if !caller_covers_entry(auth, &entry) {
            return Err(not_covered(subject, "change-role"));
        }

        // `Role::parse` owns the vocabulary, but maps an unknown value to
        // `Internal` — a 500 for what is a caller mistake. Re-map it: an
        // unrecognized role is a bad request, which is also what canonical's
        // `role_not_recognized` describes.
        let parse = |raw: &str| -> Result<Role, AppError> {
            Role::parse(raw).map_err(|_| {
                AppError::Validation(format!(
                    "role not recognized: {raw}; expected one of admin, initiator, \
                 application, reader, monitor"
                ))
            })
        };
        let from = parse(from_role)?;
        let to = parse(to_role)?;

        // The compare-and-swap. Report what was actually found — an operator
        // racing another admin needs to see the role they lost to, not just
        // that they lost.
        if entry.role != from {
            return Err(AppError::Conflict(format!(
                "role of {subject} is {}, not {from} — the change was based on stale state. \
             Re-read the entry and retry with the current role",
                entry.role,
            )));
        }

        validate_role_assignment(auth, &to)?;
        validate_acl_modification(auth, &to, &entry.allowed_contexts)?;
        // A DID-qualified `sign-attestation` grant is an `initiator` or
        // `application` entry's alone (Appendix C.2, VTI-ACL-111): a move
        // between the two keeps it, and a move to `reader`, `monitor` or
        // `admin` with one held is refused, never left on the row.
        super::attestation_grants::require_grants_admitted(&to, &entry.attestation_grants)
            .map_err(|_| {
                AppError::Validation(format!(
                    "{subject} holds sign-attestation grants qualified by identity DIDs, which \
                     only an initiator or application entry may hold (Appendix C.2, \
                     VTI-ACL-111); remove them with acl/update/0.3 before changing its role to \
                     {to}"
                ))
            })?;

        let before = entry.clone();
        entry.role = to.clone();
        entry.version = entry.version.saturating_add(1);
        // A promotion raises the entry's capability ceiling with its role, so the
        // result is bounded by the caller's own, as a grant is (VTI-ACL-053).
        let (me, me_bytes) = caller_entry_with_bytes(acl_ks, auth).await?;
        refuse_unclaimed_writer(auth, &me, subject)?;
        validate_within_caller(auth, &me, &entry)?;
        // VTI-CTX-031 item 2: a role change of an entry holding
        // `context-secrets-release` is a new grant of it.
        require_context_secrets_release_change_authority(auth, &before, &entry)?;
        // A change of the grantee's role is a write of its entry by another
        // party, held to every grant the entry keeps (VTI-ACL-112).
        super::attestation_grants::require_rewriter_holds_every_grant(
            attestation,
            acl_ks,
            auth,
            &me,
            &before,
            &entry,
            super::attestation_grants::EntryWrite::Rewrite,
            false,
        )
        .await?;

        // Conditional on the row still being the bytes the role was checked
        // against: the role check above is read-then-compare, so on its own it
        // leaves a window for another writer to land between the two. A version
        // guard did not close it, since not every writer moves the version. On a
        // lost race the entry is read again and every check above runs again on
        // it, the role compare-and-swap included. Bound to the caller's own row
        // too, so a caller demoted meanwhile changes nothing.
        let bound = me_bytes.map(|bytes| (auth.did.as_str(), bytes));
        #[cfg(test)]
        write_hook::run().await;
        if vti_common::acl::replace_acl_entry_if_unchanged(acl_ks, expected, &entry, bound).await? {
            break entry;
        }
        if !retry.another() {
            return Err(retry.exhausted(subject));
        }
    };

    info!(channel, did = %subject, from = %from_role, to = %to_role, "ACL role changed");
    audit!(
        "acl.change_role",
        actor = &auth.did,
        resource = subject,
        outcome = "success"
    );
    audit::record_with_detail_best_effort(
        audit,
        "acl.change_role",
        &auth.did,
        Some(subject),
        "success",
        Some(channel),
        None,
        reason,
    )
    .await;
    Ok(to_result_body(&entry))
}

/// Whether `auth` may act on `subject` as a principal: enumerate or terminate
/// its sessions (VTI-SES-043), and anything else that reaches another
/// subject's account rather than a resource.
///
/// The rule is the one [`delete_acl`] applies to the subject's entry: a caller
/// who could remove the subject's access may also end its sessions, and no one
/// else may (VTI-ACL-050). Concretely, the subject is the caller itself, or the
/// caller is a super-admin, or the caller holds a managing role *and* can see
/// the subject's entry *and* is at least as privileged. A subject with no entry
/// belongs to no context, so only a super-admin reaches it.
///
/// A super-admin's entry names no context and so is never visible to a scoped
/// caller: a context admin cannot end a super-admin's sessions. Role alone
/// (`Role::Admin`) was the previous rule, and it let any context's admin end
/// every session on the VTA, super-admins' included.
pub async fn may_manage_subject(
    acl_ks: &KeyspaceHandle,
    auth: &AuthClaims,
    subject: &str,
) -> Result<bool, AppError> {
    if auth.did == subject {
        return Ok(true);
    }
    // An unclaimed bootstrap entry ends no other subject's sessions
    // (VTI-ACL-053), super-admin or not.
    refuse_if_unclaimed_for_others(acl_ks, auth, [subject]).await?;
    if auth.is_super_admin() {
        return Ok(true);
    }
    if auth.require_manage().is_err() {
        return Ok(false);
    }
    let Some(entry) = get_acl_entry(acl_ks, subject).await? else {
        return Ok(false);
    };
    Ok(is_acl_entry_visible(auth, &entry) && validate_role_assignment(auth, &entry.role).is_ok())
}

/// Remove `did`'s entry by the revoke operation, refusing it when the entry
/// has dependants and the request (an `acl/revoke` before 0.4, the REST
/// delete) cannot state their disposition (VTI-ACL-076). See [`revoke_entry`].
pub async fn delete_acl(
    acl_ks: &KeyspaceHandle,
    audit: &vta_audit::SharedAuditSink,
    auth: &AuthClaims,
    did: &str,
    channel: &str,
) -> Result<(), AppError> {
    revoke_entry(
        acl_ks,
        audit,
        auth,
        did,
        RevokeRequest::default(),
        None,
        channel,
    )
    .await
    .map(|_| ())
    .map_err(RevokeError::into_app_error)
}

/// What becomes of a revoked entry's dependants (VTI-ACL-076).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum Disposition {
    /// The request states none: refused when the entry has dependants.
    #[default]
    Unstated,
    /// Suspend every dependant.
    Suspend,
    /// Transfer to the entry of this subject every dependant it could write,
    /// and suspend the rest.
    Adopt(String),
}

/// A revocation's disposition and whether the entry is stated compromised.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RevokeRequest {
    pub disposition: Disposition,
    /// Every dependant is suspended and none transferred (VTI-ACL-076).
    pub compromised: bool,
    /// The revoking party's reason, for the audit row.
    pub reason: Option<String>,
}

/// Why a revocation wrote nothing.
#[derive(Debug)]
#[non_exhaustive]
pub enum RevokeError {
    /// The entry has `count` dependants and the request states no disposition.
    DispositionRequired { count: usize },
    /// The named adopter holds no live, unsuspended administrative entry, is
    /// the revoked subject, or stands on the revoked entry's word itself.
    AdopterNotEntry(String),
    /// Every other refusal.
    App(AppError),
}

impl From<AppError> for RevokeError {
    fn from(e: AppError) -> Self {
        Self::App(e)
    }
}

impl RevokeError {
    /// The refusal as an [`AppError`], for a surface with no code of its own
    /// for the first two.
    pub fn into_app_error(self) -> AppError {
        match self {
            Self::DispositionRequired { count } => AppError::Conflict(format!(
                "dispositionRequired: this entry stands behind {count} dependant(s) — entries or \
                 grants it wrote — and its removal must say what becomes of them (VTI-ACL-076). \
                 Revoke it with acl/revoke/0.4 naming an adopting administrator or suspension \
                 (pnm: `pnm acl delete <DID> --adopt <ADMIN-DID>` or `--suspend-dependants`)"
            )),
            Self::AdopterNotEntry(why) => AppError::Validation(format!("adopterNotEntry: {why}")),
            Self::App(e) => e,
        }
    }
}

/// Whether `adopter` could itself write `dependant` at `now` (VTI-ACL-075
/// item 1, VTI-ACL-077 item 4): the adopter's standing, then exactly the
/// write authority a create of that entry, as it stands, is judged by —
/// [`validate_entry_write`], under the adopter's own stored authority. There
/// is no separate list of conditions: whatever widens who may write an entry
/// widens who may adopt one.
///
/// So a dependant holding an additive capability (`context-secrets-release`,
/// `context-create`, `persona-holder`) needs an adopter with unrestricted act
/// authority, which alone may grant one (VTI-ACL-033); any other adopter is
/// ineligible, and the dependant is suspended with the capability (and its
/// holder-of-record rows) kept, since a transfer changes nothing else about
/// it.
///
/// A service owner adopts as it writes (VTI-ACL-075 item 1 as amended by spec
/// #230): only a dependant whose reach lies wholly within its own, under
/// VTI-CTX-041 and VTI-CTX-042; a sub-service only where it stays one, a
/// context strictly beneath the adopter's root. Its standing as a service
/// owner (its own delegation chain) is the caller's to check, as
/// [`adopter_stands`] does.
pub(crate) fn could_write(adopter: &AclEntry, dependant: &AclEntry, now: u64) -> bool {
    if !adopter_standing(adopter, now) || !holds_adopting_role(adopter) {
        return false;
    }
    if adopter.role == Role::Admin {
        return validate_entry_write(&claims_of(adopter), adopter, dependant, None).is_ok();
    }
    let Some(root) = vti_common::acl::service::single_context(adopter) else {
        return false;
    };
    (!dependant.sub_service || super::acl_service::is_sub_service_of(root, dependant))
        && validate_entry_write(&claims_of(adopter), adopter, dependant, Some(root)).is_ok()
}

/// Whether `auth` could itself write `entry` now, as it stands: the caller's own
/// stored entry, its standing, and [`could_write`]. A grant of
/// `sign-attestation` the entry carries is written only by a party that holds
/// the capability for its identity (VTI-ACL-112); here that is an unrestricted
/// administrator holding it. The local CLI principal, which has no entry,
/// writes any.
pub(crate) async fn caller_could_write(
    acl_ks: &KeyspaceHandle,
    auth: &AuthClaims,
    entry: &AclEntry,
) -> Result<bool, AppError> {
    if auth.is_local_cli_principal() {
        return Ok(true);
    }
    let now = now_epoch();
    let (me, _) = match caller_entry_with_bytes(acl_ks, auth).await {
        Ok(me) => me,
        // No entry, or one that confers nothing now.
        Err(AppError::Forbidden(_)) => return Ok(false),
        Err(e) => return Err(e),
    };
    Ok(could_write(&me, entry, now)
        && (entry.attestation_grants.is_empty()
            || super::attestation_grants::holds_sign_attestation(&me, true, None, now))
        && adopter_stands(acl_ks, &me, now).await?)
}

/// Whether a named adopter stands at `now` beyond its own row: its writer has
/// not departed, and, where it is a sub-service, its service owner stands
/// (VTI-ACL-075, VTI-CTX-042). Fails closed.
async fn adopter_stands(
    acl_ks: &KeyspaceHandle,
    adopter: &AclEntry,
    now: u64,
) -> Result<bool, AppError> {
    Ok(
        !vti_common::acl::writer_departed(acl_ks, adopter, now).await?
            && vti_common::acl::service::delegation_stands(acl_ks, adopter, now).await?,
    )
}

/// Whether `adopter` could take over the creator record `record` at `now`
/// (VTI-ACL-075 item 1, VTI-ACL-077, VTI-CTX-029 item 3): the adopter's
/// standing, the adopting role ([`holds_adopting_role`]), and that it could
/// itself have created the context now — its act scope covers the context's
/// parent, or, for a context with none, is unrestricted (VTI-CTX-020,
/// VTI-CTX-026). Covering the context alone is not enough: creation is an act
/// on the parent, so this is the narrower of the two readings.
pub(crate) fn could_adopt_creator_record(
    adopter: &AclEntry,
    record: &vti_common::acl::CreatorRecord,
    now: u64,
) -> bool {
    let scope = adopter.act_scope();
    adopter_standing(adopter, now)
        && holds_adopting_role(adopter)
        && match vti_common::context_path::parent_path(&record.context) {
            Some(parent) => scope.covers(parent),
            None => matches!(scope, vti_common::acl::ActScope::All),
        }
}

/// VTI-ACL-075 item 1: the adopter is a live, unsuspended entry, recorded by
/// `entryId` so it can be named as the dependant's writer.
fn adopter_standing(adopter: &AclEntry, now: u64) -> bool {
    adopter.confers_authority(now) && adopter.entry_id.is_some()
}

/// VTI-ACL-075 item 1: the adopter "holds an administrative role" — or, for
/// a dependant whose reach lies wholly within a service, is a service owner of
/// that service whose reach covers it (spec #230, VTI-CTX-040, VTI-CTX-041).
/// Kept apart from the write-authority test ([`validate_entry_write`]): it is
/// who may adopt at all; which dependants a service owner covers is
/// [`could_write`]'s question.
pub(crate) fn holds_adopting_role(adopter: &AclEntry) -> bool {
    adopter.role == Role::Admin || vti_common::acl::holds_service_owner(adopter)
}

/// Remove `did`'s entry by an operation other than the revoke operation — a
/// context's deletion, a deleted DID's cascade, a provisioning rollover — as a
/// departure (VTI-ACL-074, VTI-ACL-075): in the one batch that removes it,
/// every entry it wrote is transferred to `adopter` where `adopter` could
/// write it ([`could_write`]) and suspended otherwise, and every grant it wrote
/// is suspended. No revocation record is written. The events reach the audit
/// log by the storage pass (`audit_departure_events`).
///
/// Applies only while the row is still `expected`: `Ok(false)` when it changed,
/// for the caller to re-read and re-decide. An adopter that is not a live,
/// administrative entry standing on a live writer is not used.
pub(crate) async fn remove_entry_departing(
    acl_ks: &KeyspaceHandle,
    did: &str,
    expected: Vec<u8>,
    adopter: Option<&str>,
    actor: &str,
) -> Result<bool, AppError> {
    let now = now_epoch();
    let adopter = match adopter {
        Some(a) if a != did => match vti_common::acl::get_acl_entry_with_bytes(acl_ks, a).await? {
            Some((e, bytes))
                if adopter_standing(&e, now)
                    && holds_adopting_role(&e)
                    && adopter_stands(acl_ks, &e, now).await? =>
            {
                Some((e, bytes))
            }
            _ => None,
        },
        _ => None,
    };
    let departure = vti_common::acl::Departure::removal(did, expected, actor).with_adopter(adopter);
    let outcomes = vti_common::acl::depart_acl_entry_if_unchanged(
        acl_ks,
        departure,
        |a, target| match target {
            vti_common::acl::Target::Entry(e) => could_write(a, e, now),
            vti_common::acl::Target::CreatorRecord(r) => could_adopt_creator_record(a, r, now),
            _ => false,
        },
    )
    .await?;
    if let Some(outcomes) = &outcomes
        && !outcomes.is_empty()
    {
        info!(
            did = %did,
            actor,
            dependants = outcomes.len(),
            "ACL entry removed; its dependants transferred or suspended (VTI-ACL-075)"
        );
    }
    Ok(outcomes.is_some())
}

/// The claims of `entry` acting under its own stored authority, for the
/// writer checks that take a caller's claims.
pub(crate) fn claims_of(entry: &AclEntry) -> AuthClaims {
    AuthClaims {
        did: entry.did.clone(),
        role: entry.role.clone(),
        allowed_contexts: entry.allowed_contexts.clone(),
        session_id: String::new(),
        access_expires_at: 0,
        issued_at: 0,
        amr: Vec::new(),
        acr: String::new(),
    }
}

/// Whether `adopter` could itself write the grant `grant` on `carrier`
/// (VTI-ACL-112 item 1, VTI-ACL-075 item 1): it may modify `carrier`'s entry
/// and holds `sign-attestation` for the grant's identity, as `holds` answers.
pub(crate) fn could_write_grant(
    adopter: &AclEntry,
    carrier: &AclEntry,
    holds: bool,
    now: u64,
) -> bool {
    let auth = claims_of(adopter);
    holds
        && adopter_standing(adopter, now)
        && holds_adopting_role(adopter)
        && refuse_self_modification(&auth, &carrier.did, "write").is_ok()
        && refuse_unclaimed_writer(&auth, adopter, &carrier.did).is_ok()
        && caller_covers_entry(&auth, carrier)
}

/// Revoke `did`'s entry (VTI-ACL-074 – 076, VTI-ACL-083): remove it, write its
/// revocation record, and transfer or suspend every dependant, in one batch.
///
/// - An entry with dependants is refused unless `req` states a disposition
///   ([`RevokeError::DispositionRequired`]).
/// - A named adopter must hold a live, unsuspended administrative entry other
///   than the revoked one, and must not itself stand on the revoked entry's
///   word ([`RevokeError::AdopterNotEntry`]). Each dependant it could write
///   ([`could_write`]; a grant, [`could_write_grant`] with `grants` answering
///   whether it holds `sign-attestation` for the identity) is transferred to
///   it, the rest suspended (`adopterIneligible`).
/// - `compromised` suspends every dependant and transfers none.
///
/// Returns what was done with each dependant.
pub async fn revoke_entry(
    acl_ks: &KeyspaceHandle,
    audit: &vta_audit::SharedAuditSink,
    auth: &AuthClaims,
    did: &str,
    req: RevokeRequest,
    grants: Option<&super::acl_v0_3::AttestationGrantWriter<'_>>,
    channel: &str,
) -> Result<Vec<vti_common::acl::DependantOutcome>, RevokeError> {
    auth.require_manage()?;

    // VTI-ACL-052. Kept a `Conflict` (the historical status for this refusal)
    // rather than routed through `refuse_self_modification`.
    if auth.did == did {
        return Err(AppError::Conflict("cannot delete your own ACL entry".into()).into());
    }

    // Judged on the entry as read and removed only while it is still those
    // bytes, while the caller's own row is still the one its authority was
    // read from, and while the adopter and every dependant are as read: an
    // entry an administrator widened past this caller's reach meanwhile, or a
    // caller revoked meanwhile, removes nothing. A lost race re-reads and
    // re-judges.
    let _lock = vti_common::acl::lock_acl_entry(did).await;
    let mut retry = vti_common::acl::AclWriteRetry::privilege_reducing();
    let (removed_entry_id, removed_service, outcomes) = loop {
        let Some((entry, expected)) =
            vti_common::acl::get_acl_entry_with_bytes(acl_ks, did).await?
        else {
            return Err(super::acl_move::not_found(acl_ks, auth, did).await.into());
        };
        if !is_acl_entry_visible(auth, &entry) {
            return Err(not_manageable(auth, &entry, did, "delete").into());
        }
        // Deleting an entry withdraws its authority everywhere it holds any, so
        // the caller must hold all of it — overlap is enough to see the row, not
        // to revoke the subject from a context the caller does not administer.
        if !caller_covers_entry(auth, &entry) {
            return Err(not_covered(did, "delete").into());
        }

        // Caller must be at least as privileged as the entry they are
        // deleting; otherwise an Initiator whose `allowed_contexts` overlaps
        // an Admin entry could remove that Admin. Visibility alone is not
        // sufficient.
        validate_role_assignment(auth, &entry.role)?;
        // The caller's own row: a caller revoked, expired or suspended since
        // its session began withdraws nothing (VTI-ACL-001), and the removal is
        // bound to the row as read.
        let (me, caller_bytes) = caller_entry_with_bytes(acl_ks, auth).await?;
        // An unclaimed bootstrap entry removes no other subject (VTI-ACL-053).
        refuse_unclaimed_writer(auth, &me, did)?;
        let bound = caller_bytes.map(|bytes| (auth.did.as_str(), bytes));

        // VTI-ACL-076: the request states the disposition of the dependants.
        let dependants = vti_common::acl::acl_dependants_of(acl_ks, &entry).await?;
        if !dependants.is_empty() && req.disposition == Disposition::Unstated && !req.compromised {
            return Err(RevokeError::DispositionRequired {
                count: dependants.len(),
            });
        }
        let adopter = match &req.disposition {
            Disposition::Adopt(adopter) => {
                let not_entry =
                    |why: &str| RevokeError::AdopterNotEntry(format!("{adopter} {why}"));
                if adopter == did {
                    return Err(not_entry("is the subject being revoked"));
                }
                let Some((a, bytes)) =
                    vti_common::acl::get_acl_entry_with_bytes(acl_ks, adopter).await?
                else {
                    return Err(not_entry("holds no entry at this VTA"));
                };
                if !adopter_standing(&a, now_epoch())
                    || !holds_adopting_role(&a)
                    || !adopter_stands(acl_ks, &a, now_epoch()).await?
                {
                    return Err(not_entry(
                        "holds no live, unsuspended entry with an administrative role or \
                         service-owner",
                    ));
                }
                if dependants
                    .iter()
                    .any(|d| d.subject.as_deref() == Some(adopter.as_str()))
                {
                    return Err(not_entry(
                        "stands on the revoked entry's word itself (it is one of its \
                         dependants), so it cannot answer for the others",
                    ));
                }
                Some((a, bytes))
            }
            Disposition::Unstated | Disposition::Suspend => None,
        };
        // Whether the adopter holds sign-attestation for each grant's identity
        // (VTI-ACL-112 item 1), decided before the batch: the eligibility test
        // the batch asks is synchronous.
        let mut holds = std::collections::BTreeMap::new();
        if let (Some((a, _)), Some(writer)) = (&adopter, grants) {
            let acting = claims_of(a);
            for d in dependants
                .iter()
                .filter(|d| d.kind == vti_common::acl::DependantKind::Grant)
            {
                if let Some(identity) = &d.resource {
                    let h = writer.party_holds(&acting, a, identity).await?;
                    holds.insert(identity.clone(), h);
                }
            }
        }
        let now = now_epoch();
        let departure = vti_common::acl::Departure::revocation(did, expected, &auth.did)
            .with_bound(bound)
            .with_adopter(adopter)
            .compromised(req.compromised);
        #[cfg(test)]
        write_hook::run().await;
        // A revocation (VTI-ACL-083) and a departure (VTI-ACL-074): the entry
        // goes, the subject's revocation record is written or widened, and
        // every dependant is transferred or suspended, in the same batch.
        let applied =
            vti_common::acl::depart_acl_entry_if_unchanged(acl_ks, departure, |a, target| {
                match target {
                    vti_common::acl::Target::Entry(e) => could_write(a, e, now),
                    vti_common::acl::Target::Grant { carrier, grant } => could_write_grant(
                        a,
                        carrier,
                        holds.get(&grant.did).copied().unwrap_or(false),
                        now,
                    ),
                    vti_common::acl::Target::CreatorRecord(r) => {
                        could_adopt_creator_record(a, r, now)
                    }
                    _ => false,
                }
            })
            .await?;
        if let Some(outcomes) = applied {
            let removed_service =
                vti_common::acl::holds_service_owner(&entry).then(|| entry.clone());
            break (entry.entry_id.clone(), removed_service, outcomes);
        }
        if !retry.another() {
            return Err(retry.exhausted(did).into());
        }
    };
    // A removal of `context-secrets-release` the revocation recorded, audited
    // now with its remover (VTI-CTX-032); the storage pass is the backstop.
    let _ = crate::operations::context_secrets_release::audit_capability_removals(
        acl_ks,
        audit,
        removed_entry_id
            .as_deref()
            .map(|entry| (entry, auth.did.as_str())),
    )
    .await;
    // A service owner's removal ends every delegation written under it
    // (VTI-CTX-045 item 2): audited naming the entry and its service root.
    if let Some(owner) = removed_service.as_ref() {
        super::acl_service::audit_service_change(audit, auth, Some(owner), None, channel).await;
    }
    // Every transfer and suspension, into the audit log (VTI-ACL-079); the
    // storage pass is the backstop for any left behind.
    let _ = crate::acl_sweeper::audit_departure_events(acl_ks, audit).await;

    let transferred = outcomes
        .iter()
        .filter(|o| matches!(o.outcome, vti_common::acl::Outcome::Transferred))
        .count();
    let suspended = outcomes.len() - transferred;
    info!(
        channel, caller = %auth.did, did = %did, transferred, suspended,
        compromised = req.compromised,
        "ACL entry revoked; revocation record written; dependants transferred or suspended"
    );
    audit!(
        "acl.delete",
        actor = &auth.did,
        resource = did,
        outcome = "success"
    );
    // VTI-AUD-001: the record's writing is audited with the removal.
    let detail = format!(
        "revoked; revocation record written (VTI-ACL-083); dependants: {transferred} \
         transferred, {suspended} suspended (VTI-ACL-075){}{}{}",
        match &req.disposition {
            Disposition::Adopt(a) => format!("; adopter={a}"),
            Disposition::Suspend => "; disposition=suspend".into(),
            Disposition::Unstated => String::new(),
        },
        if req.compromised { "; compromised" } else { "" },
        req.reason
            .as_deref()
            .map(|r| format!("; reason={r}"))
            .unwrap_or_default(),
    );
    audit::record_with_detail_best_effort(
        audit,
        "acl.delete",
        &auth.did,
        Some(did),
        "success",
        Some(channel),
        None,
        Some(&detail),
    )
    .await;
    Ok(outcomes)
}

/// Atomic self-service key rotation. The authenticated caller (`auth.did` =
/// the "old" DID) presents a VP-JWT proving control of a "new" DID; we verify
/// it, then move the caller's ACL entry (same role + contexts) onto the new
/// DID and delete the old one.
///
/// Self-service by design: no `require_manage()` — the caller only moves their
/// *own* authorization to a new key, copying the entry exactly (VTI-CLT-029),
/// so there's no privilege escalation. The new DID is proven (VP-JWT) rather than
/// asserted, and the audience is bound to this VTA. The move is one atomic
/// compare-and-move, so a failure leaves the old DID valid (never a lockout)
/// and a concurrent change to the entry refuses the rotation.
#[allow(clippy::too_many_arguments)]
pub async fn swap_acl(
    acl_ks: &KeyspaceHandle,
    audit: &vta_audit::SharedAuditSink,
    keys_ks: &KeyspaceHandle,
    auth: &AuthClaims,
    presentation: &str,
    did_resolver: &DIDCacheClient,
    vta_did: &str,
    channel: &str,
) -> Result<CreateAclResultBody, AppError> {
    swap_acl_to(
        acl_ks,
        audit,
        keys_ks,
        auth,
        presentation,
        None,
        did_resolver,
        vta_did,
        channel,
    )
    .await
}

/// [`swap_acl`], refusing before anything is written unless the verified VP
/// holder is `expected_subject` — the `newSubject` an `acl/swap-key` request
/// declares. The check used to run in the handler after the entry had moved,
/// so a mismatch was reported as a refusal of a rotation already committed
/// (VTI-B098).
#[allow(clippy::too_many_arguments)]
pub async fn swap_acl_to(
    acl_ks: &KeyspaceHandle,
    audit: &vta_audit::SharedAuditSink,
    keys_ks: &KeyspaceHandle,
    auth: &AuthClaims,
    presentation: &str,
    expected_subject: Option<&str>,
    did_resolver: &DIDCacheClient,
    vta_did: &str,
    channel: &str,
) -> Result<CreateAclResultBody, AppError> {
    // How often the entry has moved comes first, before anything is resolved
    // or recorded; the move below asks again.
    super::acl_move::require_may_move(acl_ks, &auth.did, now_epoch()).await?;

    // Resolve the *claimed* new DID so we can verify the proof was made by a
    // key in its document. The claim is untrusted until `verify` succeeds.
    let pres = AclSwapPresentation::new(presentation);
    let claimed = pres
        .peek_holder()
        .map_err(|e| AppError::Authentication(format!("swap presentation: {e}")))?;
    let resolved = did_resolver
        .resolve(&claimed)
        .await
        .map_err(|e| AppError::Validation(format!("resolve new DID {claimed}: {e}")))?;
    // The look-up may take a while; the caller may have lost its access since.
    crate::auth::standing::recheck(auth).await?;
    let doc = serde_json::to_value(&resolved.doc)?;

    let now = now_epoch();
    let verified = pres
        .verify(&doc, vta_did, now)
        .map_err(|e| AppError::Authentication(format!("swap presentation: {e}")))?;
    let new_did = verified.holder().to_string();

    if let Some(expected) = expected_subject
        && expected != new_did
    {
        return Err(AppError::Validation(format!(
            "newSubject {expected} does not match verified VP holder {new_did}"
        )));
    }

    if new_did == auth.did {
        return Err(AppError::Conflict(
            "new DID equals current DID; nothing to swap".into(),
        ));
    }
    // The rotated-to key is a credential of its own, never a DID document's
    // key the VTA holds (VTI-KEY-021), even though the caller proved it holds
    // it — an exported verification method proves just as well.
    super::acl_subject::refuse_a_did_documents_key(keys_ks, audit, &auth.did, &new_did, channel)
        .await?;
    super::acl_subject::refuse_a_key_of_another_context(keys_ks, audit, auth, &new_did, channel)
        .await?;

    // The caller's own entry is what gets moved — and only while it is live.
    // An expired entry confers nothing (VTI-ACL-004), so it has nothing to
    // move; renaming it would resurrect it under a fresh subject.
    let (old, old_bytes) = vti_common::acl::get_acl_entry_with_bytes(acl_ks, &auth.did)
        .await?
        .ok_or_else(|| AppError::NotFound(format!("no ACL entry for caller: {}", auth.did)))?;
    if old.is_expired(now) {
        return Err(AppError::Forbidden(format!(
            "ACL entry for {} has expired; an expired entry cannot be rotated",
            auth.did
        )));
    }
    if get_acl_entry(acl_ks, &new_did).await?.is_some() {
        return Err(AppError::Conflict(format!(
            "ACL entry already exists for DID: {new_did}"
        )));
    }

    // The rotation renames the grant and changes nothing else (VTI-CLT-029,
    // `acl/swap-key` step 6): role, contexts, capabilities, key filter,
    // approve scope, expiry, step-up settings, device binding and provenance
    // all move across exactly as they are.
    //
    // This used to rebuild the entry field by field, and the fields it left
    // out were the ones that narrow it. Dropping `expires_at` turned a
    // one-hour bootstrap grant into a permanent one; dropping `allowed_keys`
    // took a key-filtered entry back to every key in its contexts. Both were
    // self-service widenings reachable by the subject alone — the escalation
    // VTI-CLT-029 names. A client whose bootstrap entry carries an expiry now
    // keeps that expiry after rotating; lifting it is an administrator's act
    // (VTI-ACL-052), not the subject's.
    let mut entry = old.clone();
    entry.did = new_did.clone();
    // The entry id moves with it, so the grants this entry wrote follow it to
    // its new subject (VTI-ACL-052 item 1, VTI-ACL-112).
    // The rotation is the claim: it clears the bootstrap claim deadline
    // (VTI-CLT-029, VTI-CLT-014) and keeps `expires_at`, so the entry now
    // stands for its full steady-state life on the key the client minted.
    // Clearing it only lifts the bootstrap entry's write bar and lapse; it
    // widens no axis of authority.
    let claimed = entry.claim_by.take();

    // One compare-and-move: the new row appears and the old one goes together,
    // and only while the old row is still exactly the entry checked above and
    // the new DID still has none. Two writes let a concurrent rotation, revoke
    // or update land between the read and the move — a revoked entry was
    // re-created under the new DID, or two rotations both moved it.
    #[cfg(test)]
    write_hook::run().await;
    match audit_revoked_refusal(
        audit,
        "acl.swap",
        &auth.did,
        &new_did,
        channel,
        super::acl_move::move_entry(acl_ks, &auth.did, old_bytes, &entry, now).await,
    )
    .await?
    {
        crate::store::MoveOutcome::Moved => {}
        crate::store::MoveOutcome::SourceMissing => {
            return Err(AppError::NotFound(format!(
                "no ACL entry for caller: {}",
                auth.did
            )));
        }
        crate::store::MoveOutcome::SourceChanged => {
            return Err(AppError::Conflict(
                "the caller's ACL entry changed while the rotation was prepared; retry".into(),
            ));
        }
        crate::store::MoveOutcome::TargetExists => {
            return Err(AppError::Conflict(format!(
                "ACL entry already exists for DID: {new_did}"
            )));
        }
    }

    info!(
        channel,
        old = %auth.did,
        new = %new_did,
        role = %entry.role,
        expires_at = ?entry.expires_at,
        claimed = claimed.is_some(),
        "ACL entry swapped; authority preserved exactly (VTI-CLT-029)"
    );
    audit!(
        "acl.swap",
        actor = &auth.did,
        resource = &new_did,
        outcome = "success"
    );
    audit::record_best_effort(
        audit,
        "acl.swap",
        &auth.did,
        Some(&new_did),
        "success",
        Some(channel),
        None,
    )
    .await;
    Ok(to_result_body(&entry))
}

// ---------------------------------------------------------------------------
// Canonical `acl/*` adapters (#840 phase A)
// ---------------------------------------------------------------------------
//
// The functions above take the maintainer's internal argument shape and are
// unchanged by the fold; these adapt the canonical wire types onto them.
//
// Keeping the mapping in one place rather than in each transport's handler is
// deliberate: REST, DIDComm and the trust-task dispatcher all reach the same
// operation, and three copies of "which wire member becomes which argument" is
// three chances for them to disagree about, say, whether an absent `approve`
// confers nothing.

// Aliased: `AclEntry` is already the *stored* type in this module. The wire
// form and the stored form are deliberately different shapes, so keeping both
// names visible stops one being mistaken for the other.
use vta_sdk::protocols::acl_management::entry::AclEntry as WireAclEntry;

/// [`change_role`], answered as the realized entry under `entry`.
///
/// Every transport reads the transition through this wrapper so the realized
/// entry comes back under `entry`, like grant/show/update. REST and the Trust
/// Task spine each used to wrap the stored body themselves, which left the
/// DIDComm handler free to return it unwrapped — and it did (#884).
#[allow(clippy::too_many_arguments)]
pub async fn change_role_by_subject(
    acl_ks: &KeyspaceHandle,
    audit: &vta_audit::SharedAuditSink,
    auth: &AuthClaims,
    subject: &str,
    from_role: &str,
    to_role: &str,
    reason: Option<&str>,
    attestation: Option<&super::acl_v0_3::AttestationGrantWriter<'_>>,
    channel: &str,
) -> Result<CreateAclResponseBody, AppError> {
    let stored = change_role_as(
        acl_ks,
        audit,
        auth,
        subject,
        from_role,
        to_role,
        reason,
        attestation,
        channel,
    )
    .await?;
    Ok(CreateAclResponseBody {
        entry: WireAclEntry::from_result(&stored),
    })
}

/// [`update_acl`], answered as the realized entry under `entry`. `attestation`
/// judges the `sign-attestation` grants the resulting entry carries
/// (VTI-ACL-112): without it, a write leaving the entry with any grant is
/// refused unless it only removes grants.
#[allow(clippy::too_many_arguments)]
pub async fn update_from_params(
    acl_ks: &KeyspaceHandle,
    audit: &vta_audit::SharedAuditSink,
    contexts_ks: &KeyspaceHandle,
    auth: &AuthClaims,
    subject: &str,
    params: UpdateAclParams,
    attestation: Option<&super::acl_v0_3::AttestationGrantWriter<'_>>,
    channel: &str,
) -> Result<CreateAclResponseBody, AppError> {
    let stored = update_acl_as(
        acl_ks,
        audit,
        contexts_ks,
        auth,
        subject,
        params,
        attestation,
        super::attestation_grants::EntryWrite::Rewrite,
        channel,
    )
    .await?;
    Ok(CreateAclResponseBody {
        entry: WireAclEntry::from_result(&stored),
    })
}

/// [`update_from_params`] for an `acl/revoke` narrowing: a revocation of the
/// grantee's entry is never refused for the grants it keeps (VTI-ACL-112).
pub async fn revoke_from_params(
    acl_ks: &KeyspaceHandle,
    audit: &vta_audit::SharedAuditSink,
    contexts_ks: &KeyspaceHandle,
    auth: &AuthClaims,
    subject: &str,
    params: UpdateAclParams,
    channel: &str,
) -> Result<CreateAclResponseBody, AppError> {
    let stored = update_acl_as(
        acl_ks,
        audit,
        contexts_ks,
        auth,
        subject,
        params,
        None,
        super::attestation_grants::EntryWrite::Revocation,
        channel,
    )
    .await?;
    Ok(CreateAclResponseBody {
        entry: WireAclEntry::from_result(&stored),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::acl::ContextDirection;

    /// VTI-ACL-053: where the caller's entry carries a step-up requirement,
    /// the entry it writes carries one at least as strict — it cannot drop it
    /// or weaken it.
    #[test]
    fn vti_acl_053_a_writer_cannot_drop_or_weaken_step_up() {
        let auth = crate::test_support::super_admin_claims();
        let entry = |m: Option<StepUpMode>| {
            AclEntry::new("did:key:zSubject", Role::Application, "did:key:zCaller")
                .with_step_up_require(m)
        };
        let caller = AclEntry::new("did:key:zCaller", Role::Admin, "did:key:zRoot")
            .with_step_up_require(Some(StepUpMode::DelegatedAny));
        let ok = |target: &AclEntry| validate_within_caller(&auth, &caller, target).is_ok();

        assert!(!ok(&entry(None)), "dropping step-up");
        assert!(!ok(&entry(Some(StepUpMode::None))), "an explicit none");
        assert!(!ok(&entry(Some(StepUpMode::SelfApprove))), "a weaker mode");
        assert!(ok(&entry(Some(StepUpMode::DelegatedAny))), "the same mode");
        assert!(ok(&entry(Some(StepUpMode::Delegated))), "a stricter mode");

        // A caller with no step-up requirement is not constrained on this axis.
        let free = AclEntry::new("did:key:zCaller", Role::Admin, "did:key:zRoot");
        assert!(validate_within_caller(&auth, &free, &entry(None)).is_ok());
    }

    /// VTI-ACL-053 over a room's end time and the leaf lifetime cap: where the
    /// caller's reach into a room ends at T, an entry it writes ends there at T
    /// or sooner, never later and never without an end; where the caller's
    /// leaves are capped, the entry's are capped no longer.
    #[test]
    fn vti_acl_053_bounds_room_end_times_and_the_lifetime_cap_by_the_callers() {
        let auth = crate::test_support::super_admin_claims();
        let entry = |rooms: &[(&str, Option<u64>)], cap: Option<u64>| {
            let mut e = AclEntry::new("did:key:zSubject", Role::Application, "did:key:zCaller");
            e.presentation_rooms = Some(rooms.iter().map(|(r, _)| r.to_string()).collect());
            e.presentation_room_until = rooms
                .iter()
                .filter_map(|(r, t)| t.map(|t| (r.to_string(), t)))
                .collect();
            e.presentation_lifetime_secs = cap;
            e
        };
        let caller = AclEntry {
            role: Role::Admin,
            ..entry(&[("did:key:zA", Some(1_000)), ("did:key:zB", None)], None)
        };
        let ok = |target: &AclEntry| validate_within_caller(&auth, &caller, target).is_ok();

        assert!(
            ok(&entry(&[("did:key:zA", Some(1_000))], None)),
            "the same end"
        );
        assert!(
            ok(&entry(&[("did:key:zA", Some(999))], None)),
            "an earlier end"
        );
        assert!(
            !ok(&entry(&[("did:key:zA", Some(1_001))], None)),
            "a later end"
        );
        assert!(!ok(&entry(&[("did:key:zA", None)], None)), "no end at all");
        assert!(
            ok(&entry(&[("did:key:zB", None)], None)),
            "a room the caller holds without end"
        );
        assert!(
            ok(&entry(&[("did:key:zB", Some(5))], None)),
            "an end where the caller has none"
        );

        let capped = AclEntry {
            presentation_lifetime_secs: Some(3_600),
            ..caller.clone()
        };
        let ok = |target: &AclEntry| validate_within_caller(&auth, &capped, target).is_ok();
        assert!(
            ok(&entry(&[("did:key:zB", None)], Some(3_600))),
            "the same cap"
        );
        assert!(
            ok(&entry(&[("did:key:zB", None)], Some(600))),
            "a shorter cap"
        );
        assert!(
            !ok(&entry(&[("did:key:zB", None)], Some(7_200))),
            "a longer cap"
        );
        assert!(!ok(&entry(&[("did:key:zB", None)], None)), "no cap at all");
    }

    #[test]
    fn a_presentation_lifetime_cap_only_shortens() {
        assert!(validate_presentation_lifetime(None).is_ok());
        assert!(validate_presentation_lifetime(Some(60)).is_ok());
        assert!(validate_presentation_lifetime(Some(3_600)).is_ok());
        assert!(validate_presentation_lifetime(Some(14_400)).is_ok());
        assert!(validate_presentation_lifetime(Some(14_401)).is_err());
        assert!(validate_presentation_lifetime(Some(59)).is_err());
        assert!(validate_room_until(None, &[("did:key:zA".to_string(), 1)].into()).is_err());
        assert!(
            validate_room_until(
                Some(&["did:key:zB".to_string()].into()),
                &[("did:key:zA".to_string(), 1)].into()
            )
            .is_err()
        );
    }
    use crate::acl::{AclEntry, entry_has_capability, store_acl_entry};
    use crate::store::Store;
    use vti_common::config::StoreConfig;

    async fn fresh_store() -> (
        Store,
        KeyspaceHandle,
        vta_audit::SharedAuditSink,
        KeyspaceHandle,
        tempfile::TempDir,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&StoreConfig {
            data_dir: dir.path().into(),
        })
        .unwrap()
        .with_layouts(crate::keyspaces::layouts::LAYOUTS);
        let acl_ks = store.keyspace(crate::keyspaces::ACL).unwrap();
        let audit: vta_audit::SharedAuditSink =
            vta_audit::shared_keyspace_sink(store.keyspace(crate::keyspaces::AUDIT).unwrap());
        let contexts_ks = store.keyspace(crate::keyspaces::CONTEXTS).unwrap();
        (store, acl_ks, audit, contexts_ks, dir)
    }

    /// The store's key records, for the VTI-KEY-021 subject check every
    /// entry-writing operation runs.
    fn keys_ks_of(store: &Store) -> KeyspaceHandle {
        store.keyspace(crate::keyspaces::KEYS).unwrap()
    }

    /// Seed `ContextRecord`s for the given ids so `require_contexts_exist`
    /// has something to find. Index/base_path are arbitrary — the
    /// existence check only looks at presence.
    async fn seed_contexts(contexts_ks: &KeyspaceHandle, ids: &[&str]) {
        use crate::contexts::{ContextRecord, store_context};
        for (i, id) in ids.iter().enumerate() {
            let now = crate::clock::now();
            store_context(
                contexts_ks,
                &ContextRecord {
                    id: (*id).into(),
                    name: (*id).into(),
                    did: None,
                    description: None,
                    parent: None,
                    base_path: format!("m/26'/2'/{i}'"),
                    index: i as u32,
                    created_at: now,
                    updated_at: now,
                    context_policy: None,
                },
            )
            .await
            .unwrap();
        }
    }

    fn ctx_admin(did: &str, contexts: &[&str]) -> AuthClaims {
        AuthClaims {
            did: did.into(),
            role: Role::Admin,
            allowed_contexts: contexts.iter().map(|s| s.to_string()).collect(),
            session_id: "test-session".into(),
            access_expires_at: 0,
            issued_at: 0,
            amr: Vec::new(),
            acr: String::new(),
        }
    }

    /// Admin with no context restriction — `is_super_admin` is exactly that
    /// pair, which is the whole subject of #746.
    /// `auth` for a step that asks about it again, outside a dispatch.
    fn stands_alone(auth: &AuthClaims) -> AuthClaims {
        AuthClaims {
            did: auth.did.clone(),
            role: auth.role.clone(),
            allowed_contexts: auth.allowed_contexts.clone(),
            ..crate::operations::internal_authority::claims_everywhere("internal:test")
        }
    }

    fn super_admin(did: &str) -> AuthClaims {
        ctx_admin(did, &[])
    }

    async fn seed_target(acl_ks: &KeyspaceHandle, did: &str, contexts: &[&str]) {
        store_acl_entry(
            acl_ks,
            &AclEntry::new(did, Role::Admin, "seed")
                .with_contexts(contexts.iter().map(|s| s.to_string()).collect()),
        )
        .await
        .unwrap();
    }

    /// VTI-SES-043 / VTI-ACL-050: session management follows ACL management.
    /// A context admin reaches subjects it could remove, never a super-admin,
    /// never a subject in another context, never a subject with no entry.
    #[tokio::test]
    async fn may_manage_subject_follows_acl_management() {
        let (_store, acl_ks, _audit, _contexts_ks, _dir) = fresh_store().await;
        seed_target(&acl_ks, "did:key:zInA", &["ctx-a"]).await;
        seed_target(&acl_ks, "did:key:zInB", &["ctx-b"]).await;
        seed_target(&acl_ks, "did:key:zSuper", &[]).await;
        let a_admin = ctx_admin("did:key:zAdminA", &["ctx-a"]);
        seed_caller(&acl_ks, &a_admin).await;
        let may = async |auth: &AuthClaims, subject: &str| {
            may_manage_subject(&acl_ks, auth, subject).await.unwrap()
        };

        assert!(may(&a_admin, "did:key:zAdminA").await, "own sessions");
        assert!(
            may(&a_admin, "did:key:zInA").await,
            "a subject in its context"
        );
        assert!(
            !may(&a_admin, "did:key:zInB").await,
            "another context's subject"
        );
        assert!(!may(&a_admin, "did:key:zSuper").await, "a super-admin");
        assert!(
            !may(&a_admin, "did:key:zNoEntry").await,
            "a subject with no entry"
        );

        let sup = super_admin("did:key:zRoot");
        seed_caller(&acl_ks, &sup).await;
        for s in [
            "did:key:zInA",
            "did:key:zInB",
            "did:key:zSuper",
            "did:key:zNoEntry",
        ] {
            assert!(may(&sup, s).await, "super-admin reaches {s}");
        }

        // A reader manages nobody but itself.
        let reader = AuthClaims {
            role: Role::Reader,
            ..ctx_admin("did:key:zReader", &["ctx-a"])
        };
        seed_caller(&acl_ks, &reader).await;
        assert!(may(&reader, "did:key:zReader").await);
        assert!(!may(&reader, "did:key:zInA").await);
    }

    // ── read/manage split ───────────────────────────────────────────

    /// Seed the escalation-shaped entry: it *administers* ctx-b while
    /// *conferring* into ctx-a. A ctx-a admin must be able to read it and must
    /// not be able to mutate it.
    async fn seed_foreign_admin_conferring_into(
        acl_ks: &KeyspaceHandle,
        did: &str,
        admins: &[&str],
        confers: &[&str],
    ) {
        store_acl_entry(
            acl_ks,
            &AclEntry::new(did, Role::Admin, "seed")
                .with_contexts(admins.iter().map(|s| s.to_string()).collect())
                .with_approve_scope(ApproveScope::Contexts(
                    confers.iter().map(|s| s.to_string()).collect(),
                )),
        )
        .await
        .unwrap();
    }

    /// The audit gap: a least-privilege approver conferring into the caller's
    /// context is now readable by that context's admin.
    #[tokio::test]
    async fn get_acl_surfaces_an_approver_conferring_into_callers_context() {
        let (_store, acl_ks, audit, contexts_ks, _dir) = fresh_store().await;
        seed_contexts(&contexts_ks, &["ctx-a"]).await;
        let target = "did:key:zApproverRead";
        store_acl_entry(
            &acl_ks,
            &AclEntry::new(target, Role::Reader, "seed")
                .with_approve_scope(ApproveScope::Contexts(vec!["ctx-a".into()])),
        )
        .await
        .unwrap();

        let caller = ctx_admin("did:key:zCtxAdminA", &["ctx-a"]);
        seed_caller(&acl_ks, &caller).await;
        let body = get_acl(&acl_ks, &caller, target, "test")
            .await
            .expect("an approver in my context must be auditable");
        assert_eq!(body.did, target);
        let _ = (audit, contexts_ks);
    }

    /// …and appears in the listing, which is where an operator actually audits.
    #[tokio::test]
    async fn list_acl_includes_an_approver_conferring_into_callers_context() {
        let (_store, acl_ks, _audit, contexts_ks, _dir) = fresh_store().await;
        seed_contexts(&contexts_ks, &["ctx-a"]).await;
        store_acl_entry(
            &acl_ks,
            &AclEntry::new("did:key:zApproverList", Role::Reader, "seed")
                .with_approve_scope(ApproveScope::All),
        )
        .await
        .unwrap();

        let caller = ctx_admin("did:key:zCtxAdminA", &["ctx-a"]);
        seed_caller(&acl_ks, &caller).await;
        let body = list_acl(&acl_ks, &caller, None, ContextDirection::default(), "test")
            .await
            .unwrap();
        assert!(
            body.iter().any(|e| e.did == "did:key:zApproverList"),
            "an approve-all holder must be auditable by every context admin"
        );
    }

    // ── context-filter direction (#822) ─────────────────────────────

    /// Seed the layout the issue describes: a tenant unit with a
    /// per-purpose leaf per principal, plus a unit-wide admin above them.
    async fn seed_tenant_subtree(acl_ks: &KeyspaceHandle) {
        seed_target(acl_ks, "did:key:zUnitAdmin", &["acme/eng"]).await;
        seed_target(acl_ks, "did:key:zTenantAdmin", &["acme"]).await;
        seed_target(acl_ks, "did:key:zGateway", &["acme/eng/attestation"]).await;
        seed_target(acl_ks, "did:key:zSigner", &["acme/eng/signing"]).await;
        seed_target(acl_ks, "did:key:zOps", &["acme/ops/keys"]).await;
    }

    async fn dids_for(
        acl_ks: &KeyspaceHandle,
        caller: &AuthClaims,
        ctx: &str,
        direction: ContextDirection,
    ) -> Vec<String> {
        let body = list_acl(acl_ks, caller, Some(ctx), direction, "test")
            .await
            .unwrap();
        let mut dids: Vec<String> = body.into_iter().map(|e| e.did).collect();
        dids.sort();
        dids
    }

    /// The bug: sweeping `acme/eng` to revoke it returned the ancestors that
    /// keep their authority and none of the leaf grants the sweep exists to
    /// cut. Both directions are now askable, and they answer differently.
    #[tokio::test]
    async fn a_subtree_listing_returns_the_leaves_an_act_in_listing_omits() {
        let (_store, acl_ks, _audit, _contexts_ks, _dir) = fresh_store().await;
        seed_tenant_subtree(&acl_ks).await;
        let caller = super_admin("did:key:zRoot");

        assert_eq!(
            dids_for(&acl_ks, &caller, "acme/eng", ContextDirection::ActingIn).await,
            ["did:key:zTenantAdmin", "did:key:zUnitAdmin"],
            "act-in: authority over the unit, which is not what a sweep revokes"
        );
        assert_eq!(
            dids_for(&acl_ks, &caller, "acme/eng", ContextDirection::Subtree).await,
            ["did:key:zGateway", "did:key:zSigner", "did:key:zUnitAdmin"],
            "subtree: every grant inside the unit, and nothing from acme/ops"
        );
        assert_eq!(
            dids_for(&acl_ks, &caller, "acme/eng", ContextDirection::Any).await,
            [
                "did:key:zGateway",
                "did:key:zSigner",
                "did:key:zTenantAdmin",
                "did:key:zUnitAdmin"
            ],
            "any: the union — the auditor's question"
        );
    }

    /// Absent parameter ⇒ pre-#822 behaviour, entry for entry.
    #[tokio::test]
    async fn the_default_direction_is_the_historical_filter() {
        let (_store, acl_ks, _audit, _contexts_ks, _dir) = fresh_store().await;
        seed_tenant_subtree(&acl_ks).await;
        let caller = super_admin("did:key:zRoot");
        seed_caller(&acl_ks, &caller).await;
        assert_eq!(
            dids_for(&acl_ks, &caller, "acme/eng", ContextDirection::default()).await,
            dids_for(&acl_ks, &caller, "acme/eng", ContextDirection::ActingIn).await,
        );
    }

    /// Visibility is applied before the filter in every direction — the new
    /// direction must not become a way to enumerate entries a context admin
    /// could not otherwise see.
    #[tokio::test]
    async fn a_subtree_listing_does_not_widen_what_a_context_admin_can_see() {
        let (_store, acl_ks, _audit, _contexts_ks, _dir) = fresh_store().await;
        seed_tenant_subtree(&acl_ks).await;
        // Admin of a sibling unit only.
        let caller = ctx_admin("did:key:zOpsAdmin", &["acme/ops"]);
        seed_caller(&acl_ks, &caller).await;
        for direction in ContextDirection::ALL {
            let dids = dids_for(&acl_ks, &caller, "acme/eng", direction).await;
            assert!(
                dids.is_empty(),
                "{direction} leaked acme/eng entries to an acme/ops admin: {dids:?}"
            );
        }
    }

    /// A direction with nothing to point at is refused rather than ignored:
    /// silently listing the whole ACL to a caller that asked to sweep a
    /// branch is the failure this issue is about, one level up.
    #[tokio::test]
    async fn a_direction_without_a_context_is_refused() {
        let (_store, acl_ks, _audit, _contexts_ks, _dir) = fresh_store().await;
        seed_tenant_subtree(&acl_ks).await;
        let caller = super_admin("did:key:zRoot");
        seed_caller(&acl_ks, &caller).await;

        let err = list_acl(&acl_ks, &caller, None, ContextDirection::Subtree, "test")
            .await
            .expect_err("a direction needs a context");
        assert!(matches!(err, AppError::Validation(_)), "got {err:?}");

        list_acl(&acl_ks, &caller, None, ContextDirection::default(), "test")
            .await
            .expect("the default direction with no context is just an unfiltered list");
    }

    /// The escalation the split exists to prevent: reading an entry that
    /// confers into your context must not let you delete it when it
    /// administers someone else's.
    #[tokio::test]
    async fn delete_acl_refuses_an_entry_that_acts_outside_callers_contexts() {
        let (_store, acl_ks, audit, contexts_ks, _dir) = fresh_store().await;
        seed_contexts(&contexts_ks, &["ctx-a", "ctx-b"]).await;
        let target = "did:key:zForeignAdmin";
        seed_foreign_admin_conferring_into(&acl_ks, target, &["ctx-b"], &["ctx-a"]).await;

        let caller = ctx_admin("did:key:zCtxAdminA", &["ctx-a"]);
        seed_caller(&acl_ks, &caller).await;
        // Readable…
        get_acl(&acl_ks, &caller, target, "test")
            .await
            .expect("confers into ctx-a, so ctx-a's admin may read it");
        // …but not deletable, and the error says why rather than lying.
        let err = delete_acl(&acl_ks, &audit, &caller, target, "test")
            .await
            .expect_err("ctx-a admin must not delete an entry that administers ctx-b");
        assert!(
            matches!(err, AppError::Forbidden(_)),
            "expected Forbidden (the row is already readable), got {err:?}"
        );
    }

    /// An entry the caller cannot read at all still conflates to `NotFound` —
    /// the split must not turn the enumeration guard into an oracle.
    #[tokio::test]
    async fn delete_acl_still_conflates_a_wholly_invisible_entry_to_not_found() {
        let (_store, acl_ks, audit, contexts_ks, _dir) = fresh_store().await;
        seed_contexts(&contexts_ks, &["ctx-a", "ctx-b"]).await;
        let target = "did:key:zInvisible";
        seed_target(&acl_ks, target, &["ctx-b"]).await;

        let caller = ctx_admin("did:key:zCtxAdminA", &["ctx-a"]);
        seed_caller(&acl_ks, &caller).await;
        let err = delete_acl(&acl_ks, &audit, &caller, target, "test")
            .await
            .expect_err("not visible, not auditable");
        assert!(
            matches!(err, AppError::NotFound(_)),
            "expected NotFound so existence is not disclosed, got {err:?}"
        );
    }

    /// `self` is written; `none`/empty is no requirement; `delegated` and
    /// `delegated-any` are refused on every write (VTI-APV-005), naming the
    /// rule that replaces them; anything else is not a mode.
    #[test]
    fn parse_step_up_require_accepts_self_and_refuses_delegation() {
        // Absence is the ordinary case and must not break an ACL write.
        for v in [None, Some(""), Some("  "), Some("none"), Some(" none ")] {
            assert_eq!(parse_step_up_require(v).unwrap(), None, "{v:?}");
        }
        assert_eq!(
            parse_step_up_require(Some("self")).unwrap(),
            Some(StepUpMode::SelfApprove)
        );
        assert_eq!(
            parse_step_up_require(Some(" self ")).unwrap(),
            Some(StepUpMode::SelfApprove)
        );

        for v in ["delegated", "delegated-any"] {
            let msg = parse_step_up_require(Some(v))
                .expect_err("a delegated step-up must be refused on write")
                .to_string();
            assert!(msg.contains("not accepted on a new write"), "{msg}");
            assert!(
                msg.contains("pnm approvals require"),
                "the refusal must name what replaces it, got: {msg}"
            );
        }

        for v in ["nope", "SELF", "aal2"] {
            let msg = parse_step_up_require(Some(v))
                .expect_err("an unknown mode must be refused, never silently dropped")
                .to_string();
            assert!(msg.contains("not a step-up mode"), "{msg}");
        }
    }

    #[test]
    fn step_up_require_round_trips_to_wire() {
        assert_eq!(step_up_require_to_wire(None), None);
        assert_eq!(
            step_up_require_to_wire(Some(StepUpMode::SelfApprove)).as_deref(),
            Some("self")
        );
        assert_eq!(
            step_up_require_to_wire(Some(StepUpMode::Delegated)).as_deref(),
            Some("delegated")
        );
        // A stored `none` is no requirement: absent, never a `"none"` token.
        assert_eq!(step_up_require_to_wire(Some(StepUpMode::None)), None);
    }

    #[test]
    fn symmetric_difference_handles_typical_cases() {
        let s = symmetric_difference_contexts(&["a".into(), "b".into()], &["a".into(), "c".into()]);
        let mut s = s;
        s.sort();
        assert_eq!(s, vec!["b".to_string(), "c".to_string()]);

        // Identity: empty diff.
        assert!(
            symmetric_difference_contexts(&["a".into(), "b".into()], &["b".into(), "a".into()])
                .is_empty()
        );

        // All adds, no removes.
        let s = symmetric_difference_contexts(&[], &["x".into()]);
        assert_eq!(s, vec!["x".to_string()]);

        // All removes, no adds.
        let s = symmetric_difference_contexts(&["x".into()], &[]);
        assert_eq!(s, vec!["x".to_string()]);
    }

    #[test]
    fn to_result_body_echoes_approve_scope() {
        let base = AclEntry::new("did:key:zA", Role::Reader, "did:key:zC");

        let scoped = base
            .clone()
            .with_approve_scope(ApproveScope::Contexts(vec!["openvtc".into()]));
        let body = to_result_body(&scoped);
        assert!(!body.approve_all_contexts);
        assert_eq!(body.approve_contexts, vec!["openvtc"]);

        let all = base.clone().with_approve_scope(ApproveScope::All);
        let body = to_result_body(&all);
        assert!(body.approve_all_contexts);
        assert!(body.approve_contexts.is_empty());

        // The default (a non-approver entry) echoes nothing.
        let body = to_result_body(&base);
        assert!(!body.approve_all_contexts);
        assert!(body.approve_contexts.is_empty());
    }

    /// `acl_entry_can_confer` — the single predicate behind the consent gate's
    /// fail-fast and grant-time delegation. Locks in the exact production bug: an
    /// approver whose approve-scope is `[openvtc]` cannot confer `openvtc-glenn`,
    /// so a consent for a DID in `openvtc-glenn` completes but confers nothing and
    /// loops. `openvtc` is not an ancestor of `openvtc-glenn` — distinct segments.
    #[test]
    fn acl_entry_can_confer_matches_scope_and_admin_but_not_a_sibling_context() {
        // Approve-scope for `openvtc` covers `openvtc`, not the sibling `openvtc-glenn`.
        let scoped = AclEntry::new("did:key:zApprover", Role::Reader, "seed")
            .with_approve_scope(ApproveScope::Contexts(vec!["openvtc".into()]));
        assert!(acl_entry_can_confer(&scoped, "openvtc"));
        assert!(
            !acl_entry_can_confer(&scoped, "openvtc-glenn"),
            "approve-scope `openvtc` must NOT confer the distinct context `openvtc-glenn`"
        );

        // `ApproveScope::All` confers any context.
        let all = AclEntry::new("did:key:zAll", Role::Reader, "seed")
            .with_approve_scope(ApproveScope::All);
        assert!(acl_entry_can_confer(&all, "openvtc-glenn"));

        // A context admin confers via admin standing (no approve-scope needed).
        let ctx_admin = AclEntry::new("did:key:zAdmin", Role::Admin, "seed")
            .with_contexts(vec!["openvtc-glenn".into()]);
        assert!(acl_entry_can_confer(&ctx_admin, "openvtc-glenn"));
        assert!(!acl_entry_can_confer(&ctx_admin, "some-other-context"));

        // A super-admin (Admin + empty contexts) confers anywhere.
        let super_admin = AclEntry::new("did:key:zSuper", Role::Admin, "seed");
        assert!(acl_entry_can_confer(&super_admin, "openvtc-glenn"));

        // A plain reader with no approve-scope confers nothing — set membership
        // alone is not authority.
        let reader = AclEntry::new("did:key:zReader", Role::Reader, "seed");
        assert!(!acl_entry_can_confer(&reader, "openvtc-glenn"));
    }

    /// Regression test for the eviction-via-shrink bug.
    ///
    /// A context-A admin must NOT be able to PATCH a target whose
    /// existing scope is `[ctx-A, ctx-B]` down to `[ctx-A]` — that
    /// removes the target from ctx-B silently, even though the caller
    /// has no admin rights over ctx-B. Pre-fix `update_acl` accepted
    /// this because it only validated the *new* set against caller
    /// scope; the new symmetric-diff check rejects it.
    /// #744: before this, `approve_scope` was settable only at create time,
    /// so narrowing or revoking an approver meant delete-and-recreate — and a
    /// failed recreate leaves the DID with no ACL entry at all.
    /// A grant carries the narrowing, so the entry is never briefly wider than
    /// intended. Doing it in two steps leaves a window in which the subject
    /// holds everything its role implies and may already be authenticating.
    #[tokio::test]
    async fn a_grant_creates_the_entry_already_narrowed() {
        use vta_sdk::protocols::acl_management::v0_2 as w;
        let (_store, acl_ks, audit, contexts_ks, _dir) = fresh_store().await;
        seed_contexts(&contexts_ks, &["ctx-a"]).await;

        let wire = w::AclEntry::new(
            "did:key:zNew",
            "application",
            w::AuthorityScope::Contexts {
                contexts: vec!["ctx-a".into()],
            },
            w::KeyScope::All,
            w::CapabilityScope::Listed {
                grants: vec![
                    w::CapabilityGrant::new("memory-read", false),
                    w::CapabilityGrant::new("room-present", false),
                ],
            },
        );

        let body = crate::operations::acl_v0_3::grant(
            &acl_ks,
            &audit,
            &keys_ks_of(&_store),
            &contexts_ks,
            &seeded(&acl_ks, super_admin("did:key:zRoot")).await,
            wire,
            Default::default(),
            None,
            "test",
        )
        .await
        .expect("an application entry may be created narrowed");
        // The response states the narrowing explicitly.
        assert_eq!(
            body["entry"]["capabilities"],
            serde_json::json!({"scope": "listed", "grants": [
                {"capability": "memory-read"}, {"capability": "room-present"},
            ]})
        );

        // Narrowed from the first request, not from a follow-up.
        let stored = get_acl_entry(&acl_ks, "did:key:zNew")
            .await
            .unwrap()
            .unwrap();
        assert!(entry_has_capability(&stored, Capability::MemoryRead));
        assert!(
            !entry_has_capability(&stored, Capability::MemoryWrite),
            "the capability it did not name must be gone from the moment it existed"
        );
    }

    /// The same ceiling rule as update, applied where the entry is born: a name
    /// the role never had is refused (`capabilityOutsideCeiling`) rather than
    /// dropped, and no row is left behind holding more than asked for.
    #[tokio::test]
    async fn a_grant_refuses_a_capability_the_role_lacks() {
        use crate::operations::acl_v0_3::V03Error;
        use vta_sdk::protocols::acl_management::v0_2 as w;
        let (_store, acl_ks, audit, contexts_ks, _dir) = fresh_store().await;
        seed_contexts(&contexts_ks, &["ctx-a"]).await;

        let wire = w::AclEntry::new(
            "did:key:zNew",
            "reader",
            w::AuthorityScope::Contexts {
                contexts: vec!["ctx-a".into()],
            },
            w::KeyScope::All,
            w::CapabilityScope::Listed {
                grants: vec![w::CapabilityGrant::new("room-present", false)],
            },
        );

        let err = crate::operations::acl_v0_3::grant(
            &acl_ks,
            &audit,
            &keys_ks_of(&_store),
            &contexts_ks,
            &seeded(&acl_ks, super_admin("did:key:zRoot")).await,
            wire,
            Default::default(),
            None,
            "test",
        )
        .await
        .expect_err("a reader cannot be created holding room-present");
        assert!(
            matches!(err, V03Error::CapabilityOutsideCeiling { ref caps, .. } if caps == &["room-present"]),
            "the refusal must name what it refused: {err:?}"
        );
        assert!(
            get_acl_entry(&acl_ks, "did:key:zNew")
                .await
                .unwrap()
                .is_none(),
            "a refused grant must not leave an entry behind"
        );
    }

    /// An unknown name is refused too (`unknownCapability`) — the operator
    /// asked for a narrowing this build cannot enforce.
    #[tokio::test]
    async fn a_grant_refuses_an_unknown_capability_name() {
        use crate::operations::acl_v0_3::V03Error;
        use vta_sdk::protocols::acl_management::v0_2 as w;
        let (_store, acl_ks, audit, contexts_ks, _dir) = fresh_store().await;
        seed_contexts(&contexts_ks, &["ctx-a"]).await;

        let wire = w::AclEntry::new(
            "did:key:zNew",
            "application",
            w::AuthorityScope::Contexts {
                contexts: vec!["ctx-a".into()],
            },
            w::KeyScope::All,
            w::CapabilityScope::Listed {
                grants: vec![
                    w::CapabilityGrant::new("memory-read", false),
                    w::CapabilityGrant::new("teleport", false),
                ],
            },
        );

        let err = crate::operations::acl_v0_3::grant(
            &acl_ks,
            &audit,
            &keys_ks_of(&_store),
            &contexts_ks,
            &seeded(&acl_ks, super_admin("did:key:zRoot")).await,
            wire,
            Default::default(),
            None,
            "test",
        )
        .await
        .expect_err("an unknown capability name must be refused");
        assert!(
            matches!(err, V03Error::UnknownCapability(ref c) if c == &["teleport"]),
            "the refusal must name the word it did not recognise: {err:?}"
        );
    }

    /// Narrow, read back, clear. The read-back is half the point: a
    /// restriction an operator cannot see stored is one they cannot verify.
    #[tokio::test]
    async fn update_acl_narrows_and_clears_capabilities() {
        let (_store, acl_ks, audit, contexts_ks, _dir) = fresh_store().await;
        seed_contexts(&contexts_ks, &["ctx-a"]).await;
        let target = "did:key:zAgent";
        seed_target(&acl_ks, target, &["ctx-a"]).await;
        let admin = super_admin("did:key:zRoot");
        seed_caller(&acl_ks, &admin).await;

        let set = |caps: Option<Vec<Capability>>| UpdateAclParams {
            states_all: false,
            attestation_grants: None,
            allowed_keys: None,
            role: None,
            label: None,
            allowed_contexts: None,
            step_up_approver: None,
            step_up_require: None,
            approve_scope: None,
            expires_at: None,
            clear_expiry: false,
            reason: None,
            capabilities: caps,
            purposes: None,
            presentation_rooms: None,
            presentation_room_until: Default::default(),
            presentation_lifetime_secs: None,
        };

        let narrowed = update_acl(
            &acl_ks,
            &audit,
            &contexts_ks,
            &admin,
            target,
            set(Some(vec![Capability::MemoryRead])),
            "test",
        )
        .await
        .expect("narrowing within the role is allowed");
        assert_eq!(narrowed.capabilities, vec!["memory-read".to_string()]);

        let stored = get_acl_entry(&acl_ks, target).await.unwrap().unwrap();
        assert!(entry_has_capability(&stored, Capability::MemoryRead));
        assert!(
            !entry_has_capability(&stored, Capability::MemoryWrite),
            "an admin narrowed to memory-read must lose memory-write"
        );

        // Absent leaves it alone — the intention a `Vec` alone could not carry.
        let untouched = update_acl(
            &acl_ks,
            &audit,
            &contexts_ks,
            &admin,
            target,
            set(None),
            "test",
        )
        .await
        .expect("an update that says nothing about capabilities");
        assert_eq!(untouched.capabilities, vec!["memory-read".to_string()]);

        // Empty clears, and the entry is back to what its role implies.
        let cleared = update_acl(
            &acl_ks,
            &audit,
            &contexts_ks,
            &admin,
            target,
            set(Some(Vec::new())),
            "test",
        )
        .await
        .expect("clearing is allowed");
        assert!(cleared.capabilities.is_empty());
        let stored = get_acl_entry(&acl_ks, target).await.unwrap().unwrap();
        assert!(entry_has_capability(&stored, Capability::MemoryWrite));
    }

    /// Refused, not silently intersected: storing less than the operator asked
    /// for and reporting success is how an entry ends up holding something
    /// nobody believes it holds.
    #[tokio::test]
    async fn update_acl_refuses_a_capability_the_role_lacks() {
        let (_store, acl_ks, audit, contexts_ks, _dir) = fresh_store().await;
        seed_contexts(&contexts_ks, &["ctx-a"]).await;
        let target = "did:key:zReader";
        store_acl_entry(
            &acl_ks,
            &AclEntry::new(target, Role::Reader, "seed").with_contexts(vec!["ctx-a".into()]),
        )
        .await
        .unwrap();

        let err = update_acl(
            &acl_ks,
            &audit,
            &contexts_ks,
            &seeded(&acl_ks, super_admin("did:key:zRoot")).await,
            target,
            UpdateAclParams {
                states_all: false,
                attestation_grants: None,
                allowed_keys: None,
                role: None,
                label: None,
                allowed_contexts: None,
                step_up_approver: None,
                step_up_require: None,
                approve_scope: None,
                expires_at: None,
                clear_expiry: false,
                reason: None,
                capabilities: Some(vec![Capability::RoomPresent]),
                purposes: None,
                presentation_rooms: None,
                presentation_room_until: Default::default(),
                presentation_lifetime_secs: None,
            },
            "test",
        )
        .await
        .expect_err("a reader cannot be narrowed to a capability it never had");
        assert!(
            matches!(err, AppError::Validation(ref m) if m.contains("RoomPresent")),
            "the refusal must name what it refused: {err:?}"
        );

        let stored = get_acl_entry(&acl_ks, target).await.unwrap().unwrap();
        assert!(
            stored.capabilities.is_empty(),
            "a refused update must store nothing"
        );
    }

    #[tokio::test]
    async fn update_acl_sets_and_revokes_approve_scope() {
        let (_store, acl_ks, audit, contexts_ks, _dir) = fresh_store().await;
        seed_contexts(&contexts_ks, &["ctx-a", "ctx-b"]).await;
        let target = "did:key:zApprover";
        seed_target(&acl_ks, target, &["ctx-a"]).await;

        let admin = super_admin("did:key:zRoot");
        seed_caller(&acl_ks, &admin).await;
        let set = |scope| UpdateAclParams {
            states_all: false,
            attestation_grants: None,
            allowed_keys: None,
            role: None,
            label: None,
            allowed_contexts: None,
            step_up_approver: None,
            step_up_require: None,
            approve_scope: Some(scope),
            expires_at: None,
            clear_expiry: false,
            reason: None,
            capabilities: None,
            purposes: None,
            presentation_rooms: None,
            presentation_room_until: Default::default(),
            presentation_lifetime_secs: None,
        };

        // Narrow: All -> a single context, without touching the entry.
        update_acl(
            &acl_ks,
            &audit,
            &contexts_ks,
            &admin,
            target,
            set(ApproveScope::All),
            "test",
        )
        .await
        .expect("super admin may grant approve-all");
        assert_eq!(
            get_acl_entry(&acl_ks, target)
                .await
                .unwrap()
                .unwrap()
                .approve_scope,
            ApproveScope::All
        );

        update_acl(
            &acl_ks,
            &audit,
            &contexts_ks,
            &admin,
            target,
            set(ApproveScope::Contexts(vec!["ctx-b".into()])),
            "test",
        )
        .await
        .expect("narrowing to a scoped grant");
        assert_eq!(
            get_acl_entry(&acl_ks, target)
                .await
                .unwrap()
                .unwrap()
                .approve_scope,
            ApproveScope::Contexts(vec!["ctx-b".into()])
        );

        // Revoke — the case that has to be expressible, and is `Some(None)`
        // rather than absence.
        update_acl(
            &acl_ks,
            &audit,
            &contexts_ks,
            &admin,
            target,
            set(ApproveScope::None),
            "test",
        )
        .await
        .expect("revoking confers nothing");
        assert_eq!(
            get_acl_entry(&acl_ks, target)
                .await
                .unwrap()
                .unwrap()
                .approve_scope,
            ApproveScope::None
        );
    }

    /// The `allowedKeys` replacement carries three intentions (#818): omitted
    /// leaves the filter, `Some(Some(keys))` replaces it (the empty set is
    /// "no keys at all"), `Some(None)` clears it. Each must land distinctly.
    #[tokio::test]
    async fn update_acl_sets_empties_and_clears_the_key_filter() {
        use std::collections::BTreeSet;

        let (_store, acl_ks, audit, contexts_ks, _dir) = fresh_store().await;
        seed_contexts(&contexts_ks, &["ctx-a"]).await;
        let target = "did:key:zSigner";
        seed_target(&acl_ks, target, &["ctx-a"]).await;
        let admin = super_admin("did:key:zRoot");
        seed_caller(&acl_ks, &admin).await;

        let set = |replacement| UpdateAclParams {
            states_all: false,
            attestation_grants: None,
            role: None,
            label: None,
            allowed_contexts: None,
            step_up_approver: None,
            step_up_require: None,
            approve_scope: None,
            expires_at: None,
            clear_expiry: false,
            reason: None,
            allowed_keys: replacement,
            capabilities: None,
            purposes: None,
            presentation_rooms: None,
            presentation_room_until: Default::default(),
            presentation_lifetime_secs: None,
        };
        let stored_filter = |acl_ks: &KeyspaceHandle| {
            let acl_ks = acl_ks.clone();
            async move {
                get_acl_entry(&acl_ks, target)
                    .await
                    .unwrap()
                    .unwrap()
                    .allowed_keys
            }
        };

        // Replace: exactly this set.
        let keys: BTreeSet<String> = ["key-1".to_string()].into_iter().collect();
        update_acl(
            &acl_ks,
            &audit,
            &contexts_ks,
            &admin,
            target,
            set(Some(Some(keys.clone()))),
            "test",
        )
        .await
        .expect("setting the filter");
        assert_eq!(stored_filter(&acl_ks).await, Some(keys.clone()));

        // Omitted: a label-only edit must not disturb the filter.
        update_acl(
            &acl_ks,
            &audit,
            &contexts_ks,
            &admin,
            target,
            UpdateAclParams {
                attestation_grants: None,
                label: Some("relabelled".into()),
                ..set(None)
            },
            "test",
        )
        .await
        .unwrap();
        assert_eq!(
            stored_filter(&acl_ks).await,
            Some(keys),
            "omitting allowedKeys must leave the filter unchanged"
        );

        // Empty set: authorized on NO keys — stored as Some(∅), never
        // collapsed into "no filter".
        update_acl(
            &acl_ks,
            &audit,
            &contexts_ks,
            &admin,
            target,
            set(Some(Some(BTreeSet::new()))),
            "test",
        )
        .await
        .expect("narrowing to no keys");
        assert_eq!(stored_filter(&acl_ks).await, Some(BTreeSet::new()));

        // Clear: back to every key in scope — Some(None), an explicit value.
        update_acl(
            &acl_ks,
            &audit,
            &contexts_ks,
            &admin,
            target,
            set(Some(None)),
            "test",
        )
        .await
        .expect("clearing the filter");
        assert_eq!(stored_filter(&acl_ks).await, None);

        // Shape guard: an empty-string key id is not an identifier (the
        // `--contexts ''` lesson one axis over).
        let err = update_acl(
            &acl_ks,
            &audit,
            &contexts_ks,
            &admin,
            target,
            set(Some(Some(["".to_string()].into_iter().collect()))),
            "test",
        )
        .await
        .expect_err("an empty key id must be refused");
        assert!(matches!(err, AppError::Validation(_)), "got {err:?}");
    }

    /// Omitting the field leaves the existing scope alone — the distinction
    /// that made a flat bool/list pair unusable for this.
    #[tokio::test]
    async fn update_acl_leaves_approve_scope_alone_when_absent() {
        let (_store, acl_ks, audit, contexts_ks, _dir) = fresh_store().await;
        seed_contexts(&contexts_ks, &["ctx-a"]).await;
        let target = "did:key:zApprover";
        seed_target(&acl_ks, target, &["ctx-a"]).await;
        let admin = super_admin("did:key:zRoot");
        seed_caller(&acl_ks, &admin).await;

        update_acl(
            &acl_ks,
            &audit,
            &contexts_ks,
            &admin,
            target,
            UpdateAclParams {
                states_all: false,
                attestation_grants: None,
                allowed_keys: None,
                role: None,
                label: None,
                allowed_contexts: None,
                step_up_approver: None,
                step_up_require: None,
                approve_scope: Some(ApproveScope::All),
                expires_at: None,
                clear_expiry: false,
                reason: None,
                capabilities: None,
                purposes: None,
                presentation_rooms: None,
                presentation_room_until: Default::default(),
                presentation_lifetime_secs: None,
            },
            "test",
        )
        .await
        .unwrap();

        // A label-only edit must not disturb the scope.
        update_acl(
            &acl_ks,
            &audit,
            &contexts_ks,
            &admin,
            target,
            UpdateAclParams {
                states_all: false,
                attestation_grants: None,
                allowed_keys: None,
                role: None,
                label: Some("renamed".into()),
                allowed_contexts: None,
                step_up_approver: None,
                step_up_require: None,
                approve_scope: None,
                expires_at: None,
                clear_expiry: false,
                reason: None,
                capabilities: None,
                purposes: None,
                presentation_rooms: None,
                presentation_room_until: Default::default(),
                presentation_lifetime_secs: None,
            },
            "test",
        )
        .await
        .unwrap();

        let entry = get_acl_entry(&acl_ks, target).await.unwrap().unwrap();
        assert_eq!(entry.label.as_deref(), Some("renamed"));
        assert_eq!(
            entry.approve_scope,
            ApproveScope::All,
            "scope must survive an unrelated edit"
        );
    }

    /// The grant check is the same one `create` applies — reaching it by
    /// update does not relax who may confer what.
    #[tokio::test]
    async fn update_acl_applies_the_same_approve_grant_check_as_create() {
        let (_store, acl_ks, audit, contexts_ks, _dir) = fresh_store().await;
        seed_contexts(&contexts_ks, &["ctx-a", "ctx-b"]).await;
        let target = "did:key:zApprover";
        seed_target(&acl_ks, target, &["ctx-a"]).await;

        let ctx_admin_a = ctx_admin("did:key:zCallerA", &["ctx-a"]);
        seed_caller(&acl_ks, &ctx_admin_a).await;
        let err = update_acl(
            &acl_ks,
            &audit,
            &contexts_ks,
            &ctx_admin_a,
            target,
            UpdateAclParams {
                states_all: false,
                attestation_grants: None,
                allowed_keys: None,
                role: None,
                label: None,
                allowed_contexts: None,
                step_up_approver: None,
                step_up_require: None,
                approve_scope: Some(ApproveScope::All),
                expires_at: None,
                clear_expiry: false,
                reason: None,
                capabilities: None,
                purposes: None,
                presentation_rooms: None,
                presentation_room_until: Default::default(),
                presentation_lifetime_secs: None,
            },
            "test",
        )
        .await
        .unwrap_err();
        assert!(
            matches!(err, AppError::Forbidden(_)),
            "approve-all is super-admin only: {err:?}"
        );

        let err = update_acl(
            &acl_ks,
            &audit,
            &contexts_ks,
            &ctx_admin_a,
            target,
            UpdateAclParams {
                states_all: false,
                attestation_grants: None,
                allowed_keys: None,
                role: None,
                label: None,
                allowed_contexts: None,
                step_up_approver: None,
                step_up_require: None,
                approve_scope: Some(ApproveScope::Contexts(vec!["ctx-b".into()])),
                expires_at: None,
                clear_expiry: false,
                reason: None,
                capabilities: None,
                purposes: None,
                presentation_rooms: None,
                presentation_room_until: Default::default(),
                presentation_lifetime_secs: None,
            },
            "test",
        )
        .await
        .unwrap_err();
        assert!(
            matches!(err, AppError::Forbidden(_)),
            "cannot confer a context it lacks: {err:?}"
        );
    }

    #[tokio::test]
    async fn update_acl_rejects_shrink_across_caller_scope() {
        let (_store, acl_ks, audit, contexts_ks, _dir) = fresh_store().await;
        seed_contexts(&contexts_ks, &["ctx-a", "ctx-b"]).await;
        let target = "did:key:zTarget";
        seed_target(&acl_ks, target, &["ctx-a", "ctx-b"]).await;

        let caller = ctx_admin("did:key:zCallerA", &["ctx-a"]);
        seed_caller(&acl_ks, &caller).await;
        let err = update_acl(
            &acl_ks,
            &audit,
            &contexts_ks,
            &caller,
            target,
            UpdateAclParams {
                states_all: false,
                attestation_grants: None,
                allowed_keys: None,
                role: None,
                label: None,
                step_up_approver: None,
                step_up_require: None,
                allowed_contexts: Some(vec!["ctx-a".into()]),
                approve_scope: None,
                expires_at: None,
                clear_expiry: false,
                reason: None,
                capabilities: None,
                purposes: None,
                presentation_rooms: None,
                presentation_room_until: Default::default(),
                presentation_lifetime_secs: None,
            },
            "test",
        )
        .await
        .unwrap_err();
        assert!(matches!(err, AppError::Forbidden(_)), "got {err:?}");
    }

    /// A context-admin shrinking *within their own scope* must still
    /// succeed — e.g. ctx-A-admin removing ctx-A from a target that
    /// has both ctx-A and ctx-B is the natural "I'm done with this
    /// integration in my context" operation, and the admin of ctx-B
    /// retains their independent grant.
    #[tokio::test]
    async fn update_acl_allows_remove_within_caller_scope() {
        let (_store, acl_ks, audit, contexts_ks, _dir) = fresh_store().await;
        seed_contexts(&contexts_ks, &["ctx-a", "ctx-b"]).await;
        let target = "did:key:zTarget2";
        seed_target(&acl_ks, target, &["ctx-a", "ctx-b"]).await;

        // Caller admins both ctx-a and ctx-b → the symmetric diff
        // (just `ctx-b`) is in scope, so the shrink is allowed.
        let caller = ctx_admin("did:key:zCallerAB", &["ctx-a", "ctx-b"]);
        seed_caller(&acl_ks, &caller).await;
        let body = update_acl(
            &acl_ks,
            &audit,
            &contexts_ks,
            &caller,
            target,
            UpdateAclParams {
                states_all: false,
                attestation_grants: None,
                allowed_keys: None,
                role: None,
                label: None,
                step_up_approver: None,
                step_up_require: None,
                allowed_contexts: Some(vec!["ctx-a".into()]),
                approve_scope: None,
                expires_at: None,
                clear_expiry: false,
                reason: None,
                capabilities: None,
                purposes: None,
                presentation_rooms: None,
                presentation_room_until: Default::default(),
                presentation_lifetime_secs: None,
            },
            "test",
        )
        .await
        .unwrap();
        assert_eq!(body.allowed_contexts, vec!["ctx-a".to_string()]);
    }

    /// Adding a new context the caller doesn't admin is also rejected
    /// (this case the pre-fix code already caught via the full-shape
    /// `validate_acl_modification` call — pin it so the symmetric-diff
    /// refactor doesn't accidentally regress it).
    #[tokio::test]
    async fn update_acl_rejects_add_outside_caller_scope() {
        let (_store, acl_ks, audit, contexts_ks, _dir) = fresh_store().await;
        seed_contexts(&contexts_ks, &["ctx-a", "ctx-b"]).await;
        let target = "did:key:zTarget3";
        seed_target(&acl_ks, target, &["ctx-a"]).await;

        let caller = ctx_admin("did:key:zCallerA", &["ctx-a"]);
        seed_caller(&acl_ks, &caller).await;
        let err = update_acl(
            &acl_ks,
            &audit,
            &contexts_ks,
            &caller,
            target,
            UpdateAclParams {
                states_all: false,
                attestation_grants: None,
                allowed_keys: None,
                role: None,
                label: None,
                step_up_approver: None,
                step_up_require: None,
                allowed_contexts: Some(vec!["ctx-a".into(), "ctx-b".into()]),
                approve_scope: None,
                expires_at: None,
                clear_expiry: false,
                reason: None,
                capabilities: None,
                purposes: None,
                presentation_rooms: None,
                presentation_room_until: Default::default(),
                presentation_lifetime_secs: None,
            },
            "test",
        )
        .await
        .unwrap_err();
        assert!(matches!(err, AppError::Forbidden(_)), "got {err:?}");
    }

    /// Regression test: creating an ACL entry referencing a context
    /// that doesn't exist in the contexts keyspace must be rejected.
    /// Before this guard, a super-admin's typo silently created a
    /// dangling grant that would spring into life if a context with
    /// that id was later registered.
    #[tokio::test]
    async fn create_acl_rejects_unknown_context() {
        let (_store, acl_ks, audit, contexts_ks, _dir) = fresh_store().await;
        seed_contexts(&contexts_ks, &["ctx-real"]).await;

        // Super-admin caller — privileged enough to pass the scope
        // checks, so the test pins the existence check specifically.
        let caller = AuthClaims {
            did: "did:key:zSuper".into(),
            role: Role::Admin,
            allowed_contexts: Vec::new(),
            session_id: "test-session".into(),
            access_expires_at: 0,
            issued_at: 0,
            amr: Vec::new(),
            acr: String::new(),
        };
        seed_caller(&acl_ks, &caller).await;
        let err = create_acl(
            &acl_ks,
            &audit,
            &keys_ks_of(&_store),
            &contexts_ks,
            &caller,
            CreateAclParams {
                attestation_grants: Vec::new(),
                did: "did:key:zNewAdmin".into(),
                role: Role::Admin,
                allowed_contexts: vec!["ctx-typo".into()],
                ..Default::default()
            },
            "test",
        )
        .await
        .unwrap_err();
        assert!(matches!(err, AppError::NotFound(_)), "got {err:?}");
    }

    // ── Services (VTI-CTX-039 – VTI-CTX-045) ────────────────────────

    const OWNER: &str = "did:key:zServiceOwner";

    /// A standing service owner of `svc`, holding `context-messaging-release`
    /// besides, with its entry stored; and `svc`, `svc/a`, `other` seeded.
    async fn service_fixture(acl_ks: &KeyspaceHandle, contexts_ks: &KeyspaceHandle) -> AuthClaims {
        seed_contexts(contexts_ks, &["svc", "svc/a", "svc/a/b", "other"]).await;
        store_acl_entry(
            acl_ks,
            &AclEntry::new(OWNER, Role::Initiator, "did:key:zRoot")
                .with_contexts(vec!["svc".into()])
                .with_capabilities(vec![
                    Capability::ServiceOwner,
                    Capability::ContextMessagingRelease,
                ]),
        )
        .await
        .unwrap();
        AuthClaims {
            did: OWNER.into(),
            role: Role::Initiator,
            allowed_contexts: vec!["svc".into()],
            session_id: "test-session".into(),
            ..Default::default()
        }
    }

    fn delegation(did: &str, ctx: &str, caps: Vec<Capability>) -> CreateAclParams {
        CreateAclParams {
            attestation_grants: Vec::new(),
            did: did.into(),
            role: Role::Application,
            allowed_contexts: vec![ctx.into()],
            capabilities: caps,
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn vti_ctx_042_a_service_owner_delegates_what_it_holds_and_the_delegation_lapses_with_it()
    {
        let (store, acl_ks, audit, contexts_ks, _dir) = fresh_store().await;
        let owner = service_fixture(&acl_ks, &contexts_ks).await;
        let sub = "did:key:zSubService";
        create_acl(
            &acl_ks,
            &audit,
            &keys_ks_of(&store),
            &contexts_ks,
            &owner,
            delegation(sub, "svc/a", vec![Capability::ContextMessagingRelease]),
            "test",
        )
        .await
        .expect("a delegation carrying a release capability its writer holds");
        let stored = get_acl_entry(&acl_ks, sub).await.unwrap().unwrap();
        assert!(stored.sub_service, "marked as a sub-service delegation");
        crate::auth::backend::current_authority(&acl_ks, sub)
            .await
            .expect("stands while its writer owns the service");

        // The owner loses service-owner: the delegation ends with it
        // (VTI-CTX-045 item 2, VTI-ACL-071).
        store_acl_entry(
            &acl_ks,
            &AclEntry {
                capabilities: vec![Capability::ContextMessagingRelease],
                ..get_acl_entry(&acl_ks, OWNER).await.unwrap().unwrap()
            },
        )
        .await
        .unwrap();
        assert!(
            crate::auth::backend::current_authority(&acl_ks, sub)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn vti_ctx_042_a_delegation_never_exceeds_its_writer() {
        let (store, acl_ks, audit, contexts_ks, _dir) = fresh_store().await;
        let owner = service_fixture(&acl_ks, &contexts_ks).await;
        let refusals = [
            (
                "a capability the writer does not hold",
                delegation(
                    "did:key:z1",
                    "svc/a",
                    vec![Capability::ContextSecretsRelease],
                ),
            ),
            (
                "an additive capability no delegation carries",
                delegation("did:key:z2", "svc/a", vec![Capability::PersonaHolder]),
            ),
            (
                "a release capability at the service root itself",
                delegation(
                    "did:key:z3",
                    "svc",
                    vec![Capability::ContextMessagingRelease],
                ),
            ),
            (
                "outside its reach",
                delegation("did:key:z4", "other", vec![]),
            ),
            (
                "the administrator role",
                CreateAclParams {
                    role: Role::Admin,
                    ..delegation("did:key:z5", "svc/a", vec![])
                },
            ),
        ];
        for (why, params) in refusals {
            let err = create_acl(
                &acl_ks,
                &audit,
                &keys_ks_of(&store),
                &contexts_ks,
                &owner,
                params,
                "test",
            )
            .await
            .expect_err(why);
            assert!(matches!(err, AppError::Forbidden(_)), "{why}: got {err:?}");
        }
    }

    #[tokio::test]
    async fn vti_ctx_039_service_owner_is_never_held_beside_administration() {
        let (store, acl_ks, audit, contexts_ks, _dir) = fresh_store().await;
        seed_contexts(&contexts_ks, &["svc", "other"]).await;
        let root = seeded(&acl_ks, super_admin("did:key:zRoot")).await;
        let owner =
            |did: &str, role: Role, ctxs: Vec<String>, caps: Vec<Capability>| CreateAclParams {
                attestation_grants: Vec::new(),
                did: did.into(),
                role,
                allowed_contexts: ctxs,
                capabilities: caps,
                ..Default::default()
            };
        let refusals = [
            (
                "the administrator role",
                owner(
                    "did:key:zA",
                    Role::Admin,
                    vec!["svc".into()],
                    vec![Capability::ServiceOwner],
                ),
            ),
            (
                "two contexts",
                owner(
                    "did:key:zB",
                    Role::Initiator,
                    vec!["svc".into(), "other".into()],
                    vec![Capability::ServiceOwner],
                ),
            ),
            (
                "no context",
                owner(
                    "did:key:zC",
                    Role::Initiator,
                    vec![],
                    vec![Capability::ServiceOwner],
                ),
            ),
        ];
        for (why, params) in refusals {
            create_acl(
                &acl_ks,
                &audit,
                &keys_ks_of(&store),
                &contexts_ks,
                &root,
                params,
                "test",
            )
            .await
            .expect_err(why);
        }
        create_acl(
            &acl_ks,
            &audit,
            &keys_ks_of(&store),
            &contexts_ks,
            &root,
            owner(
                "did:key:zD",
                Role::Initiator,
                vec!["svc".into()],
                vec![Capability::ServiceOwner],
            ),
            "test",
        )
        .await
        .expect("one context, initiator, granted under unrestricted act authority");
    }

    #[tokio::test]
    async fn vti_ctx_041_a_service_owner_modifies_entries_within_its_reach_only() {
        let (store, acl_ks, audit, contexts_ks, _dir) = fresh_store().await;
        let owner = service_fixture(&acl_ks, &contexts_ks).await;
        let sub = "did:key:zSubService";
        create_acl(
            &acl_ks,
            &audit,
            &keys_ks_of(&store),
            &contexts_ks,
            &owner,
            delegation(sub, "svc/a", vec![]),
            "test",
        )
        .await
        .unwrap();
        update_acl(
            &acl_ks,
            &audit,
            &contexts_ks,
            &owner,
            sub,
            UpdateAclParams {
                capabilities: Some(vec![Capability::ContextMessagingRelease]),
                ..no_change()
            },
            "test",
        )
        .await
        .expect("a service owner, though no administrator, updates its sub-service");
        let err = update_acl(
            &acl_ks,
            &audit,
            &contexts_ks,
            &owner,
            sub,
            UpdateAclParams {
                allowed_contexts: Some(vec!["other".into()]),
                ..no_change()
            },
            "test",
        )
        .await
        .unwrap_err();
        assert!(matches!(err, AppError::Forbidden(_)), "got {err:?}");

        seed_target(&acl_ks, "did:key:zOutside", &["other"]).await;
        assert!(
            update_acl(
                &acl_ks,
                &audit,
                &contexts_ks,
                &owner,
                "did:key:zOutside",
                UpdateAclParams {
                    label: Some("x".into()),
                    ..no_change()
                },
                "test",
            )
            .await
            .is_err(),
            "never an entry outside its reach"
        );
    }

    #[tokio::test]
    async fn vti_ctx_039_an_initiator_without_service_owner_still_cannot_update() {
        let (_store, acl_ks, audit, contexts_ks, _dir) = fresh_store().await;
        seed_contexts(&contexts_ks, &["svc", "svc/a"]).await;
        let caller = AuthClaims {
            did: "did:key:zPlain".into(),
            role: Role::Initiator,
            allowed_contexts: vec!["svc".into()],
            ..Default::default()
        };
        seed_caller(&acl_ks, &caller).await;
        store_acl_entry(
            &acl_ks,
            &AclEntry::new("did:key:zT", Role::Application, "seed")
                .with_contexts(vec!["svc/a".into()]),
        )
        .await
        .unwrap();
        assert!(
            update_acl(
                &acl_ks,
                &audit,
                &contexts_ks,
                &caller,
                "did:key:zT",
                UpdateAclParams {
                    label: Some("x".into()),
                    ..no_change()
                },
                "test",
            )
            .await
            .is_err()
        );
    }

    /// Another service owner, of `root`, stored.
    async fn second_owner(acl_ks: &KeyspaceHandle, did: &str, root: &str) {
        store_acl_entry(
            acl_ks,
            &AclEntry::new(did, Role::Initiator, "did:key:zRoot")
                .with_contexts(vec![root.into()])
                .with_capabilities(vec![
                    Capability::ServiceOwner,
                    Capability::ContextMessagingRelease,
                ]),
        )
        .await
        .unwrap();
    }

    /// The fixture's owner writes the sub-service `sub` in `svc/a`, carrying
    /// `context-messaging-release`.
    async fn owner_writes_sub(
        store: &Store,
        acl_ks: &KeyspaceHandle,
        audit: &vta_audit::SharedAuditSink,
        contexts_ks: &KeyspaceHandle,
        owner: &AuthClaims,
        sub: &str,
    ) {
        create_acl(
            acl_ks,
            audit,
            &keys_ks_of(store),
            contexts_ks,
            owner,
            delegation(sub, "svc/a", vec![Capability::ContextMessagingRelease]),
            "test",
        )
        .await
        .unwrap();
    }

    fn adopt(did: &str) -> RevokeRequest {
        RevokeRequest {
            disposition: Disposition::Adopt(did.into()),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn vti_acl_075_another_service_owner_of_the_service_adopts_its_sub_services() {
        let (store, acl_ks, audit, contexts_ks, _dir) = fresh_store().await;
        let owner = service_fixture(&acl_ks, &contexts_ks).await;
        let sub = "did:key:zSubService";
        owner_writes_sub(&store, &acl_ks, &audit, &contexts_ks, &owner, sub).await;
        second_owner(&acl_ks, "did:key:zOwner2", "svc").await;
        let root = seeded(&acl_ks, super_admin("did:key:zRoot")).await;

        let outcomes = revoke_entry(
            &acl_ks,
            &audit,
            &root,
            OWNER,
            adopt("did:key:zOwner2"),
            None,
            "t",
        )
        .await
        .expect("revoked, naming another owner of the service");
        assert!(
            outcomes
                .iter()
                .all(|o| matches!(o.outcome, vti_common::acl::Outcome::Transferred))
        );
        let moved = get_acl_entry(&acl_ks, sub).await.unwrap().unwrap();
        assert!(moved.sub_service, "still a sub-service, now of the adopter");
        assert_eq!(moved.writer_subject.as_deref(), Some("did:key:zOwner2"));
        crate::auth::backend::current_authority(&acl_ks, sub)
            .await
            .expect("stands under its adopter, so the service stays up");
    }

    #[tokio::test]
    async fn vti_acl_075_a_service_owner_of_another_service_cannot_adopt() {
        let (store, acl_ks, audit, contexts_ks, _dir) = fresh_store().await;
        let owner = service_fixture(&acl_ks, &contexts_ks).await;
        let sub = "did:key:zSubService";
        owner_writes_sub(&store, &acl_ks, &audit, &contexts_ks, &owner, sub).await;
        second_owner(&acl_ks, "did:key:zElsewhere", "other").await;
        let root = seeded(&acl_ks, super_admin("did:key:zRoot")).await;

        revoke_entry(
            &acl_ks,
            &audit,
            &root,
            OWNER,
            adopt("did:key:zElsewhere"),
            None,
            "t",
        )
        .await
        .unwrap();
        let left = get_acl_entry(&acl_ks, sub).await.unwrap().unwrap();
        assert!(
            left.is_suspended(),
            "outside the adopter's reach: suspended"
        );
    }

    #[tokio::test]
    async fn vti_acl_075_an_administrator_adopting_a_sub_service_takes_it_as_its_own_grant() {
        let (store, acl_ks, audit, contexts_ks, _dir) = fresh_store().await;
        let owner = service_fixture(&acl_ks, &contexts_ks).await;
        let sub = "did:key:zSubService";
        owner_writes_sub(&store, &acl_ks, &audit, &contexts_ks, &owner, sub).await;
        let root = seeded(&acl_ks, super_admin("did:key:zRoot")).await;
        seed_caller(&acl_ks, &super_admin("did:key:zAdopter")).await;

        revoke_entry(
            &acl_ks,
            &audit,
            &root,
            OWNER,
            adopt("did:key:zAdopter"),
            None,
            "t",
        )
        .await
        .unwrap();
        let moved = get_acl_entry(&acl_ks, sub).await.unwrap().unwrap();
        assert!(!moved.is_suspended());
        assert!(
            !moved.sub_service,
            "no longer a delegation within a service"
        );
        crate::auth::backend::current_authority(&acl_ks, sub)
            .await
            .expect("stands on the administrator's word");
    }

    #[tokio::test]
    async fn vti_ctx_045_removing_service_owner_suspends_its_sub_services_only() {
        let (store, acl_ks, audit, contexts_ks, _dir) = fresh_store().await;
        let owner = service_fixture(&acl_ks, &contexts_ks).await;
        let sub = "did:key:zSubService";
        owner_writes_sub(&store, &acl_ks, &audit, &contexts_ks, &owner, sub).await;
        // A plain entry the owner wrote at its root: not a sub-service.
        create_acl(
            &acl_ks,
            &audit,
            &keys_ks_of(&store),
            &contexts_ks,
            &owner,
            delegation("did:key:zPlain", "svc", vec![]),
            "test",
        )
        .await
        .unwrap();
        let root = seeded(&acl_ks, super_admin("did:key:zRoot")).await;

        update_acl(
            &acl_ks,
            &audit,
            &contexts_ks,
            &root,
            OWNER,
            UpdateAclParams {
                capabilities: Some(vec![Capability::ContextMessagingRelease]),
                ..no_change()
            },
            "test",
        )
        .await
        .expect("service-owner removed");
        let s = get_acl_entry(&acl_ks, sub).await.unwrap().unwrap();
        assert!(
            s.is_suspended(),
            "a departure for what it wrote under the capability"
        );
        let p = get_acl_entry(&acl_ks, "did:key:zPlain")
            .await
            .unwrap()
            .unwrap();
        assert!(!p.is_suspended(), "and for nothing else");
        assert!(
            get_acl_entry(&acl_ks, OWNER).await.unwrap().is_some(),
            "the entry stays"
        );
    }

    // ── Additive capability grants ──────────────────────────────────

    /// The escalation the granter check exists to stop, in one command.
    ///
    /// A context-scoped admin may create ACL entries within their context. If
    /// naming `persona-holder` were merely a capability like the rest, they
    /// could mint an entry — for a DID they control, or their own — that reads
    /// the holder's entire cross-context identity. `capabilities_beyond_role`
    /// cannot catch it: additive capabilities are excluded there by
    /// construction, because no role carries them.
    #[tokio::test]
    async fn a_scoped_admin_cannot_grant_holder_authority() {
        let (_store, acl_ks, audit, contexts_ks, _dir) = fresh_store().await;
        seed_contexts(&contexts_ks, &["ctx-work"]).await;

        let err = create_acl(
            &acl_ks,
            &audit,
            &keys_ks_of(&_store),
            &contexts_ks,
            &seeded(&acl_ks, ctx_admin("did:key:zScoped", &["ctx-work"])).await,
            CreateAclParams {
                attestation_grants: Vec::new(),
                did: "did:key:zPuppet".into(),
                role: Role::Admin,
                allowed_contexts: vec!["ctx-work".into()],
                capabilities: vec![Capability::PersonaHolder],
                ..Default::default()
            },
            "test",
        )
        .await
        .unwrap_err();

        assert!(
            matches!(err, AppError::Forbidden(_)),
            "a scoped admin must not confer holder authority, got {err:?}"
        );
    }

    /// And the grant an unscoped holder makes goes through, additively: the
    /// entry keeps every capability its role carries and gains this one.
    #[tokio::test]
    async fn a_super_admin_grants_holder_authority_without_narrowing() {
        let (_store, acl_ks, audit, contexts_ks, _dir) = fresh_store().await;
        seed_contexts(&contexts_ks, &["ctx-work"]).await;

        create_acl(
            &acl_ks,
            &audit,
            &keys_ks_of(&_store),
            &contexts_ks,
            &seeded(&acl_ks, super_admin("did:key:zSuper")).await,
            CreateAclParams {
                attestation_grants: Vec::new(),
                did: "did:key:zClient".into(),
                role: Role::Admin,
                allowed_contexts: vec!["ctx-work".into()],
                capabilities: vec![Capability::PersonaHolder],
                ..Default::default()
            },
            "test",
        )
        .await
        .unwrap();

        let stored = get_acl_entry(&acl_ks, "did:key:zClient")
            .await
            .unwrap()
            .expect("entry stored");
        assert!(entry_has_capability(&stored, Capability::PersonaHolder));
        assert!(
            entry_has_capability(&stored, Capability::VaultRead),
            "an additive grant must not narrow the role it rides on"
        );
        assert_eq!(
            stored.allowed_contexts,
            vec!["ctx-work".to_string()],
            "and it must not widen the entry's context scope either"
        );
    }

    /// The same gate on the other path an entry could acquire it through.
    #[tokio::test]
    async fn a_scoped_admin_cannot_grant_holder_authority_by_update() {
        let (_store, acl_ks, audit, contexts_ks, _dir) = fresh_store().await;
        seed_contexts(&contexts_ks, &["ctx-work"]).await;
        seed_target(&acl_ks, "did:key:zPuppet", &["ctx-work"]).await;

        let err = update_acl(
            &acl_ks,
            &audit,
            &contexts_ks,
            &seeded(&acl_ks, ctx_admin("did:key:zScoped", &["ctx-work"])).await,
            "did:key:zPuppet",
            UpdateAclParams {
                states_all: false,
                attestation_grants: None,
                capabilities: Some(vec![Capability::PersonaHolder]),
                allowed_keys: None,
                role: None,
                label: None,
                allowed_contexts: None,
                step_up_approver: None,
                step_up_require: None,
                approve_scope: None,
                expires_at: None,
                clear_expiry: false,
                reason: None,
                purposes: None,
                presentation_rooms: None,
                presentation_room_until: Default::default(),
                presentation_lifetime_secs: None,
            },
            "test",
        )
        .await
        .unwrap_err();

        assert!(
            matches!(err, AppError::Forbidden(_)),
            "the update path is the other way in, got {err:?}"
        );
    }

    /// Existing contexts in the contexts keyspace are accepted.
    #[tokio::test]
    async fn create_acl_accepts_known_context() {
        let (_store, acl_ks, audit, contexts_ks, _dir) = fresh_store().await;
        seed_contexts(&contexts_ks, &["ctx-real"]).await;

        let caller = AuthClaims {
            did: "did:key:zSuper".into(),
            role: Role::Admin,
            allowed_contexts: Vec::new(),
            session_id: "test-session".into(),
            access_expires_at: 0,
            issued_at: 0,
            amr: Vec::new(),
            acr: String::new(),
        };
        seed_caller(&acl_ks, &caller).await;
        let body = create_acl(
            &acl_ks,
            &audit,
            &keys_ks_of(&_store),
            &contexts_ks,
            &caller,
            CreateAclParams {
                attestation_grants: Vec::new(),
                did: "did:key:zNewAdmin".into(),
                role: Role::Admin,
                allowed_contexts: vec!["ctx-real".into()],
                ..Default::default()
            },
            "test",
        )
        .await
        .unwrap();
        assert_eq!(body.allowed_contexts, vec!["ctx-real".to_string()]);
    }

    /// The acts-nowhere widening, end to end: a context admin can now mint a
    /// least-privilege approver for its own context — a reader that acts
    /// nowhere and confers `ctx-a` via `approve_scope`. Both privilege gates
    /// pass: the act scope is `None` (grants nothing to act), and the approve
    /// scope names only a context the caller administers.
    #[tokio::test]
    async fn context_admin_can_mint_a_least_privilege_approver() {
        let (_store, acl_ks, audit, contexts_ks, _dir) = fresh_store().await;
        seed_contexts(&contexts_ks, &["ctx-a"]).await;

        let caller = ctx_admin("did:key:zCtxAdminA", &["ctx-a"]);
        seed_caller(&acl_ks, &caller).await;
        let body = create_acl(
            &acl_ks,
            &audit,
            &keys_ks_of(&_store),
            &contexts_ks,
            &caller,
            CreateAclParams {
                attestation_grants: Vec::new(),
                did: "did:key:zApprover".into(),
                role: Role::Reader,
                allowed_contexts: Vec::new(), // acts nowhere
                approve_scope: ApproveScope::Contexts(vec!["ctx-a".into()]),
                ..Default::default()
            },
            "test",
        )
        .await
        .expect("a context admin may create a least-privilege approver for its own context");
        assert!(
            body.allowed_contexts.is_empty(),
            "the approver acts nowhere"
        );
        assert!(body.approve_contexts.contains(&"ctx-a".to_string()));
    }

    /// …but the conferral half is still gated: the same caller cannot mint an
    /// approver for a context it does not administer.
    #[tokio::test]
    async fn context_admin_cannot_confer_a_foreign_context_via_the_approver() {
        let (_store, acl_ks, audit, contexts_ks, _dir) = fresh_store().await;
        seed_contexts(&contexts_ks, &["ctx-a", "ctx-b"]).await;

        let caller = ctx_admin("did:key:zCtxAdminA", &["ctx-a"]);
        seed_caller(&acl_ks, &caller).await;
        let err = create_acl(
            &acl_ks,
            &audit,
            &keys_ks_of(&_store),
            &contexts_ks,
            &caller,
            CreateAclParams {
                attestation_grants: Vec::new(),
                did: "did:key:zApprover".into(),
                role: Role::Reader,
                allowed_contexts: Vec::new(),
                approve_scope: ApproveScope::Contexts(vec!["ctx-b".into()]),
                ..Default::default()
            },
            "test",
        )
        .await
        .expect_err("conferring ctx-b requires administering it");
        assert!(matches!(err, AppError::Forbidden(_)), "got {err:?}");
    }

    /// …and the unrestricted case stays closed: a context admin still cannot
    /// create an admin with no contexts (a super-admin).
    #[tokio::test]
    async fn context_admin_still_cannot_mint_a_super_admin() {
        let (_store, acl_ks, audit, contexts_ks, _dir) = fresh_store().await;
        seed_contexts(&contexts_ks, &["ctx-a"]).await;

        let caller = ctx_admin("did:key:zCtxAdminA", &["ctx-a"]);
        seed_caller(&acl_ks, &caller).await;
        let err = create_acl(
            &acl_ks,
            &audit,
            &keys_ks_of(&_store),
            &contexts_ks,
            &caller,
            CreateAclParams {
                attestation_grants: Vec::new(),
                did: "did:key:zWouldBeSuper".into(),
                role: Role::Admin,
                allowed_contexts: Vec::new(), // admin + empty = super-admin
                ..Default::default()
            },
            "test",
        )
        .await
        .expect_err("a context admin must not mint a super-admin");
        assert!(matches!(err, AppError::Forbidden(_)), "got {err:?}");
    }

    /// Regression test: an Initiator whose `allowed_contexts` overlaps
    /// an Admin ACL entry must not be able to delete that entry. Pre-fix
    /// `delete_acl` only checked `require_manage` (admits Initiator) and
    /// visibility — both of which the Initiator satisfies on a shared
    /// context — leaving the deletion unguarded. The new
    /// `validate_role_assignment(auth, &entry.role)` check rejects this.
    #[tokio::test]
    async fn delete_acl_rejects_initiator_deleting_admin() {
        let (_store, acl_ks, audit, contexts_ks, _dir) = fresh_store().await;
        seed_contexts(&contexts_ks, &["ctx-shared"]).await;

        let admin_target = "did:key:zAdminTarget";
        seed_target(&acl_ks, admin_target, &["ctx-shared"]).await;

        let caller = AuthClaims {
            did: "did:key:zInitiator".into(),
            role: Role::Initiator,
            allowed_contexts: vec!["ctx-shared".into()],
            session_id: "test-session".into(),
            access_expires_at: 0,
            issued_at: 0,
            amr: Vec::new(),
            acr: String::new(),
        };
        seed_caller(&acl_ks, &caller).await;
        let err = delete_acl(&acl_ks, &audit, &caller, admin_target, "test")
            .await
            .unwrap_err();
        assert!(
            matches!(err, AppError::Forbidden(_)),
            "expected Forbidden, got {err:?}"
        );
    }

    /// Sanity check: an Admin caller can still delete an Admin entry —
    /// the new role-floor check refuses lower-priv callers, not peers.
    #[tokio::test]
    async fn delete_acl_admin_can_delete_admin_entry() {
        let (_store, acl_ks, audit, contexts_ks, _dir) = fresh_store().await;
        seed_contexts(&contexts_ks, &["ctx-shared"]).await;

        let admin_target = "did:key:zAdminTarget2";
        seed_target(&acl_ks, admin_target, &["ctx-shared"]).await;

        let caller = ctx_admin("did:key:zCallerAdmin", &["ctx-shared"]);
        seed_caller(&acl_ks, &caller).await;
        // `delete_acl` is the internal removal; the canonical response body is
        // built by `revoke_by_subject`, which reads the entry first so the
        // caller learns what was withdrawn.
        delete_acl(&acl_ks, &audit, &caller, admin_target, "test")
            .await
            .expect("admin-on-admin delete succeeds");
        assert!(
            get_acl_entry(&acl_ks, admin_target)
                .await
                .unwrap()
                .is_none(),
            "the entry is gone after a delete"
        );
    }

    /// Updating an ACL entry to add a context that doesn't exist
    /// must be rejected. Same rationale as the create-side check —
    /// no path may produce a grant whose scope references an
    /// unregistered context.
    #[tokio::test]
    async fn update_acl_rejects_adding_unknown_context() {
        let (_store, acl_ks, audit, contexts_ks, _dir) = fresh_store().await;
        seed_contexts(&contexts_ks, &["ctx-a"]).await;
        let target = "did:key:zTargetUnknown";
        seed_target(&acl_ks, target, &["ctx-a"]).await;

        // Super-admin caller bypasses the scope checks so we
        // isolate the existence check.
        let caller = AuthClaims {
            did: "did:key:zSuper".into(),
            role: Role::Admin,
            allowed_contexts: Vec::new(),
            session_id: "test-session".into(),
            access_expires_at: 0,
            issued_at: 0,
            amr: Vec::new(),
            acr: String::new(),
        };
        seed_caller(&acl_ks, &caller).await;
        let err = update_acl(
            &acl_ks,
            &audit,
            &contexts_ks,
            &caller,
            target,
            UpdateAclParams {
                states_all: false,
                attestation_grants: None,
                allowed_keys: None,
                role: None,
                label: None,
                step_up_approver: None,
                step_up_require: None,
                allowed_contexts: Some(vec!["ctx-a".into(), "ctx-ghost".into()]),
                approve_scope: None,
                expires_at: None,
                clear_expiry: false,
                reason: None,
                capabilities: None,
                purposes: None,
                presentation_rooms: None,
                presentation_room_until: Default::default(),
                presentation_lifetime_secs: None,
            },
            "test",
        )
        .await
        .unwrap_err();
        assert!(matches!(err, AppError::NotFound(_)), "got {err:?}");
    }

    // -----------------------------------------------------------------------
    // Self-widening and grants beyond the granter (VTI-ACL-052, VTI-ACL-053,
    // VTI-ACL-042, VTI-CLT-029)
    // -----------------------------------------------------------------------

    /// Store `auth`'s own entry — role and contexts from the claims — so a
    /// write it makes has an entry to be bounded by.
    async fn seed_caller(acl_ks: &KeyspaceHandle, auth: &AuthClaims) {
        store_acl_entry(
            acl_ks,
            &AclEntry::new(auth.did.clone(), auth.role.clone(), "seed")
                .with_contexts(auth.allowed_contexts.clone()),
        )
        .await
        .unwrap();
    }

    /// `auth`, with its own entry stored — for a caller passed inline.
    async fn seeded(acl_ks: &KeyspaceHandle, auth: AuthClaims) -> AuthClaims {
        seed_caller(acl_ks, &auth).await;
        auth
    }

    fn no_change() -> UpdateAclParams {
        UpdateAclParams {
            states_all: false,
            attestation_grants: None,
            role: None,
            label: None,
            allowed_contexts: None,
            step_up_approver: None,
            step_up_require: None,
            approve_scope: None,
            expires_at: None,
            clear_expiry: false,
            reason: None,
            capabilities: None,
            allowed_keys: None,
            purposes: None,
            presentation_rooms: None,
            presentation_room_until: Default::default(),
            presentation_lifetime_secs: None,
        }
    }

    fn keys(ids: &[&str]) -> std::collections::BTreeSet<String> {
        ids.iter().map(|s| s.to_string()).collect()
    }

    const BRIDGE: &str = "did:key:zGitBridge";

    /// A companion service's credential, as the git bridge is provisioned:
    /// `--role admin --contexts vgi-bridge`, here additionally narrowed on
    /// every axis an entry can be narrowed on.
    async fn seed_narrowed_bridge(acl_ks: &KeyspaceHandle) -> (AuthClaims, u64) {
        let expires = now_epoch() + 3600;
        store_acl_entry(
            acl_ks,
            &AclEntry::new(BRIDGE, Role::Admin, "seed")
                .with_contexts(vec!["vgi-bridge".into()])
                .with_capabilities(vec![Capability::Sign])
                .with_allowed_keys(Some(keys(&["k-bridge"])))
                .with_expires_at(Some(expires)),
        )
        .await
        .unwrap();
        (ctx_admin(BRIDGE, &["vgi-bridge"]), expires)
    }

    /// VTI-ACL-052: a context admin cannot edit its own entry — not to clear
    /// its capability narrowing, not to drop its key filter, not to extend
    /// its expiry, not to add a context (even one beneath its own), not even
    /// to relabel it. Each of these succeeded before, and the first three
    /// were privilege increases the subject could award itself.
    #[tokio::test]
    async fn vti_acl_052_a_context_admin_cannot_update_its_own_entry() {
        let (_store, acl_ks, audit, contexts_ks, _dir) = fresh_store().await;
        seed_contexts(&contexts_ks, &["vgi-bridge", "vgi-bridge/sub", "other"]).await;
        let (bridge, expires) = seed_narrowed_bridge(&acl_ks).await;
        let before = get_acl_entry(&acl_ks, BRIDGE).await.unwrap().unwrap();

        let attempts: Vec<(&str, UpdateAclParams)> = vec![
            (
                "clear the capability narrowing",
                UpdateAclParams {
                    attestation_grants: None,
                    capabilities: Some(Vec::new()),
                    ..no_change()
                },
            ),
            (
                "drop the key filter",
                UpdateAclParams {
                    attestation_grants: None,
                    allowed_keys: Some(None),
                    ..no_change()
                },
            ),
            (
                "extend the expiry",
                UpdateAclParams {
                    attestation_grants: None,
                    expires_at: Some(expires + 365 * 24 * 3600),
                    ..no_change()
                },
            ),
            (
                "add a foreign context",
                UpdateAclParams {
                    attestation_grants: None,
                    allowed_contexts: Some(vec!["vgi-bridge".into(), "other".into()]),
                    ..no_change()
                },
            ),
            (
                "add a sub-context",
                UpdateAclParams {
                    attestation_grants: None,
                    allowed_contexts: Some(vec!["vgi-bridge".into(), "vgi-bridge/sub".into()]),
                    ..no_change()
                },
            ),
            (
                "grant itself approve authority",
                UpdateAclParams {
                    attestation_grants: None,
                    approve_scope: Some(ApproveScope::Contexts(vec!["vgi-bridge".into()])),
                    ..no_change()
                },
            ),
            (
                "relabel",
                UpdateAclParams {
                    attestation_grants: None,
                    label: Some("mine".into()),
                    ..no_change()
                },
            ),
        ];
        for (what, params) in attempts {
            let err = update_acl(
                &acl_ks,
                &audit,
                &contexts_ks,
                &bridge,
                BRIDGE,
                params,
                "test",
            )
            .await
            .expect_err(what);
            assert!(
                matches!(err, AppError::Forbidden(_)),
                "{what}: expected Forbidden, got {err:?}"
            );
        }

        let after = get_acl_entry(&acl_ks, BRIDGE).await.unwrap().unwrap();
        assert_eq!(after.capabilities, before.capabilities);
        assert_eq!(after.allowed_keys, before.allowed_keys);
        assert_eq!(after.expires_at, before.expires_at);
        assert_eq!(after.allowed_contexts, before.allowed_contexts);
        assert_eq!(after.label, before.label);
    }

    /// VTI-ACL-052 on the role path: a subject cannot move its own role in
    /// either direction.
    #[tokio::test]
    async fn vti_acl_052_a_subject_cannot_change_its_own_role() {
        let (_store, acl_ks, audit, _contexts_ks, _dir) = fresh_store().await;
        let (bridge, _) = seed_narrowed_bridge(&acl_ks).await;
        let err = change_role(
            &acl_ks,
            &audit,
            &bridge,
            BRIDGE,
            "admin",
            "initiator",
            None,
            "test",
        )
        .await
        .expect_err("self role change");
        assert!(matches!(err, AppError::Forbidden(_)), "got {err:?}");
        let stored = get_acl_entry(&acl_ks, BRIDGE).await.unwrap().unwrap();
        assert_eq!(stored.role, Role::Admin);
    }

    /// VTI-ACL-053: what a narrowed administrator cannot award itself, it
    /// cannot award a second DID it controls either. Every axis is refused
    /// until the new entry fits inside the caller's own.
    #[tokio::test]
    async fn vti_acl_053_a_narrowed_admin_cannot_mint_a_wider_sibling() {
        let (_store, acl_ks, audit, contexts_ks, _dir) = fresh_store().await;
        seed_contexts(&contexts_ks, &["vgi-bridge"]).await;
        let (bridge, expires) = seed_narrowed_bridge(&acl_ks).await;

        let sibling = |n: u8| format!("did:key:zSibling{n}");
        let params = |n: u8| CreateAclParams {
            attestation_grants: Vec::new(),
            did: sibling(n),
            role: Role::Admin,
            allowed_contexts: vec!["vgi-bridge".into()],
            ..Default::default()
        };

        let refusals = [
            ("every capability", params(1)),
            (
                "caps within, no key filter",
                CreateAclParams {
                    attestation_grants: Vec::new(),
                    capabilities: vec![Capability::Sign],
                    ..params(2)
                },
            ),
            (
                "keys outside the caller's",
                CreateAclParams {
                    attestation_grants: Vec::new(),
                    capabilities: vec![Capability::Sign],
                    allowed_keys: Some(keys(&["k-bridge", "k-other"])),
                    expires_at: Some(expires),
                    ..params(3)
                },
            ),
            (
                "permanent",
                CreateAclParams {
                    attestation_grants: Vec::new(),
                    capabilities: vec![Capability::Sign],
                    allowed_keys: Some(keys(&["k-bridge"])),
                    ..params(4)
                },
            ),
            (
                "outlives the caller",
                CreateAclParams {
                    attestation_grants: Vec::new(),
                    capabilities: vec![Capability::Sign],
                    allowed_keys: Some(keys(&["k-bridge"])),
                    expires_at: Some(expires + 1),
                    ..params(5)
                },
            ),
        ];
        for (what, p) in refusals {
            let did = p.did.clone();
            let err = create_acl(
                &acl_ks,
                &audit,
                &keys_ks_of(&_store),
                &contexts_ks,
                &bridge,
                p,
                "test",
            )
            .await
            .expect_err(what);
            assert!(
                matches!(err, AppError::Forbidden(_)),
                "{what}: expected Forbidden, got {err:?}"
            );
            assert!(get_acl_entry(&acl_ks, &did).await.unwrap().is_none());
        }

        create_acl(
            &acl_ks,
            &audit,
            &keys_ks_of(&_store),
            &contexts_ks,
            &bridge,
            CreateAclParams {
                attestation_grants: Vec::new(),
                capabilities: vec![Capability::Sign],
                allowed_keys: Some(keys(&["k-bridge"])),
                expires_at: Some(expires),
                ..params(6)
            },
            "test",
        )
        .await
        .expect("an entry inside the caller's own on every axis");
    }

    /// VTI-ACL-053 on update: clearing another entry's narrowing is a grant,
    /// bounded by the caller exactly as a create is.
    #[tokio::test]
    async fn vti_acl_053_an_update_cannot_widen_another_entry_past_the_caller() {
        let (_store, acl_ks, audit, contexts_ks, _dir) = fresh_store().await;
        seed_contexts(&contexts_ks, &["vgi-bridge"]).await;
        let (bridge, _) = seed_narrowed_bridge(&acl_ks).await;
        let target = "did:key:zNarrowPeer";
        store_acl_entry(
            &acl_ks,
            &AclEntry::new(target, Role::Admin, "seed")
                .with_contexts(vec!["vgi-bridge".into()])
                .with_capabilities(vec![Capability::Sign])
                .with_allowed_keys(Some(keys(&["k-bridge"])))
                .with_expires_at(Some(now_epoch() + 60)),
        )
        .await
        .unwrap();

        for (what, params) in [
            (
                "clear capabilities",
                UpdateAclParams {
                    attestation_grants: None,
                    capabilities: Some(Vec::new()),
                    ..no_change()
                },
            ),
            (
                "clear key filter",
                UpdateAclParams {
                    attestation_grants: None,
                    allowed_keys: Some(None),
                    ..no_change()
                },
            ),
            (
                "extend past the caller",
                UpdateAclParams {
                    attestation_grants: None,
                    expires_at: Some(now_epoch() + 10 * 3600),
                    ..no_change()
                },
            ),
        ] {
            let err = update_acl(
                &acl_ks,
                &audit,
                &contexts_ks,
                &bridge,
                target,
                params,
                "test",
            )
            .await
            .expect_err(what);
            assert!(matches!(err, AppError::Forbidden(_)), "{what}: got {err:?}");
        }
    }

    /// Overlap lets a context admin see an entry; it does not let it change
    /// or delete one that also acts in a context it does not hold.
    #[tokio::test]
    async fn a_context_admin_cannot_manage_an_entry_reaching_outside_its_contexts() {
        let (_store, acl_ks, audit, contexts_ks, _dir) = fresh_store().await;
        seed_contexts(&contexts_ks, &["ctx-a", "ctx-b"]).await;
        let target = "did:key:zStraddler";
        store_acl_entry(
            &acl_ks,
            &AclEntry::new(target, Role::Initiator, "seed")
                .with_contexts(vec!["ctx-a".into(), "ctx-b".into()]),
        )
        .await
        .unwrap();
        let caller = ctx_admin("did:key:zAdminA", &["ctx-a"]);
        seed_caller(&acl_ks, &caller).await;

        let err = update_acl(
            &acl_ks,
            &audit,
            &contexts_ks,
            &caller,
            target,
            UpdateAclParams {
                attestation_grants: None,
                expires_at: Some(now_epoch() + 60),
                ..no_change()
            },
            "test",
        )
        .await
        .expect_err("update of a straddling entry");
        assert!(matches!(err, AppError::Forbidden(_)), "got {err:?}");

        let err = change_role(
            &acl_ks,
            &audit,
            &caller,
            target,
            "initiator",
            "reader",
            None,
            "test",
        )
        .await
        .expect_err("role change of a straddling entry");
        assert!(matches!(err, AppError::Forbidden(_)), "got {err:?}");

        let err = delete_acl(&acl_ks, &audit, &caller, target, "test")
            .await
            .expect_err("delete of a straddling entry");
        assert!(matches!(err, AppError::Forbidden(_)), "got {err:?}");
        assert!(get_acl_entry(&acl_ks, target).await.unwrap().is_some());
    }

    /// VTI-ACL-042: approve authority is conferred only by a caller that
    /// holds it — by its own approve scope or by administering the context.
    /// An initiator acting in a context does neither.
    #[tokio::test]
    async fn vti_acl_042_an_initiator_cannot_confer_approve_authority_it_lacks() {
        let (_store, acl_ks, audit, contexts_ks, _dir) = fresh_store().await;
        seed_contexts(&contexts_ks, &["ctx-a"]).await;
        let initiator = AuthClaims {
            role: Role::Initiator,
            ..ctx_admin("did:key:zInitiator", &["ctx-a"])
        };
        seed_caller(&acl_ks, &initiator).await;
        let approver = |did: &str| CreateAclParams {
            attestation_grants: Vec::new(),
            did: did.into(),
            role: Role::Reader,
            approve_scope: ApproveScope::Contexts(vec!["ctx-a".into()]),
            ..Default::default()
        };

        let err = create_acl(
            &acl_ks,
            &audit,
            &keys_ks_of(&_store),
            &contexts_ks,
            &initiator,
            approver("did:key:zApprover1"),
            "test",
        )
        .await
        .expect_err("an initiator holds no approve authority to confer");
        assert!(matches!(err, AppError::Forbidden(_)), "got {err:?}");

        // Given approve authority over ctx-a, it may confer that much.
        store_acl_entry(
            &acl_ks,
            &AclEntry::new(initiator.did.clone(), Role::Initiator, "seed")
                .with_contexts(vec!["ctx-a".into()])
                .with_approve_scope(ApproveScope::Contexts(vec!["ctx-a".into()])),
        )
        .await
        .unwrap();
        create_acl(
            &acl_ks,
            &audit,
            &keys_ks_of(&_store),
            &contexts_ks,
            &initiator,
            approver("did:key:zApprover2"),
            "test",
        )
        .await
        .expect("conferring approve authority the caller holds");
    }

    /// A caller with no entry of its own writes nothing: there is no
    /// authority to bound the grant by.
    #[tokio::test]
    async fn a_caller_without_an_entry_cannot_grant() {
        let (_store, acl_ks, audit, contexts_ks, _dir) = fresh_store().await;
        seed_contexts(&contexts_ks, &["ctx-a"]).await;
        let ghost = super_admin("did:key:zNoEntry");
        let err = create_acl(
            &acl_ks,
            &audit,
            &keys_ks_of(&_store),
            &contexts_ks,
            &ghost,
            CreateAclParams {
                attestation_grants: Vec::new(),
                did: "did:key:zAnyone".into(),
                role: Role::Reader,
                allowed_contexts: vec!["ctx-a".into()],
                ..Default::default()
            },
            "test",
        )
        .await
        .expect_err("no entry, no grant");
        assert!(matches!(err, AppError::Forbidden(_)), "got {err:?}");
    }

    /// The on-host offline CLI has no entry and is not a caller on the
    /// operation surface; its bound is the node's whole authority. Refusing it
    /// broke the admin grant of every offline provision-integration.
    #[tokio::test]
    async fn the_offline_cli_grants_without_an_entry_of_its_own() {
        let (_store, acl_ks, audit, contexts_ks, _dir) = fresh_store().await;
        seed_contexts(&contexts_ks, &["ctx-a"]).await;
        let cli = AuthClaims::unsafe_local_cli_super_admin("provision-integration");
        create_acl(
            &acl_ks,
            &audit,
            &keys_ks_of(&_store),
            &contexts_ks,
            &cli,
            CreateAclParams {
                attestation_grants: Vec::new(),
                did: "did:key:zNewAdmin".into(),
                role: Role::Admin,
                allowed_contexts: vec!["ctx-a".into()],
                ..Default::default()
            },
            "test",
        )
        .await
        .expect("the offline CLI writes the grant");
        assert!(
            get_acl_entry(&acl_ks, "did:key:zNewAdmin")
                .await
                .unwrap()
                .is_some()
        );
    }

    /// Only the synthesised principal is exempt: a claim that merely names a
    /// `cli:` subject, without the CLI's authentication marker, is refused like
    /// any caller without an entry.
    #[tokio::test]
    async fn a_cli_named_caller_without_the_cli_marker_cannot_grant() {
        let (_store, acl_ks, audit, contexts_ks, _dir) = fresh_store().await;
        seed_contexts(&contexts_ks, &["ctx-a"]).await;
        let mut impostor = super_admin("cli:provision-integration");
        impostor.amr = vec!["did".into()];
        let err = create_acl(
            &acl_ks,
            &audit,
            &keys_ks_of(&_store),
            &contexts_ks,
            &impostor,
            CreateAclParams {
                attestation_grants: Vec::new(),
                did: "did:key:zAnyone".into(),
                role: Role::Reader,
                allowed_contexts: vec!["ctx-a".into()],
                ..Default::default()
            },
            "test",
        )
        .await
        .expect_err("not the CLI principal, no entry, no grant");
        assert!(matches!(err, AppError::Forbidden(_)), "got {err:?}");
    }

    /// VTI-CLT-029: a rotation moves the entry and changes nothing about its
    /// authority. It used to drop the expiry (a one-hour bootstrap grant
    /// became permanent) and the key filter (back to every key in scope).
    #[tokio::test]
    async fn vti_clt_029_a_rotation_preserves_the_entry_exactly() {
        use affinidi_did_resolver_cache_sdk::config::DIDCacheConfigBuilder;
        let (_store, acl_ks, audit, _contexts_ks, _dir) = fresh_store().await;
        let (old_did, _) = crate::test_support::did_for_seed(0xC1);
        let expires = now_epoch() + 3600;
        let original = AclEntry::new(old_did.clone(), Role::Admin, "did:key:zEnroller")
            .with_label(Some("bootstrap".into()))
            .with_contexts(vec!["vgi-bridge".into()])
            .with_capabilities(vec![Capability::Sign])
            .with_allowed_keys(Some(keys(&["k-bridge"])))
            .with_approve_scope(ApproveScope::Contexts(vec!["vgi-bridge".into()]))
            .with_expires_at(Some(expires))
            .with_claim_by(Some(now_epoch() + 600));
        store_acl_entry(&acl_ks, &original).await.unwrap();
        let auth = ctx_admin(&old_did, &["vgi-bridge"]);

        let vta_did = "did:key:zThisVta";
        let new_sk = ed25519_dalek::SigningKey::from_bytes(&[0xC2; 32]);
        let (new_did, _) = crate::test_support::did_for_seed(0xC2);
        let pres = vta_sdk::protocols::acl_management::swap::build_swap_presentation(
            &new_sk,
            &new_did,
            vta_did,
            now_epoch(),
            300,
            None,
        );
        let resolver = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
            .await
            .unwrap();

        swap_acl(
            &acl_ks,
            &audit,
            &keys_ks_of(&_store),
            &stands_alone(&auth),
            &pres,
            &resolver,
            vta_did,
            "test",
        )
        .await
        .expect("rotation");

        assert!(get_acl_entry(&acl_ks, &old_did).await.unwrap().is_none());
        let moved = get_acl_entry(&acl_ks, &new_did).await.unwrap().unwrap();
        assert_eq!(moved.role, original.role);
        assert_eq!(moved.allowed_contexts, original.allowed_contexts);
        assert_eq!(moved.capabilities, original.capabilities);
        assert_eq!(moved.allowed_keys, original.allowed_keys, "key filter kept");
        assert_eq!(moved.approve_scope, original.approve_scope);
        assert_eq!(moved.expires_at, Some(expires), "expiry kept");
        assert_eq!(moved.label, original.label);
        assert_eq!(moved.created_by, original.created_by);
        assert_eq!(moved.created_at, original.created_at);
        assert_eq!(
            moved.claim_by, None,
            "the rotation clears the bootstrap claim deadline (VTI-CLT-029)"
        );
        assert_eq!(
            moved.entry_id, original.entry_id,
            "the writer identity moves"
        );
    }

    /// VTI-CLT-014: a grant stores the claim deadline beside the expiry, and
    /// refuses one already past or not before the expiry.
    #[tokio::test]
    async fn vti_clt_014_a_grant_stores_claim_by_beside_expires_at() {
        let (_store, acl_ks, audit, contexts_ks, _dir) = fresh_store().await;
        let keys_ks = keys_ks_of(&_store);
        seed_contexts(&contexts_ks, &["ctx-a"]).await;
        let granter = seeded(&acl_ks, super_admin("did:key:zGranterClaim")).await;
        let now = now_epoch();
        let grant = |did: &str, claim_by: u64, expires_at: Option<u64>| CreateAclParams {
            did: did.into(),
            role: Role::Admin,
            allowed_contexts: vec!["ctx-a".into()],
            claim_by: Some(claim_by),
            expires_at,
            ..Default::default()
        };
        let body = create_acl(
            &acl_ks,
            &audit,
            &keys_ks,
            &contexts_ks,
            &granter,
            grant("did:key:zBootOk", now + 600, Some(now + 86_400)),
            "test",
        )
        .await
        .expect("granted");
        assert_eq!(body.claim_by, Some(now + 600));
        let stored = get_acl_entry(&acl_ks, "did:key:zBootOk")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.claim_by, Some(now + 600));
        assert_eq!(stored.expires_at, Some(now + 86_400));

        for (did, claim_by, expires_at) in [
            ("did:key:zBootPast", now.saturating_sub(1), None),
            ("did:key:zBootLate", now + 600, Some(now + 600)),
        ] {
            let err = create_acl(
                &acl_ks,
                &audit,
                &keys_ks,
                &contexts_ks,
                &granter,
                grant(did, claim_by, expires_at),
                "test",
            )
            .await
            .expect_err("refused");
            assert!(matches!(err, AppError::Validation(_)), "{did}: {err:?}");
            assert!(get_acl_entry(&acl_ks, did).await.unwrap().is_none());
        }
    }

    /// VTI-ACL-053: an administrator whose own entry still carries `claimBy`
    /// writes no entry for another subject — not a grant, not an update, not
    /// a role change — until it rotates.
    #[tokio::test]
    async fn vti_acl_053_an_unclaimed_writer_writes_for_nobody_else() {
        let (_store, acl_ks, audit, contexts_ks, _dir) = fresh_store().await;
        let keys_ks = keys_ks_of(&_store);
        seed_contexts(&contexts_ks, &["ctx-a"]).await;
        let writer = "did:key:zUnclaimedWriter";
        store_acl_entry(
            &acl_ks,
            &AclEntry::new(writer, Role::Admin, "did:key:zEnroller")
                .with_claim_by(Some(now_epoch() + 600)),
        )
        .await
        .unwrap();
        let auth = super_admin(writer);
        seed_target(&acl_ks, "did:key:zOther", &["ctx-a"]).await;

        let err = create_acl(
            &acl_ks,
            &audit,
            &keys_ks,
            &contexts_ks,
            &auth,
            CreateAclParams {
                did: "did:key:zNewcomer".into(),
                role: Role::Reader,
                allowed_contexts: vec!["ctx-a".into()],
                ..Default::default()
            },
            "test",
        )
        .await
        .expect_err("an unclaimed writer cannot grant");
        assert!(
            matches!(&err, AppError::Forbidden(m) if m.contains("writerUnclaimed")),
            "{err:?}"
        );
        assert!(
            get_acl_entry(&acl_ks, "did:key:zNewcomer")
                .await
                .unwrap()
                .is_none()
        );

        let err = update_acl(
            &acl_ks,
            &audit,
            &contexts_ks,
            &auth,
            "did:key:zOther",
            UpdateAclParams {
                label: Some("renamed".into()),
                ..no_change()
            },
            "test",
        )
        .await
        .expect_err("an unclaimed writer cannot update another entry");
        assert!(
            matches!(&err, AppError::Forbidden(m) if m.contains("writerUnclaimed")),
            "{err:?}"
        );

        let err = change_role(
            &acl_ks,
            &audit,
            &auth,
            "did:key:zOther",
            "admin",
            "reader",
            None,
            "test",
        )
        .await
        .expect_err("an unclaimed writer cannot change another's role");
        assert!(
            matches!(&err, AppError::Forbidden(m) if m.contains("writerUnclaimed")),
            "{err:?}"
        );

        // Once rotated (claimBy cleared), the same entry writes again.
        vti_common::acl::modify_acl_entry(&acl_ks, writer, |e| {
            e.claim_by = None;
            Ok(())
        })
        .await
        .unwrap();
        create_acl(
            &acl_ks,
            &audit,
            &keys_ks,
            &contexts_ks,
            &auth,
            CreateAclParams {
                did: "did:key:zNewcomer".into(),
                role: Role::Reader,
                allowed_contexts: vec!["ctx-a".into()],
                ..Default::default()
            },
            "test",
        )
        .await
        .expect("a claimed writer grants");
    }

    /// VTI-ACL-053: an unclaimed bootstrap entry revokes, removes and ends the
    /// sessions of no other subject — it cannot remove the node's other
    /// administrators before it is claimed. Its own subject stays its to manage.
    #[tokio::test]
    async fn vti_acl_053_an_unclaimed_writer_removes_nobody_else() {
        let (_store, acl_ks, audit, contexts_ks, _dir) = fresh_store().await;
        seed_contexts(&contexts_ks, &["ctx-a"]).await;
        let writer = "did:key:zUnclaimedRemover";
        store_acl_entry(
            &acl_ks,
            &AclEntry::new(writer, Role::Admin, "did:key:zEnroller")
                .with_claim_by(Some(now_epoch() + 600)),
        )
        .await
        .unwrap();
        let auth = super_admin(writer);
        let other_admin = "did:key:zOtherAdministrator";
        store_acl_entry(&acl_ks, &AclEntry::new(other_admin, Role::Admin, "seed"))
            .await
            .unwrap();
        seed_target(&acl_ks, "did:key:zScoped", &["ctx-a"]).await;
        let unclaimed =
            |e: &AppError| matches!(e, AppError::Forbidden(m) if m.contains("writerUnclaimed"));

        let err = delete_acl(&acl_ks, &audit, &auth, other_admin, "test")
            .await
            .expect_err("an unclaimed writer cannot revoke another administrator");
        assert!(unclaimed(&err), "{err:?}");
        assert!(get_acl_entry(&acl_ks, other_admin).await.unwrap().is_some());
        assert!(
            vti_common::acl::get_revocation_record(&acl_ks, other_admin)
                .await
                .unwrap()
                .is_none(),
            "no revocation record is written"
        );

        let err = revoke_from_params(
            &acl_ks,
            &audit,
            &contexts_ks,
            &auth,
            "did:key:zScoped",
            UpdateAclParams {
                allowed_contexts: Some(Vec::new()),
                ..no_change()
            },
            "test",
        )
        .await
        .expect_err("an unclaimed writer cannot narrow another entry");
        assert!(unclaimed(&err), "{err:?}");

        let err = may_manage_subject(&acl_ks, &auth, other_admin)
            .await
            .expect_err("an unclaimed writer ends no other subject's sessions");
        assert!(unclaimed(&err), "{err:?}");
        assert!(may_manage_subject(&acl_ks, &auth, writer).await.unwrap());

        // Claimed, the same administrator removes as any other.
        vti_common::acl::modify_acl_entry(&acl_ks, writer, |e| {
            e.claim_by = None;
            Ok(())
        })
        .await
        .unwrap();
        assert!(
            may_manage_subject(&acl_ks, &auth, other_admin)
                .await
                .unwrap()
        );
        delete_acl(&acl_ks, &audit, &auth, other_admin, "test")
            .await
            .expect("a claimed administrator revokes");
    }

    /// VTI-ACL-053: deleting a context removes or narrows the entries acting
    /// in it, so an unclaimed bootstrap entry may not delete one that holds
    /// another subject's entry.
    #[tokio::test]
    async fn vti_acl_053_an_unclaimed_writer_deletes_no_context_holding_others() {
        let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
        crate::contexts::create_context(&state.contexts_ks, "ctx-x", "X")
            .await
            .unwrap();
        let writer = "did:key:zUnclaimedContextAdmin";
        store_acl_entry(
            &state.acl_ks,
            &AclEntry::new(writer, Role::Admin, "did:key:zEnroller")
                .with_claim_by(Some(now_epoch() + 600)),
        )
        .await
        .unwrap();
        seed_target(&state.acl_ks, "did:key:zMemberOfX", &["ctx-x"]).await;
        let delete = |auth: AuthClaims| {
            let state = state.clone();
            async move {
                let ks = crate::operations::keyspaces_from_app_state(&state);
                #[cfg(feature = "hcp")]
                let hcp = crate::operations::contexts::hcp_guard_for_tests(&state);
                let deletion = crate::operations::contexts::delete_context(
                    &ks,
                    &auth,
                    "ctx-x",
                    true,
                    "test",
                    #[cfg(feature = "webvh")]
                    None,
                    #[cfg(feature = "hcp")]
                    &hcp,
                );
                use crate::auth::standing::{ClaimsSource, with_dispatch};
                with_dispatch(&state, ClaimsSource::Unbacked, &auth, Vec::new(), deletion).await
            }
        };
        let err = delete(super_admin(writer)).await.expect_err("refused");
        assert!(format!("{err:?}").contains("writerUnclaimed"), "{err:?}");
        assert!(
            get_acl_entry(&state.acl_ks, "did:key:zMemberOfX")
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            crate::contexts::get_context(&state.contexts_ks, "ctx-x")
                .await
                .unwrap()
                .is_some()
        );
    }

    /// VTI-B173: concurrent creates of one DID. Each passed the absence check
    /// before either wrote, and the last write won; the create is one
    /// conditional write now, so exactly one lands.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn vti_b173_concurrent_creates_of_one_did_land_once() {
        let (_store, acl_ks, audit, contexts_ks, _dir) = fresh_store().await;
        let keys_ks = keys_ks_of(&_store);
        seed_contexts(&contexts_ks, &["ctx-a"]).await;
        let granter = seeded(&acl_ks, super_admin("did:key:zGranterB173")).await;
        let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(8));
        let racers: Vec<_> = (0..8)
            .map(|i| {
                let (acl_ks, audit, contexts_ks, granter, barrier) = (
                    acl_ks.clone(),
                    audit.clone(),
                    contexts_ks.clone(),
                    granter.clone(),
                    barrier.clone(),
                );
                let keys_ks = keys_ks.clone();
                tokio::spawn(async move {
                    barrier.wait().await;
                    create_acl(
                        &acl_ks,
                        &audit,
                        &keys_ks,
                        &contexts_ks,
                        &granter,
                        CreateAclParams {
                            attestation_grants: Vec::new(),
                            did: "did:key:zCreatedOnce".into(),
                            role: Role::Reader,
                            label: Some(format!("racer {i}")),
                            allowed_contexts: vec!["ctx-a".into()],
                            ..Default::default()
                        },
                        "test",
                    )
                    .await
                })
            })
            .collect();
        let mut created = Vec::new();
        for r in racers {
            match r.await.unwrap() {
                Ok(body) => created.push(body.label),
                Err(AppError::Conflict(_)) => {}
                Err(e) => panic!("unexpected error: {e:?}"),
            }
        }
        assert_eq!(created.len(), 1, "exactly one create lands");
        let stored = get_acl_entry(&acl_ks, "did:key:zCreatedOnce")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.label, created[0], "the stored entry is the winner's");
    }

    /// A swap presentation for the DID of `seed`, bound to `vta_did`.
    fn swap_presentation_for(seed: u8, vta_did: &str) -> (String, String) {
        let sk = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
        let (did, _) = crate::test_support::did_for_seed(seed);
        let pres = vta_sdk::protocols::acl_management::swap::build_swap_presentation(
            &sk,
            &did,
            vta_did,
            now_epoch(),
            300,
            None,
        );
        (did, pres)
    }

    /// VTI-B098: a declared newSubject that is not the verified holder is
    /// refused before the entry moves. It used to be refused after the move,
    /// so the caller was told "no" about a rotation already committed.
    #[tokio::test]
    async fn vti_b098_a_mismatched_new_subject_is_refused_before_the_entry_moves() {
        use affinidi_did_resolver_cache_sdk::config::DIDCacheConfigBuilder;
        let (_store, acl_ks, audit, _contexts_ks, _dir) = fresh_store().await;
        let (old_did, _) = crate::test_support::did_for_seed(0xD1);
        store_acl_entry(
            &acl_ks,
            &AclEntry::new(old_did.clone(), Role::Admin, "did:key:zEnroller")
                .with_contexts(vec!["ctx".into()]),
        )
        .await
        .unwrap();
        let auth = ctx_admin(&old_did, &["ctx"]);
        let vta_did = "did:key:zThisVta";
        let (new_did, pres) = swap_presentation_for(0xD2, vta_did);
        let resolver = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
            .await
            .unwrap();

        let err = swap_acl_to(
            &acl_ks,
            &audit,
            &keys_ks_of(&_store),
            &stands_alone(&auth),
            &pres,
            Some("did:key:zSomebodyElse"),
            &resolver,
            vta_did,
            "test",
        )
        .await
        .expect_err("a newSubject that is not the holder is refused");
        assert!(matches!(err, AppError::Validation(_)), "got {err:?}");
        assert!(
            get_acl_entry(&acl_ks, &old_did).await.unwrap().is_some(),
            "the caller's entry has not moved"
        );
        assert!(
            get_acl_entry(&acl_ks, &new_did).await.unwrap().is_none(),
            "nothing was written for the verified holder"
        );
    }

    /// VTI-B098: two rotations of one entry raced. The move is one
    /// compare-and-move, so exactly one lands and the entry exists once.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn vti_b098_concurrent_rotations_of_one_entry_move_it_once() {
        use affinidi_did_resolver_cache_sdk::config::DIDCacheConfigBuilder;
        let (_store, acl_ks, audit, _contexts_ks, _dir) = fresh_store().await;
        let keys_ks = keys_ks_of(&_store);
        let (old_did, _) = crate::test_support::did_for_seed(0xD3);
        store_acl_entry(
            &acl_ks,
            &AclEntry::new(old_did.clone(), Role::Admin, "did:key:zEnroller")
                .with_contexts(vec!["ctx".into()]),
        )
        .await
        .unwrap();
        let auth = ctx_admin(&old_did, &["ctx"]);
        let vta_did = "did:key:zThisVta";
        let resolver = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
            .await
            .unwrap();
        let candidates: Vec<(String, String)> = (0xD4..0xDC)
            .map(|seed| swap_presentation_for(seed, vta_did))
            .collect();

        let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(candidates.len()));
        let racers: Vec<_> = candidates
            .iter()
            .map(|(_, pres)| {
                let (acl_ks, audit, auth, resolver, pres, barrier) = (
                    acl_ks.clone(),
                    audit.clone(),
                    auth.clone(),
                    resolver.clone(),
                    pres.clone(),
                    barrier.clone(),
                );
                let keys_ks = keys_ks.clone();
                tokio::spawn(async move {
                    barrier.wait().await;
                    swap_acl(
                        &acl_ks,
                        &audit,
                        &keys_ks,
                        &stands_alone(&auth),
                        &pres,
                        &resolver,
                        vta_did,
                        "test",
                    )
                    .await
                })
            })
            .collect();
        let mut moved = 0;
        for r in racers {
            match r.await.unwrap() {
                Ok(_) => moved += 1,
                Err(AppError::NotFound(_) | AppError::Conflict(_)) => {}
                Err(e) => panic!("unexpected error: {e:?}"),
            }
        }
        assert_eq!(moved, 1, "exactly one rotation lands");
        assert!(get_acl_entry(&acl_ks, &old_did).await.unwrap().is_none());
        let mut held = 0;
        for (did, _) in &candidates {
            if get_acl_entry(&acl_ks, did).await.unwrap().is_some() {
                held += 1;
            }
        }
        assert_eq!(held, 1, "the entry exists under exactly one new DID");
    }

    // ── node-side claim rotation (VTI-CLT-014, VTI-CLT-025, VTI-CLT-029) ───

    const GRANTER: &str = "did:key:zClaimGranter";
    const EPHEMERAL: &str = "did:key:zClaimEphemeral";

    fn successor(did: &str, contexts: &[&str]) -> ClaimSuccessor {
        ClaimSuccessor {
            did: did.into(),
            role: Role::Admin,
            label: None,
            allowed_contexts: contexts.iter().map(|s| s.to_string()).collect(),
            capabilities: Vec::new(),
        }
    }

    /// An unrestricted, permanent granter enrols a bootstrap ephemeral scoped
    /// to `ctx-h` with a ten-minute claim window and a day's life, the way
    /// `pnm contexts create --admin-claim-by 10m --admin-expires 1d` does.
    /// Returns the ephemeral's claims.
    async fn marked_ephemeral(
        acl_ks: &KeyspaceHandle,
        audit: &vta_audit::SharedAuditSink,
        keys_ks: &KeyspaceHandle,
        contexts_ks: &KeyspaceHandle,
    ) -> AuthClaims {
        let granter = seeded(acl_ks, super_admin(GRANTER)).await;
        create_acl(
            acl_ks,
            audit,
            keys_ks,
            contexts_ks,
            &granter,
            CreateAclParams {
                attestation_grants: Vec::new(),
                did: EPHEMERAL.into(),
                role: Role::Admin,
                allowed_contexts: vec!["ctx-h".into()],
                claim_by: Some(now_epoch() + 600),
                expires_at: Some(now_epoch() + 86_400),
                ..Default::default()
            },
            "test",
        )
        .await
        .expect("the granter enrols the bootstrap ephemeral");
        ctx_admin(EPHEMERAL, &["ctx-h"])
    }

    /// A claim continues the subject, so the long-term entry keeps the
    /// bootstrap entry's `self` step-up requirement rather than shedding it,
    /// and the narrowing check passes it (VTI-ACL-002, VTI-ACL-053).
    #[tokio::test]
    async fn vti_acl_002_a_claim_rotation_keeps_the_step_up_requirement() {
        let (store, acl_ks, audit, contexts_ks, _dir) = fresh_store().await;
        seed_contexts(&contexts_ks, &["ctx-h"]).await;
        let eph = marked_ephemeral(&acl_ks, &audit, &keys_ks_of(&store), &contexts_ks).await;
        let mut marked = get_acl_entry(&acl_ks, EPHEMERAL).await.unwrap().unwrap();
        marked.step_up_require = Some(StepUpMode::SelfApprove);
        store_acl_entry(&acl_ks, &marked).await.unwrap();

        rotate_claim_onto(
            &acl_ks,
            &audit,
            &keys_ks_of(&store),
            &contexts_ks,
            &eph,
            successor("did:key:zSuccessorStepUp", &["ctx-h"]),
            "test",
            Some("ctx-h"),
        )
        .await
        .expect("the claim");
        let succ = get_acl_entry(&acl_ks, "did:key:zSuccessorStepUp")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(succ.step_up_require, Some(StepUpMode::SelfApprove));
        assert_eq!(succ.claim_by, None);
    }

    /// VTI-CLT-029: the bootstrap entry is claimed onto the successor once.
    /// It keeps its expiry, provenance and entry id, loses `claimBy`, and the
    /// ephemeral's row is gone; a second claim finds nothing to rotate.
    #[tokio::test]
    async fn vti_clt_029_a_claim_rotation_keeps_the_entry_and_clears_claim_by() {
        let (store, acl_ks, audit, contexts_ks, _dir) = fresh_store().await;
        seed_contexts(&contexts_ks, &["ctx-h"]).await;
        let eph = marked_ephemeral(&acl_ks, &audit, &keys_ks_of(&store), &contexts_ks).await;
        let marked = get_acl_entry(&acl_ks, EPHEMERAL).await.unwrap().unwrap();
        assert!(marked.is_unclaimed());

        let out = rotate_claim_onto(
            &acl_ks,
            &audit,
            &keys_ks_of(&store),
            &contexts_ks,
            &eph,
            successor("did:key:zSuccessor1", &["ctx-h"]),
            "test",
            Some("ctx-h"),
        )
        .await
        .expect("the one claim");
        assert_eq!(out.claim_by, None);
        let succ = get_acl_entry(&acl_ks, "did:key:zSuccessor1")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(succ.expires_at, marked.expires_at, "the expiry is kept");
        assert_eq!(succ.claim_by, None, "claimBy is cleared");
        assert_eq!(succ.created_by, marked.created_by, "provenance kept");
        assert_eq!(succ.created_at, marked.created_at);
        assert_eq!(succ.entry_id, marked.entry_id, "the writer identity moves");
        assert_eq!(succ.allowed_contexts, vec!["ctx-h".to_string()]);
        assert!(get_acl_entry(&acl_ks, EPHEMERAL).await.unwrap().is_none());
        assert!(
            audit_outcomes(&store, "acl.swap")
                .await
                .contains(&"success".to_string())
        );

        let err = rotate_claim_onto(
            &acl_ks,
            &audit,
            &keys_ks_of(&store),
            &contexts_ks,
            &eph,
            successor("did:key:zSuccessor2", &["ctx-h"]),
            "test",
            Some("ctx-h"),
        )
        .await
        .expect_err("a second claim");
        assert!(matches!(err, AppError::Forbidden(_)), "got {err:?}");
        assert!(
            get_acl_entry(&acl_ks, "did:key:zSuccessor2")
                .await
                .unwrap()
                .is_none()
        );
    }

    /// VTI-CLT-014: an entry with no claim window is not a bootstrap entry,
    /// and a lapsed one confers nothing — neither is claimed.
    #[tokio::test]
    async fn vti_clt_014_only_a_live_unclaimed_entry_is_claimed() {
        let (store, acl_ks, audit, contexts_ks, _dir) = fresh_store().await;
        seed_contexts(&contexts_ks, &["ctx-h"]).await;
        let eph = marked_ephemeral(&acl_ks, &audit, &keys_ks_of(&store), &contexts_ks).await;
        let marked = get_acl_entry(&acl_ks, EPHEMERAL).await.unwrap().unwrap();
        for (what, row) in [
            ("no claimBy", marked.clone().with_claim_by(None)),
            ("lapsed", marked.clone().with_claim_by(Some(1))),
        ] {
            store_acl_entry(&acl_ks, &row).await.unwrap();
            let err = rotate_claim_onto(
                &acl_ks,
                &audit,
                &keys_ks_of(&store),
                &contexts_ks,
                &eph,
                successor("did:key:zSuccessorX", &["ctx-h"]),
                "test",
                None,
            )
            .await
            .expect_err(what);
            assert!(matches!(err, AppError::Forbidden(_)), "{what}: {err:?}");
            assert!(
                get_acl_entry(&acl_ks, "did:key:zSuccessorX")
                    .await
                    .unwrap()
                    .is_none(),
                "{what}"
            );
        }
    }

    /// VTI-CLT-029, VTI-ACL-053: a claim rotation only narrows. A wider act
    /// scope, another role, a capped or room-scoped entry's authority lost,
    /// all refused; a narrower capability set is admitted.
    #[tokio::test]
    async fn vti_clt_029_a_claim_rotation_cannot_widen() {
        let (store, acl_ks, audit, contexts_ks, _dir) = fresh_store().await;
        seed_contexts(&contexts_ks, &["ctx-h", "ctx-other"]).await;
        let keys_ks = keys_ks_of(&store);
        let eph = marked_ephemeral(&acl_ks, &audit, &keys_ks, &contexts_ks).await;
        let wider = [
            ("another context", successor("did:key:zW1", &["ctx-other"])),
            ("unrestricted", successor("did:key:zW2", &[])),
            (
                "another role",
                ClaimSuccessor {
                    role: Role::Initiator,
                    ..successor("did:key:zW3", &["ctx-h"])
                },
            ),
        ];
        for (what, s) in wider {
            let did = s.did.clone();
            let err = rotate_claim_onto(
                &acl_ks,
                &audit,
                &keys_ks,
                &contexts_ks,
                &eph,
                s,
                "test",
                None,
            )
            .await
            .expect_err(what);
            assert!(matches!(err, AppError::Forbidden(_)), "{what}: {err:?}");
            assert!(get_acl_entry(&acl_ks, &did).await.unwrap().is_none());
        }
        assert!(
            get_acl_entry(&acl_ks, EPHEMERAL)
                .await
                .unwrap()
                .unwrap()
                .is_unclaimed(),
            "the bootstrap entry is untouched"
        );

        let narrowed = ClaimSuccessor {
            capabilities: vec![Capability::Sign],
            ..successor("did:key:zNarrow", &["ctx-h"])
        };
        rotate_claim_onto(
            &acl_ks,
            &audit,
            &keys_ks,
            &contexts_ks,
            &eph,
            narrowed,
            "test",
            None,
        )
        .await
        .expect("a narrowing is admitted");
        let succ = get_acl_entry(&acl_ks, "did:key:zNarrow")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(succ.capabilities, vec![Capability::Sign]);
    }

    /// Two concurrent claims of one bootstrap entry: exactly one lands.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_concurrent_double_claim_yields_one_success() {
        let (store, acl_ks, audit, contexts_ks, _dir) = fresh_store().await;
        seed_contexts(&contexts_ks, &["ctx-h"]).await;
        let keys_ks = keys_ks_of(&store);
        let eph = marked_ephemeral(&acl_ks, &audit, &keys_ks, &contexts_ks).await;
        let run = |did: &'static str| {
            let (acl_ks, audit, keys_ks, contexts_ks, eph) = (
                acl_ks.clone(),
                audit.clone(),
                keys_ks.clone(),
                contexts_ks.clone(),
                eph.clone(),
            );
            tokio::spawn(async move {
                rotate_claim_onto(
                    &acl_ks,
                    &audit,
                    &keys_ks,
                    &contexts_ks,
                    &eph,
                    successor(did, &["ctx-h"]),
                    "test",
                    None,
                )
                .await
            })
        };
        let (a, b) = (run("did:key:zRaceA"), run("did:key:zRaceB"));
        let results = [a.await.unwrap(), b.await.unwrap()];
        assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
    }

    // ── Lost updates: a write lands only on the rows its checks read ──────

    /// A hook that runs `f` once, the first time the window opens.
    fn once<F, Fut>(f: F) -> write_hook::Hook
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = ()> + Send + 'static,
    {
        let fired = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        std::sync::Arc::new(move || {
            let run = !fired.swap(true, std::sync::atomic::Ordering::SeqCst);
            let fut = run.then(&f);
            Box::pin(async move {
                if let Some(fut) = fut {
                    fut.await;
                }
            })
        })
    }

    /// An update whose caller is revoked between the authority check and the
    /// write writes nothing: the write is bound to the caller's row too.
    #[tokio::test]
    async fn an_update_whose_caller_is_revoked_meanwhile_writes_nothing() {
        let (_store, acl_ks, audit, contexts_ks, _dir) = fresh_store().await;
        seed_contexts(&contexts_ks, &["ctx-a"]).await;
        let target = "did:key:zTarget";
        seed_target(&acl_ks, target, &["ctx-a"]).await;
        let admin = seeded(&acl_ks, super_admin("did:key:zRoot")).await;

        let ks = acl_ks.clone();
        let revoke = once(move || {
            let ks = ks.clone();
            async move {
                crate::acl::delete_acl_entry(&ks, "did:key:zRoot")
                    .await
                    .unwrap()
            }
        });
        let mut params = no_change();
        params.label = Some("written by a revoked caller".into());
        let err = write_hook::BEFORE_WRITE
            .scope(
                revoke,
                update_acl(
                    &acl_ks,
                    &audit,
                    &contexts_ks,
                    &admin,
                    target,
                    params,
                    "test",
                ),
            )
            .await
            .expect_err("a revoked caller's update must not land");
        assert!(matches!(err, AppError::Forbidden(_)), "{err:?}");
        assert_ne!(
            get_acl_entry(&acl_ks, target)
                .await
                .unwrap()
                .unwrap()
                .label
                .as_deref(),
            Some("written by a revoked caller"),
            "nothing was written"
        );
    }

    /// A role change whose caller is revoked meanwhile writes nothing.
    #[tokio::test]
    async fn a_role_change_whose_caller_is_revoked_meanwhile_writes_nothing() {
        let (_store, acl_ks, audit, _contexts_ks, _dir) = fresh_store().await;
        let target = "did:key:zTarget";
        store_acl_entry(
            &acl_ks,
            &AclEntry::new(target, Role::Reader, "seed").with_contexts(vec!["ctx-a".into()]),
        )
        .await
        .unwrap();
        let admin = seeded(&acl_ks, super_admin("did:key:zRoot")).await;

        let ks = acl_ks.clone();
        let revoke = once(move || {
            let ks = ks.clone();
            async move {
                crate::acl::delete_acl_entry(&ks, "did:key:zRoot")
                    .await
                    .unwrap()
            }
        });
        let err = write_hook::BEFORE_WRITE
            .scope(
                revoke,
                change_role(
                    &acl_ks,
                    &audit,
                    &admin,
                    target,
                    "reader",
                    "initiator",
                    None,
                    "test",
                ),
            )
            .await
            .expect_err("a revoked caller's role change must not land");
        assert!(matches!(err, AppError::Forbidden(_)), "{err:?}");
        assert_eq!(
            get_acl_entry(&acl_ks, target).await.unwrap().unwrap().role,
            Role::Reader
        );
    }

    /// An update moves the version, so the entry's etag changes.
    #[tokio::test]
    async fn an_update_moves_the_version() {
        let (_store, acl_ks, audit, contexts_ks, _dir) = fresh_store().await;
        seed_contexts(&contexts_ks, &["ctx-a"]).await;
        let target = "did:key:zTarget";
        seed_target(&acl_ks, target, &["ctx-a"]).await;
        let admin = seeded(&acl_ks, super_admin("did:key:zRoot")).await;
        let before = get_acl_entry(&acl_ks, target).await.unwrap().unwrap();
        let mut params = no_change();
        params.label = Some("relabelled".into());
        update_acl(
            &acl_ks,
            &audit,
            &contexts_ks,
            &admin,
            target,
            params,
            "test",
        )
        .await
        .unwrap();
        let after = get_acl_entry(&acl_ks, target).await.unwrap().unwrap();
        assert_eq!(after.version, before.version + 1);
        assert_ne!(after.etag(), before.etag());
    }

    /// A delete is judged on the entry it removes: an entry widened past the
    /// caller's reach between the check and the delete is re-judged and kept.
    #[tokio::test]
    async fn a_delete_of_an_entry_widened_meanwhile_is_re_judged() {
        let (_store, acl_ks, audit, _contexts_ks, _dir) = fresh_store().await;
        let target = "did:key:zTarget";
        store_acl_entry(
            &acl_ks,
            &AclEntry::new(target, Role::Reader, "seed").with_contexts(vec!["ctx-a".into()]),
        )
        .await
        .unwrap();
        let caller = seeded(&acl_ks, ctx_admin("did:key:zCtxAdmin", &["ctx-a"])).await;

        let ks = acl_ks.clone();
        let widen = once(move || {
            let ks = ks.clone();
            async move {
                store_acl_entry(
                    &ks,
                    &AclEntry::new(target, Role::Reader, "seed")
                        .with_contexts(vec!["ctx-a".into(), "ctx-b".into()]),
                )
                .await
                .unwrap()
            }
        });
        let err = write_hook::BEFORE_WRITE
            .scope(widen, delete_acl(&acl_ks, &audit, &caller, target, "test"))
            .await
            .expect_err("the widened entry is beyond the caller now");
        assert!(matches!(err, AppError::Forbidden(_)), "{err:?}");
        assert!(get_acl_entry(&acl_ks, target).await.unwrap().is_some());
    }

    /// A delete whose caller is revoked meanwhile deletes nothing.
    #[tokio::test]
    async fn a_delete_whose_caller_is_revoked_meanwhile_deletes_nothing() {
        let (_store, acl_ks, audit, _contexts_ks, _dir) = fresh_store().await;
        let target = "did:key:zTarget";
        seed_target(&acl_ks, target, &["ctx-a"]).await;
        let admin = seeded(&acl_ks, super_admin("did:key:zRoot")).await;

        let ks = acl_ks.clone();
        let revoke = once(move || {
            let ks = ks.clone();
            async move {
                crate::acl::delete_acl_entry(&ks, "did:key:zRoot")
                    .await
                    .unwrap()
            }
        });
        let err = write_hook::BEFORE_WRITE
            .scope(revoke, delete_acl(&acl_ks, &audit, &admin, target, "test"))
            .await
            .expect_err("a revoked caller's delete must not land");
        assert!(matches!(err, AppError::Forbidden(_)), "{err:?}");
        assert!(get_acl_entry(&acl_ks, target).await.unwrap().is_some());
    }

    /// Hold a key record for `public_key` with `purpose`, as minting it would.
    async fn hold_key(
        keys_ks: &KeyspaceHandle,
        key_id: &str,
        public_key: &str,
        purpose: vta_sdk::keys::KeyPurpose,
    ) {
        let now = crate::clock::now();
        let record = crate::keys::KeyRecord {
            owner: None,
            owner_handle: None,
            key_id: key_id.into(),
            derivation_path: "m/26'/2'/1'/0'".into(),
            key_type: vta_sdk::keys::KeyType::Ed25519,
            status: vta_sdk::keys::KeyStatus::Active,
            public_key: public_key.into(),
            label: None,
            context_id: Some("ctx-h".into()),
            seed_id: None,
            exportable: None,
            origin: vta_sdk::keys::KeyOrigin::Derived,
            purpose: Some(purpose),
            created_at: now,
            updated_at: now,
        };
        keys_ks
            .insert(crate::keys::store_key(key_id), &record)
            .await
            .unwrap();
    }

    const VM_KEY: &str = "z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";

    /// VTI-KEY-021 at `acl/grant` (#3198): an entry for the `did:key` of a
    /// DID's verification method is refused before anything is written,
    /// whatever role it asks for, with an audited refusal; the same request for
    /// a key minted as an admin credential is granted.
    #[tokio::test]
    async fn vti_key_021_create_refuses_a_dids_verification_method_as_subject() {
        let (store, acl_ks, audit, contexts_ks, _dir) = fresh_store().await;
        seed_contexts(&contexts_ks, &["ctx-h"]).await;
        let keys_ks = keys_ks_of(&store);
        hold_key(
            &keys_ks,
            "did:webvh:QmS:registry.example#key-0",
            VM_KEY,
            vta_sdk::keys::KeyPurpose::DidVerificationMethod,
        )
        .await;
        let admin_mb = "z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH";
        let admin_did = format!("did:key:{admin_mb}#{admin_mb}");
        hold_key(
            &keys_ks,
            &admin_did,
            admin_mb,
            vta_sdk::keys::KeyPurpose::AdminCredential,
        )
        .await;
        let granter = seeded(&acl_ks, super_admin("did:key:zRoot021")).await;

        let subject = format!("did:key:{VM_KEY}");
        for role in [Role::Admin, Role::Reader] {
            let err = create_acl(
                &acl_ks,
                &audit,
                &keys_ks,
                &contexts_ks,
                &granter,
                CreateAclParams {
                    attestation_grants: Vec::new(),
                    did: subject.clone(),
                    role,
                    allowed_contexts: vec!["ctx-h".into()],
                    ..Default::default()
                },
                "test",
            )
            .await
            .expect_err("a DID's key is never a subject");
            assert!(
                matches!(&err, AppError::Validation(m) if m.contains("VTI-KEY-021")),
                "{err:?}"
            );
        }
        assert!(get_acl_entry(&acl_ks, &subject).await.unwrap().is_none());
        let rows = store
            .keyspace(crate::keyspaces::AUDIT)
            .unwrap()
            .prefix_iter_raw("log:")
            .await
            .unwrap();
        let denied = rows
            .iter()
            .filter_map(|(_, v)| {
                serde_json::from_slice::<vta_sdk::protocols::audit_management::list::AuditLogEntry>(
                    v,
                )
                .ok()
            })
            .filter(|r| {
                r.action == crate::operations::acl_subject::SUBJECT_REFUSED_ACTION
                    && r.outcome == "denied"
                    && r.resource.as_deref() == Some(subject.as_str())
            })
            .count();
        assert_eq!(denied, 2, "each refusal is audited");

        create_acl(
            &acl_ks,
            &audit,
            &keys_ks,
            &contexts_ks,
            &granter,
            CreateAclParams {
                attestation_grants: Vec::new(),
                did: admin_did.clone(),
                role: Role::Admin,
                allowed_contexts: vec!["ctx-h".into()],
                ..Default::default()
            },
            "test",
        )
        .await
        .expect("a did:key minted as an admin credential is granted");
    }

    /// VTI-KEY-021 at a claim rotation: the successor cannot be a DID's key
    /// either, and the bootstrap entry is left as it was.
    #[tokio::test]
    async fn vti_key_021_a_claim_successor_is_never_a_dids_key() {
        let (store, acl_ks, audit, contexts_ks, _dir) = fresh_store().await;
        seed_contexts(&contexts_ks, &["ctx-h"]).await;
        let keys_ks = keys_ks_of(&store);
        hold_key(
            &keys_ks,
            "did:webvh:QmS:registry.example#pre-rotation-0",
            VM_KEY,
            vta_sdk::keys::KeyPurpose::DidUpdate,
        )
        .await;
        let eph = marked_ephemeral(&acl_ks, &audit, &keys_ks, &contexts_ks).await;
        let subject = format!("did:key:{VM_KEY}");
        let err = rotate_claim_onto(
            &acl_ks,
            &audit,
            &keys_ks,
            &contexts_ks,
            &eph,
            successor(&subject, &["ctx-h"]),
            "test",
            None,
        )
        .await
        .expect_err("a DID's update key is never a successor");
        assert!(matches!(err, AppError::Validation(_)), "{err:?}");
        assert!(get_acl_entry(&acl_ks, &subject).await.unwrap().is_none());
        assert!(get_acl_entry(&acl_ks, EPHEMERAL).await.unwrap().is_some());
    }

    // ── revocation records (VTI-ACL-083 – VTI-ACL-089, #3248) ──────────

    const REVOKED_ADMIN: &str = "did:key:zRevokedContextAdmin";

    /// The granter enrols `REVOKED_ADMIN` as an admin of `ctx-h`, then revokes
    /// it — what `pnm bootstrap open --revoke-previous` does to the previous
    /// context administrator. Returns the granter's claims.
    async fn enrol_then_revoke(
        acl_ks: &KeyspaceHandle,
        audit: &vta_audit::SharedAuditSink,
        keys_ks: &KeyspaceHandle,
        contexts_ks: &KeyspaceHandle,
    ) -> AuthClaims {
        let granter = seeded(acl_ks, super_admin(GRANTER)).await;
        create_acl(
            acl_ks,
            audit,
            keys_ks,
            contexts_ks,
            &granter,
            CreateAclParams {
                attestation_grants: Vec::new(),
                did: REVOKED_ADMIN.into(),
                role: Role::Admin,
                allowed_contexts: vec!["ctx-h".into()],
                ..Default::default()
            },
            "test",
        )
        .await
        .expect("enrol");
        delete_acl(acl_ks, audit, &granter, REVOKED_ADMIN, "test")
            .await
            .expect("revoke");
        granter
    }

    async fn audit_outcomes(store: &Store, action: &str) -> Vec<String> {
        let rows = store.keyspace(crate::keyspaces::AUDIT).unwrap();
        rows.prefix_iter_raw("log:")
            .await
            .unwrap()
            .iter()
            .filter_map(|(_, v)| serde_json::from_slice::<serde_json::Value>(v).ok())
            .filter(|e| e["action"] == action)
            .map(|e| e["outcome"].as_str().unwrap_or_default().to_string())
            .collect()
    }

    /// VTI-ACL-083: the revoke operation writes the record, naming the
    /// revoker and the scope the entry reached.
    #[tokio::test]
    async fn vti_acl_083_revoking_an_entry_writes_its_revocation_record() {
        let (store, acl_ks, audit, contexts_ks, _dir) = fresh_store().await;
        seed_contexts(&contexts_ks, &["ctx-h"]).await;
        enrol_then_revoke(&acl_ks, &audit, &keys_ks_of(&store), &contexts_ks).await;
        assert!(
            get_acl_entry(&acl_ks, REVOKED_ADMIN)
                .await
                .unwrap()
                .is_none()
        );
        let record = vti_common::acl::get_revocation_record(&acl_ks, REVOKED_ADMIN)
            .await
            .unwrap()
            .expect("a revocation leaves a record");
        assert_eq!(
            record.scope,
            vti_common::acl::Reach::Contexts(["ctx-h".to_string()].into())
        );
        assert_eq!(record.revocations[0].revoked_by, GRANTER);
    }

    /// #3248, server side (VTI-ACL-086): a claim rotation onto a revoked key is
    /// refused, audited, and leaves the bootstrap entry authoritative and
    /// unclaimed. A fresh successor is then claimed as before.
    #[tokio::test]
    async fn vti_acl_086_a_claim_onto_a_revoked_successor_is_refused() {
        let (store, acl_ks, audit, contexts_ks, _dir) = fresh_store().await;
        seed_contexts(&contexts_ks, &["ctx-h"]).await;
        let keys_ks = keys_ks_of(&store);
        enrol_then_revoke(&acl_ks, &audit, &keys_ks, &contexts_ks).await;
        let eph = marked_ephemeral(&acl_ks, &audit, &keys_ks, &contexts_ks).await;

        let err = rotate_claim_onto(
            &acl_ks,
            &audit,
            &keys_ks,
            &contexts_ks,
            &eph,
            successor(REVOKED_ADMIN, &["ctx-h"]),
            "test",
            Some("ctx-h"),
        )
        .await
        .expect_err("a revoked successor");
        assert!(matches!(err, AppError::SubjectRevoked(_)), "got {err:?}");
        assert!(
            get_acl_entry(&acl_ks, REVOKED_ADMIN)
                .await
                .unwrap()
                .is_none()
        );
        let marked = get_acl_entry(&acl_ks, EPHEMERAL).await.unwrap().unwrap();
        assert!(marked.is_unclaimed(), "the claim window is not spent");
        assert!(
            audit_outcomes(&store, "acl.swap")
                .await
                .contains(&"failure".to_string())
        );

        rotate_claim_onto(
            &acl_ks,
            &audit,
            &keys_ks,
            &contexts_ks,
            &eph,
            successor("did:key:zFreshSuccessor", &["ctx-h"]),
            "test",
            Some("ctx-h"),
        )
        .await
        .expect("a freshly minted successor");
    }

    /// The live-entry refusal is unchanged: a successor that holds an entry is
    /// still a conflict, not a revocation.
    #[tokio::test]
    async fn a_claim_onto_a_live_subject_is_still_a_conflict() {
        let (store, acl_ks, audit, contexts_ks, _dir) = fresh_store().await;
        seed_contexts(&contexts_ks, &["ctx-h"]).await;
        let keys_ks = keys_ks_of(&store);
        let eph = marked_ephemeral(&acl_ks, &audit, &keys_ks, &contexts_ks).await;
        store_acl_entry(
            &acl_ks,
            &AclEntry::new("did:key:zLiveAdmin", Role::Admin, GRANTER)
                .with_contexts(vec!["ctx-h".into()]),
        )
        .await
        .unwrap();
        let err = rotate_claim_onto(
            &acl_ks,
            &audit,
            &keys_ks,
            &contexts_ks,
            &eph,
            successor("did:key:zLiveAdmin", &["ctx-h"]),
            "test",
            Some("ctx-h"),
        )
        .await
        .expect_err("a live successor");
        assert!(matches!(err, AppError::Conflict(_)), "got {err:?}");
    }

    /// VTI-ACL-086 through the grant: refused, audited as refused, nothing
    /// written. The same subject in an unrelated context is not barred.
    #[tokio::test]
    async fn vti_acl_086_a_grant_to_a_revoked_subject_is_refused_and_audited() {
        let (store, acl_ks, audit, contexts_ks, _dir) = fresh_store().await;
        seed_contexts(&contexts_ks, &["ctx-h", "ctx-other"]).await;
        let keys_ks = keys_ks_of(&store);
        let granter = enrol_then_revoke(&acl_ks, &audit, &keys_ks, &contexts_ks).await;

        let grant = |ctx: &str| CreateAclParams {
            attestation_grants: Vec::new(),
            did: REVOKED_ADMIN.into(),
            role: Role::Admin,
            allowed_contexts: vec![ctx.into()],
            ..Default::default()
        };
        let err = create_acl(
            &acl_ks,
            &audit,
            &keys_ks,
            &contexts_ks,
            &granter,
            grant("ctx-h"),
            "test",
        )
        .await
        .expect_err("re-enrolment in the revoked scope");
        assert!(matches!(err, AppError::SubjectRevoked(_)), "got {err:?}");
        assert!(
            get_acl_entry(&acl_ks, REVOKED_ADMIN)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            audit_outcomes(&store, "acl.create")
                .await
                .contains(&"refused".to_string())
        );

        create_acl(
            &acl_ks,
            &audit,
            &keys_ks,
            &contexts_ks,
            &granter,
            grant("ctx-other"),
            "test",
        )
        .await
        .expect("an unrelated context is not barred");
    }
}
