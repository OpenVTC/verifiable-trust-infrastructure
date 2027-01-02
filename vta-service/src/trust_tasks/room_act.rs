//! Acting **as** the member — `rooms/keys/act` 0.8 to 0.12, and `rooms/keys/seal` 0.2 and
//! 0.3. No earlier `act` is served. Act 0.12 (trust-tasks-tf #1040) adds `rooms/watch/0.1`
//! for a client with an address of its own. Every client in this workspace sends act 0.10 and seal
//! 0.2; `pnm-browser-plugin` sends act 0.8, which keeps its own table until the plugin moves,
//! and 0.9 stays served for a client not yet moved. Act 0.11 and seal 0.3 (trust-tasks-tf
//! #1027) are served for a client writing messages, replies and reactions.
//!
//! The member's own client (a `pnm` session, a wallet extension, a phone) holds no key of
//! the persona the room admitted. These two tasks are how it writes and reads as that
//! persona anyway: `act` completes a host-bound room request as the member and hands it
//! back to send; `seal` 0.2 under `signAsPrincipal` signs a record body as the member
//! before sealing it. The orchestration is [`crate::operations::room_act`].
//!
//! # Who may ask
//!
//! **The entitlement is acting as the member** — being, or being the client of, this VTA's
//! own principal. Three gates, in order:
//!
//! 1. **Capability**: [`Capability::RoomPresent`] for `act` (it mints a presentation),
//!    [`Capability::RoomOpen`] for `seal` (as 0.1).
//! 2. **Not a delegate** ([`is_delegate`]). Both specifications refuse, with the standard
//!    `permissionDenied`, a caller to which the member delegated narrower standing: an
//!    agent presents under its own identifier (`rooms/keys/present`) and signs its own
//!    bodies. This VTA tells such a party by what its grantor set: only an `admin` entry
//!    is the principal's own client; any narrower role is a delegate, and so is an entry
//!    that registered itself as an AI agent or a mediator. The self-declared consumer kind
//!    can make an entry a delegate, never undo it. The gate is decided for the member the
//!    request acts as ([`require_not_delegate_as`]): a delegate is admitted only when that
//!    member is its own authenticated DID ([`acts_as_itself`]) — a persona this VTA holds
//!    for the caller itself, which is nobody's delegate. Acting as any other member stays
//!    refused, whatever the role or kind. `act` asks a delegate to name itself as `issuer`.
//! 3. **Persona**: the member acted as is a persona the caller may act as
//!    ([`crate::operations::persona`]) — a DID this VTA holds in a context the caller acts
//!    in — holding the room's credentials.
//!
//! # The subject (0.2 onward)
//!
//! From 0.2 `subjectPath` is `/document/issuer`: the member, never the room. Where `issuer`
//! is absent (a type that names a room, a caller who may act as exactly one of its
//! members) the subject is the member recipient item 2 resolves — [`act_subject`] for the
//! policy gate, which runs before this handler, and the completed document's `issuer` for
//! the audit row.
//!
//! # A community's types (0.3 onward)
//!
//! A member's reply to a community's offer of a room, and its record of the member's
//! admissions ([`room_act::COMMUNITY_TYPES_0_8`]), signed as the DID the offer is addressed to. No presentation is inserted and no
//! room credential is required — the member is not in the room yet — so the member is the
//! named `issuer`, acted as only where this VTA holds a key its DID document lists for
//! `authentication` and the caller may act as it (recipient item 2b). An acceptance's
//! `keyPackage` is completed only when this VTA minted it for that room and member and still
//! holds its private half (item 10, `keyPackageNotHeld`): a KeyPackage minted anywhere else
//! would become the member's leaf with keys somebody else holds.
//!
//! # The widened table (0.7, 0.8)
//!
//! 0.8 completes 0.6's host-bound types and the newer versions 0.7 adds, and the room's
//! retention requests as `admin` with a presentation ([`room_act::ACT_TABLE_0_8`]).

use serde_json::Value;
use trust_tasks_rs::TrustTask;
use vti_common::acl::{Capability, ConsumerKind, Role, ServiceKind};
use vti_common::error::AppError;

use crate::audit;
use crate::auth::AuthClaims;
use crate::operations::room_act;
use crate::operations::{room_groups, room_member, room_oracle};
use crate::server::AppState;

use super::helpers::{
    TRANSPORT_TRUST_TASK, TrustTaskOutcome, app_error_to_reject, malformed_request_response,
    parse_payload, reject_declared, reject_with, reject_with_code, success_response,
};
use super::room_group::declared;

/// How old a document's `issuedAt` may be when it is completed. A document is signed to be
/// sent now (`rooms/keys/act/0.2` recipient item 8), and a host applies its own window on
/// top of this one.
const MAX_AGE: std::time::Duration = std::time::Duration::from_mins(5);

/// How far ahead of this VTA's clock an `issuedAt` may be — clock skew, not scheduling.
const MAX_SKEW: std::time::Duration = std::time::Duration::from_mins(2);

/// Whether the caller is a party the member delegated to, rather than the member's own
/// client.
///
/// Decided from what the **grantor** set on the caller's stored ACL entry, never from what
/// the caller says about itself. The member's own client is an `admin` entry: the role
/// that administers the member's contexts, so one that already stands for the member
/// there. Every other role (`initiator`, `application`, `reader`, `monitor`) is standing
/// the member delegated narrower than its own, which is what both specifications mean by
/// a delegate.
///
/// The consumer kind the caller declared at `device/register` can only add to that: an
/// entry registered as an AI agent or a mediator is a delegate whatever its role. It is
/// never read the other way — the kind is written by the subject itself (a row that never
/// registered carries the default `Service { Daemon }`), so declaring itself a daemon must
/// not turn an agent into the member.
///
/// The stored entry's role is preferred to the token's, so a role narrowed since sign-in
/// counts at once; with no stored entry (claims made on the host, or that confer nothing)
/// the claims' role decides, and a caller whose entry is gone is refused. A store error refuses: being unable to tell is not evidence
/// of being the member.
pub(super) async fn is_delegate(state: &AppState, auth: &AuthClaims) -> Result<bool, AppError> {
    let entry = vti_common::acl::get_acl_entry(&state.acl_ks, &auth.did).await?;
    crate::auth::standing::require_entry(auth, entry.as_ref())?;
    Ok(match entry {
        Some(e) => delegate_by(&e.role, &e.kind),
        None => delegate_by(&auth.role, &ConsumerKind::default()),
    })
}

/// [`is_delegate`]'s rule: anything but `admin` is narrower standing, and a self-declared
/// AI agent or mediator is a delegate whatever its role.
fn delegate_by(role: &Role, kind: &ConsumerKind) -> bool {
    let declared_delegate = matches!(
        kind,
        ConsumerKind::Service {
            service_kind: ServiceKind::AiAgent | ServiceKind::Mediator
        }
    );
    *role != Role::Admin || declared_delegate
}

/// `permissionDenied` for a delegate, in the words both specifications use.
fn refuse_delegate(doc: &TrustTask<Value>) -> TrustTaskOutcome {
    reject_with(
        doc,
        trust_tasks_rs::RejectReason::PermissionDenied {
            reason: "a delegate presents under its own identifier: use rooms/keys/present, \
                     and sign your own record bodies"
                .into(),
        },
    )
}

/// Whether the member a request acts as is the caller itself: the DID the transport
/// authenticated, compared exactly as every other "is this the caller" check here compares
/// it.
///
/// Such a caller is not standing in for anybody. The specifications refuse "a caller to
/// which the principal has delegated narrower standing" (`rooms/keys/profile/write/0.1`,
/// `rooms/keys/act/0.12` Recipient item 3, `rooms/keys/seal/0.3` Recipient item 2,
/// `rooms/keys/watch/0.2` Recipient item 1); a party writing as its own DID, with its own
/// key holder, is the case those texts leave open — "it writes a profile, if at all, as its
/// own author with its own key holder, never as the principal". Nobody delegated anything
/// to it, so no grantor-set role or self-declared kind can make it a delegate of itself.
///
/// An empty member never matches: a request whose member cannot be resolved is decided by
/// the delegate rule, which refuses a delegate.
pub(super) fn acts_as_itself(auth: &AuthClaims, member: &str) -> bool {
    !member.is_empty() && member == auth.did
}

/// The delegate gate as an outcome, for a request that acts as no particular member or as
/// one not yet resolved: a delegate is refused.
pub(super) async fn require_not_delegate(
    state: &AppState,
    auth: &AuthClaims,
    doc: &TrustTask<Value>,
) -> Result<(), TrustTaskOutcome> {
    if caller_is_delegate(state, auth).await {
        Err(refuse_delegate(doc))
    } else {
        Ok(())
    }
}

/// The delegate gate for a request acting as `member`, the member it has already resolved
/// (named, or the one persona the caller may act as). A delegate passes only when `member`
/// is the caller's own authenticated DID ([`acts_as_itself`]); acting as anybody else —
/// the principal, another persona, a member it could not resolve — is refused exactly as
/// before, whatever its role or declared kind.
pub(super) async fn require_not_delegate_as(
    state: &AppState,
    auth: &AuthClaims,
    doc: &TrustTask<Value>,
    member: &str,
) -> Result<(), TrustTaskOutcome> {
    if acts_as_itself(auth, member) {
        return Ok(());
    }
    require_not_delegate(state, auth, doc).await
}

/// [`is_delegate`], failing closed: a store error counts as a delegate.
pub(super) async fn caller_is_delegate(state: &AppState, auth: &AuthClaims) -> bool {
    match is_delegate(state, auth).await {
        Ok(d) => d,
        Err(e) => {
            tracing::error!(error = %e, did = %auth.did, "could not read the caller's ACL entry; refusing");
            true
        }
    }
}

/// [`require_not_delegate_as`], for a caller whose delegate standing is already known.
#[allow(clippy::result_large_err)]
fn admit_as(
    delegate: bool,
    auth: &AuthClaims,
    doc: &TrustTask<Value>,
    member: &str,
) -> Result<(), TrustTaskOutcome> {
    if delegate && !acts_as_itself(auth, member) {
        Err(refuse_delegate(doc))
    } else {
        Ok(())
    }
}

/// Whether this VTA holds group state for `room_id` for any member it serves — including a
/// row from before per-member keying.
async fn holds_any_group(state: &AppState, room_id: &str) -> Result<bool, AppError> {
    let groups = &state.room_groups_ks;
    Ok(!room_groups::holders(groups, room_id).await?.is_empty()
        || room_groups::legacy_group(groups, room_id).await?.is_some())
}

/// The subject of a `rooms/keys/act/0.2` request, for a policy evaluated before the
/// handler runs: the value at `subjectPath` (`/document/issuer`) when it is set, and
/// otherwise the member recipient item 2 resolves — the one member of the document's room
/// the caller may act as (act 0.2 *The subject*).
///
/// `None` only where item 2 resolves no member, and so the handler refuses the request
/// (`notAMember`, `principalAmbiguous`) before anything is completed: nothing is done as
/// a subject-less request.
pub(super) async fn act_subject(
    state: &AppState,
    auth: &AuthClaims,
    payload: &Value,
) -> Option<String> {
    let document = payload.get("document")?;
    if let Some(issuer) = document.get("issuer").and_then(Value::as_str) {
        return Some(issuer.to_string());
    }
    let room_id = document
        .get("payload")
        .and_then(|p| p.get("roomId"))
        .and_then(Value::as_str)?;
    match room_oracle::principals(state, auth, room_id).await {
        Ok(candidates) if candidates.len() == 1 => candidates.into_iter().next().map(|p| p.did),
        Ok(_) => None,
        Err(e) => {
            tracing::warn!(error = %e, "could not resolve the rooms/keys/act subject for the policy gate");
            None
        }
    }
}

/// `rooms/keys/act/0.8`: 0.6's request and response, with the table widened by 0.7
/// (`vtc/rooms/offers/list/0.4`, `rooms/records/put/0.3`, `rooms/records/list/0.3`–`0.5`,
/// `rooms/info/0.2`–`0.3`, `rooms/epoch/chain/0.2`) and 0.8 (`rooms/records/prune/0.1`
/// and `0.2`, `rooms/records/retention/set/0.1`, each `admin` with a presentation).
pub(super) async fn handle_act_v0_8(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    handle_act(
        state,
        auth,
        doc,
        room_act::actable_0_8,
        room_act::is_community_type_0_8,
    )
    .await
}

/// `rooms/keys/act/0.9`: 0.8, with `rooms/records/put/0.4` in the table, so a member
/// writes an open room's file record (trust-tasks-tf #990).
pub(super) async fn handle_act_v0_9(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    handle_act(
        state,
        auth,
        doc,
        room_act::actable_0_9,
        room_act::is_community_type_0_8,
    )
    .await
}

/// `rooms/keys/act/0.10`: 0.9, with `vtc/rooms/memberships/list/0.2` among the community
/// types, so a member reads where each of the community's rooms stands — archived,
/// scheduled for removal, removed — and which of their admissions are `suspended`.
pub(super) async fn handle_act_v0_10(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    handle_act(
        state,
        auth,
        doc,
        room_act::actable_0_10,
        room_act::is_community_type_0_10,
    )
    .await
}

/// `rooms/keys/act/0.11`: 0.10, with `rooms/records/put/0.5` (`write`) and
/// `rooms/records/list/0.6` and `rooms/records/get/0.3` (`read`) in the table, so a member
/// writes a message or a reply to an open room and reads what its readers' rules need
/// (trust-tasks-tf #1027). Completed exactly as their predecessors are: the `cleartext` is
/// signed unaltered, and neither its new members nor the room's `recordMembers` are checked
/// here — that is the writer's rule (put/0.5 Producer item 11).
pub(super) async fn handle_act_v0_11(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    handle_act(
        state,
        auth,
        doc,
        room_act::actable_0_11,
        room_act::is_community_type_0_10,
    )
    .await
}

/// `rooms/keys/act/0.12`: 0.11, with `rooms/watch/0.1` (`read`) in the table, for a client
/// that receives at an address of its own (trust-tasks-tf #1040). Completed as a listing is:
/// the recipient does not read, check or change `address`, `sinceVersion` or `leaseSeconds`
/// (Recipient item 6). Which DID the address may be binds the producer alone (Producer
/// item 6), and is checked by the client (`pnm rooms watch --via-host`).
pub(super) async fn handle_act_v0_12(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    handle_act(
        state,
        auth,
        doc,
        room_act::actable_0_12,
        room_act::is_community_type_0_10,
    )
    .await
}

/// `rooms/keys/act/0.13`: 0.12, its `principal` and the completed document's `issuer`
/// admitting a 4,096-character DID (trust-tasks-tf #1552) — the one version that acts as a
/// member whose DID is an ML-DSA-65 or -87 `did:key`. Same table as 0.12.
pub(super) async fn handle_act_v0_13(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    handle_act(
        state,
        auth,
        doc,
        room_act::actable_0_12,
        room_act::is_community_type_0_10,
    )
    .await
}

/// One `rooms/keys/act` request, against the closed table of the version it names
/// (Recipient item 1). 0.11 extends 0.10, which extends 0.9 and 0.8 — the same request,
/// response and error codes — so all are read and answered as 0.13's types; only the tables
/// differ, and the bound on the principal's DID: 2,048 characters before 0.13, 4,096 at it
/// (trust-tasks-tf #1552). A principal longer than the version admits is refused before
/// anything is signed as it, never answered with what the version's schema cannot carry.
async fn handle_act(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
    actable: fn(&str) -> Option<Option<&'static str>>,
    community: fn(&str) -> bool,
) -> TrustTaskOutcome {
    use vti_specs::rooms::keys::act::v0_13 as spec;

    let principal_max = if doc.type_uri.to_string().split('#').next()
        == Some(vta_sdk::trust_tasks::TASK_ROOMS_KEYS_ACT_0_13)
    {
        super::room_did_bound::ROOM_DID_MAX_CHARS
    } else {
        super::room_did_bound::ROOM_DID_MAX_CHARS_BEFORE_1552
    };
    let too_long = |did: &str| {
        (!super::room_did_bound::fits(did, principal_max)).then(|| {
            super::room_did_bound::refuse_too_long(
                &doc,
                "member to act as",
                did,
                principal_max,
                vta_sdk::trust_tasks::TASK_ROOMS_KEYS_ACT_0_13,
            )
        })
    };

    if let Err(r) = super::helpers::require_capability(
        state,
        auth,
        &doc,
        Capability::RoomPresent,
        "completing a room request as its member",
    )
    .await
    {
        return r;
    }
    // Item 3, decided once the member is resolved (item 2): a delegate is refused unless the
    // member it acts as is itself ([`admit_as`]).
    let delegate = caller_is_delegate(state, auth).await;

    let req: spec::Payload = match parse_payload(&doc) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    // A delegate names itself as `issuer` or is refused here, before the table, the room or
    // any persona is looked at — as every delegate was before it could act as itself. Item
    // 2 then resolves exactly that member or refuses, and [`admit_as`] checks the resolved
    // member again before anything is signed.
    if delegate
        && !req
            .document
            .issuer
            .as_ref()
            .is_some_and(|i| acts_as_itself(auth, i.as_str()))
    {
        return refuse_delegate(&doc);
    }
    // The document as the client sent it. Every member but `issuer`, `payload.presentation`
    // and `proof` goes back byte for byte (item 6) — re-serialising the typed form would
    // rewrite the timestamps the client chose.
    let mut document = doc.payload.get("document").cloned().unwrap_or(Value::Null);

    // Item 1: the closed table, before anything is resolved. The community types are in it
    // too, with no action: they take no presentation.
    let type_uri = req.document.type_.as_str();
    let offer = community(type_uri);
    let Some(action) = (if offer { Some(None) } else { actable(type_uri) }) else {
        return reject_with_code(
            &doc,
            declared(spec::error_codes::TYPE_NOT_ACTABLE),
            format!("`{type_uri}` is not a room request this VTA completes as a member"),
            Some(serde_json::json!({ "type": type_uri })),
        );
    };

    // Item 8: signed to be sent now, and never over a presentation somebody else chose.
    let now = crate::clock::now();
    // As instants, whatever offset the completed document spells them in.
    let issued_at = req.document.issued_at.system_time();
    if issued_at < crate::clock::sub(now, MAX_AGE) || issued_at > crate::clock::add(now, MAX_SKEW) {
        return malformed_request_response(format!(
            "the document was issued at {}; a document is completed to be sent now",
            crate::clock::rfc3339_offset(issued_at)
        ));
    }
    if req
        .document
        .expires_at
        .as_ref()
        .is_some_and(|t| t.system_time() <= now)
    {
        return malformed_request_response("the document has already expired".into());
    }
    if req.document.payload.contains_key("presentation") {
        return malformed_request_response(
            "the document already carries a presentation; the member's own is inserted here".into(),
        );
    }

    let issuer = req.document.issuer.as_ref().map(|i| i.as_str().to_string());
    let room_id = req
        .document
        .payload
        .get("roomId")
        .and_then(Value::as_str)
        .map(str::to_string);

    // Item 9: a mint for a room whose group this VTA holds — for ANY member it serves — is
    // refused before anyone is resolved. On a sealed room the epoch advances only with a
    // group commit, which the caller cannot make, and a host that minted anyway would leave
    // every member's key holder an epoch behind. Open rooms (no group) still mint.
    if room_act::bare_type(type_uri)
        == <vti_specs::rooms::epoch::mint::v0_1::Payload as trust_tasks_rs::Payload>::TYPE_URI
        && let Some(room_id) = &room_id
    {
        let held = match holds_any_group(state, room_id).await {
            Ok(h) => h,
            Err(e) => return app_error_to_reject(&doc, e),
        };
        if held {
            return reject_declared(
                &doc,
                spec::error_codes::SEALED_ROOM_MINT,
                format!(
                    "room `{room_id}` is sealed here: its epoch advances only with a group \
                     commit. Renew it from the owner's key holder with `pnm rooms owner \
                     group-renew` (rooms/owner/group/renew)"
                ),
            );
        }
    }

    // Item 2: whom to act as.
    let completed = match &room_id {
        // Item 2b: the offer types, before any room credential is looked for — the member
        // is not in the room yet.
        _ if offer => {
            match complete_offer(
                state,
                auth,
                &doc,
                delegate,
                type_uri,
                issuer,
                room_id.as_deref(),
                document,
            )
            .await
            {
                Ok(c) => Ok(c),
                Err(refused) => return refused,
            }
        }
        Some(room_id) => {
            let candidates = match room_oracle::principals(state, auth, room_id).await {
                Ok(c) => c,
                Err(e) => return app_error_to_reject(&doc, e),
            };
            let principal = match (&issuer, candidates.len()) {
                (Some(named), _) => match candidates.into_iter().find(|p| &p.did == named) {
                    Some(p) => p,
                    None => {
                        return reject_with_code(
                            &doc,
                            declared(spec::error_codes::ISSUER_NOT_PRINCIPAL),
                            format!("`{named}` is not a member of room `{room_id}` you may act as"),
                            Some(serde_json::json!({ "issuer": named })),
                        );
                    }
                },
                (None, 0) => {
                    return reject_declared(
                        &doc,
                        spec::error_codes::NOT_A_MEMBER,
                        format!(
                            "this VTA holds no credential issued by room `{room_id}` to a member \
                             you may act as"
                        ),
                    );
                }
                (None, 1) => candidates.into_iter().next().expect("one candidate"),
                (None, n) => {
                    return reject_declared(
                        &doc,
                        spec::error_codes::PRINCIPAL_AMBIGUOUS,
                        format!(
                            "you may act as {n} members of room `{room_id}`; name the one you \
                             mean in the document's `issuer`"
                        ),
                    );
                }
            };
            // Item 3: the member resolved, before anything is minted or signed.
            if let Err(r) = admit_as(delegate, auth, &doc, &principal.did) {
                return r;
            }
            if let Some(r) = too_long(&principal.did) {
                return r;
            }

            // Item 4: exactly the table's action, and only if the member holds it.
            if let Some(action) = action {
                match principal.confers(action) {
                    Ok(true) => {}
                    Ok(false) => {
                        return reject_with_code(
                            &doc,
                            declared(spec::error_codes::ACTION_NOT_HELD),
                            format!(
                                "the member's credentials for room `{room_id}` do not confer \
                                 `{action}`"
                            ),
                            Some(serde_json::json!({ "action": action })),
                        );
                    }
                    Err(e) => return app_error_to_reject(&doc, e),
                }
            }
            room_act::complete_as(state, auth, &principal, room_id, document, action).await
        }
        // A document that names no room — a download chunk, an upload's commit or abort —
        // takes no presentation; its authority is the transfer the member's own request
        // opened. With no room to resolve against, the member must be named (0.2 recipient
        // item 2a): `issuer` if this VTA holds its keys and the caller may act as it, and
        // never a member picked here — not the only one held, not one inferred from the
        // transfer id. The transfer belongs to whoever opened it, which only the client
        // knows.
        None => {
            if action.is_some() {
                return malformed_request_response(format!(
                    "a `{type_uri}` request names its `roomId`"
                ));
            }
            let Some(named) = issuer else {
                return reject_declared(
                    &doc,
                    spec::error_codes::PRINCIPAL_AMBIGUOUS,
                    "the document names no room, so the member to act as cannot be resolved \
                     from it; name the member in the document's `issuer`",
                );
            };
            // Item 3, for the member item 2a names.
            if let Err(r) = admit_as(delegate, auth, &doc, &named) {
                return r;
            }
            if let Some(r) = too_long(&named) {
                return r;
            }
            if crate::operations::persona::persona_key_for(
                crate::operations::persona::PersonaStores::from_state(state),
                auth,
                &named,
                crate::operations::persona::Relationship::Authentication,
            )
            .await
            .map(|k| k.is_none())
            .unwrap_or(true)
            {
                return reject_with_code(
                    &doc,
                    declared(spec::error_codes::ISSUER_NOT_PRINCIPAL),
                    format!("`{named}` is not a member you may act as"),
                    Some(serde_json::json!({ "issuer": named })),
                );
            }
            if let Err(e) = room_act::check_schema(&document) {
                return app_error_to_reject(&doc, e);
            }
            room_act::sign_as(state, auth, &named, std::mem::take(&mut document))
                .await
                .map(|document| room_act::Completed {
                    document,
                    expires_at: None,
                })
        }
    };
    let completed = match completed {
        Ok(c) => c,
        Err(e) => return app_error_to_reject(&doc, e),
    };
    let principal = completed.document["issuer"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    // An offer's issuer is checked here, once completed: never answered beyond the bound.
    if let Some(r) = too_long(&principal) {
        return r;
    }

    // The type and room, never the payload (spec *Retention*). At 0.2 the row's resource
    // is the subject — the member item 2 resolved, whom the completed document names as
    // `issuer` — and the room, where the type names one, goes beside the type.
    let bare = room_act::bare_type(type_uri);
    let resource = Some(principal.clone());
    let detail = match &room_id {
        Some(room) => format!("type={bare} roomId={room}"),
        None => format!("type={bare}"),
    };
    if let Err(e) = audit::record_with_detail(
        &state.audit_sink,
        "rooms.keys.act",
        &auth.did,
        resource.as_deref(),
        "success",
        Some(TRANSPORT_TRUST_TASK),
        None,
        Some(&detail),
    )
    .await
    {
        tracing::error!(error = %e, "failed to record a rooms/keys/act audit entry");
    }

    let mut response = serde_json::json!({
        "principal": principal,
        "document": completed.document,
    });
    if let Some(expires) = completed.expires_at {
        response["expiresAt"] = Value::String(expires);
    }
    let checked = serde_json::from_value::<spec::Response>(response).and_then(serde_json::to_value);
    match checked {
        Ok(r) => success_response(&doc, r),
        Err(e) => app_error_to_reject(
            &doc,
            AppError::Internal(format!(
                "the completed response does not fit its schema: {e}"
            )),
        ),
    }
}

/// Complete one of the offer types as its `issuer` — `rooms/keys/act/0.3` (and 0.4)
/// recipient items 2b and 10. `Err` is the refusal to answer with.
#[allow(clippy::too_many_arguments)]
async fn complete_offer(
    state: &AppState,
    auth: &AuthClaims,
    doc: &TrustTask<Value>,
    delegate: bool,
    type_uri: &str,
    issuer: Option<String>,
    room_id: Option<&str>,
    document: Value,
) -> Result<room_act::Completed, TrustTaskOutcome> {
    use vti_specs::rooms::keys::act::v0_13::error_codes as codes;

    // Item 2b: the named `issuer`, never one picked for the caller — not the only persona
    // held, not one inferred from the offer.
    let Some(named) = issuer else {
        return Err(reject_declared(
            doc,
            codes::PRINCIPAL_AMBIGUOUS,
            "a reply to a community's offer is signed as the DID the offer is addressed to: \
             name it in the document's `issuer`",
        ));
    };
    // Item 3, for the member item 2b names.
    admit_as(delegate, auth, doc, &named)?;
    // A key `issuer`'s DID document lists for `authentication`, which the caller may act as.
    // No room credential is asked for: whether `issuer` is the party the offer names is the
    // community's check, against the proof.
    let held = crate::operations::persona::persona_key_for(
        crate::operations::persona::PersonaStores::from_state(state),
        auth,
        &named,
        crate::operations::persona::Relationship::Authentication,
    )
    .await
    .map(|k| k.is_some())
    .unwrap_or(false);
    if !held {
        return Err(reject_with_code(
            doc,
            declared(codes::ISSUER_NOT_PRINCIPAL),
            format!(
                "this VTA holds no key `{named}` lists for `authentication` that you may act as, \
                 so it cannot reply to an offer as that DID"
            ),
            Some(serde_json::json!({ "issuer": named })),
        ));
    }

    // Item 10: an acceptance's KeyPackage is completed only when this VTA minted it, for
    // this room and this member, and still holds its unused, unexpired private half —
    // compared by KeyPackageRef, never by what its leaf credential claims.
    if room_act::is_offer_accept(type_uri)
        && let Some(kp) = document
            .get("payload")
            .and_then(|p| p.get("keyPackage"))
            .and_then(Value::as_str)
    {
        let held = match (decode_b64(kp), room_id) {
            (Ok(bytes), Some(room_id)) => {
                let member = room_groups::Member::new(room_id, &named)
                    .map_err(|e| app_error_to_reject(doc, e))?;
                room_groups::holds_key_package(
                    &state.room_groups_ks,
                    &member,
                    &bytes,
                    crate::clock::now_secs_u64(),
                )
                .await
                .map_err(|e| app_error_to_reject(doc, e))?
            }
            _ => false,
        };
        if !held {
            return Err(reject_declared(
                doc,
                codes::KEY_PACKAGE_NOT_HELD,
                "this KeyPackage was not minted here for this room and member, or its private \
                 half is no longer held (used, or expired): mint one with \
                 rooms/keys/key-package and build the acceptance with it",
            ));
        }
    }

    room_act::check_schema(&document).map_err(|e| app_error_to_reject(doc, e))?;
    room_act::sign_as(state, auth, &named, document)
        .await
        .map(|document| room_act::Completed {
            document,
            expires_at: None,
        })
        .map_err(|e| app_error_to_reject(doc, e))
}

fn decode_b64(s: &str) -> Result<Vec<u8>, base64::DecodeError> {
    use base64::Engine as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(s.trim())
}

/// `rooms/keys/seal/0.2`. Without `signAsPrincipal` it is 0.1; with it, the body is signed
/// as its `author` — a member the caller acts as — before it is sealed. A body carrying a
/// member `recordMembers` governs is refused `bodyInvalid`, as a 0.2 key holder refuses it
/// (`rooms/keys/seal/0.3`, *What changed from 0.2*): 0.3 is how a writer learns that its key
/// holder accepts them, so 0.2 never does.
pub(super) async fn handle_seal_v0_2(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    handle_seal(state, auth, doc, BodyMembers::V0_2).await
}

/// `rooms/keys/seal/0.3`: 0.2, accepting under `signAsPrincipal` a body carrying `kind`,
/// `inReplyTo`, `writtenAt` or `editedAt`, or a `file` with `width`, `height` or `preview`
/// (Recipient item 3; trust-tasks-tf #1027). Each is checked against its schema and signed as
/// given. Not against the room's `recordMembers`: that is the writer's rule, and the
/// specification says the key holder does not apply it.
pub(super) async fn handle_seal_v0_3(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    handle_seal(state, auth, doc, BodyMembers::V0_3).await
}

/// Which `SealedRecordBody` members a `rooms/keys/seal` version accepts under
/// `signAsPrincipal`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BodyMembers {
    /// 0.2: the base set and provenance; none of the members `recordMembers` governs.
    V0_2,
    /// 0.3: 0.2's, and every member `recordMembers` governs.
    V0_3,
}

/// One `rooms/keys/seal` request. 0.3 extends 0.2 — the same request, response and error
/// codes — so both are read and answered as 0.3's types; only the bodies they accept differ.
async fn handle_seal(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
    members: BodyMembers,
) -> TrustTaskOutcome {
    use vti_specs::rooms::keys::seal::v0_3 as spec;

    if let Err(r) = super::helpers::require_capability(
        state,
        auth,
        &doc,
        Capability::RoomOpen,
        "sealing a room record",
    )
    .await
    {
        return r;
    }

    let req: spec::Payload = match parse_payload(&doc) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let sign = req.sign_as_principal.unwrap_or(false);

    let plaintext = match base64::Engine::decode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        req.plaintext.as_str(),
    ) {
        Ok(b) => b,
        Err(e) => {
            return app_error_to_reject(
                &doc,
                AppError::Validation(format!("plaintext is not base64url: {e}")),
            );
        }
    };
    let key = req.key.as_str();

    let (member, plaintext) = if sign {
        let body = match unsigned_body(&plaintext, members) {
            Ok(b) => b,
            Err(why) => {
                return reject_declared(&doc, spec::error_codes::BODY_INVALID, why);
            }
        };
        let author = body["author"].as_str().unwrap_or_default().to_string();
        // Recipient item 2: a delegate is refused `signAsPrincipal` unless the author it
        // asks to be signed as is itself — "an agent signs its own body as its own author"
        // (Producer item 2). Before the persona is looked up, so a delegate naming anybody
        // else learns nothing about who this VTA holds.
        if let Err(r) = require_not_delegate_as(state, auth, &doc, &author).await {
            return r;
        }
        // Item 3: a member of this room the caller may act as — the persona rule, and the
        // room's own group state for that persona. Held for someone else and held for
        // nobody answer alike.
        let member = match room_member::member_as(state, auth, &req.room_id, &author).await {
            Ok(m) => m,
            Err(e) => return app_error_to_reject(&doc, e),
        };
        let acts_as = crate::operations::persona::persona_key_for(
            crate::operations::persona::PersonaStores::from_state(state),
            auth,
            &author,
            crate::operations::persona::Relationship::AssertionMethod,
        )
        .await;
        let signing_key = match acts_as {
            Ok(Some(k)) => k,
            Ok(None) => {
                return reject_with_code(
                    &doc,
                    declared(spec::error_codes::AUTHOR_NOT_PRINCIPAL),
                    format!(
                        "the body's author is not a member of room `{}` you may act as",
                        req.room_id
                    ),
                    Some(serde_json::json!({ "author": author })),
                );
            }
            Err(e) => return app_error_to_reject(&doc, e),
        };
        // Item 1: the group state of the member the request concerns — the author's, and
        // never another member's this VTA also serves. A current membership: state a
        // removal ended opens what it could, and seals nothing (`rooms/keys/open/0.2`).
        match room_groups::holds_current(&state.room_groups_ks, &member).await {
            Ok(true) => {}
            Ok(false) => {
                return reject_declared(
                    &doc,
                    spec::error_codes::NOT_A_MEMBER,
                    format!(
                        "this VTA holds no group state for room `{}` for the body's author",
                        req.room_id
                    ),
                );
            }
            Err(e) => return app_error_to_reject(&doc, e),
        }
        // ... and the location the body signs is the one it is sealed for.
        if body["roomId"].as_str() != Some(req.room_id.as_str())
            || body["key"].as_str() != Some(key)
            || body["version"].as_u64() != Some(req.version)
        {
            return reject_declared(
                &doc,
                spec::error_codes::LOCATION_MISMATCH,
                "the body's roomId, key or version differs from the payload's; a body signed \
                 for one location and sealed for another opens nowhere",
            );
        }
        // Item 4: signed for `assertionMethod` as the author, through the gated oracle.
        let signed = match sign_body(state, auth, signing_key, body).await {
            Ok(s) => s,
            Err(e) => return app_error_to_reject(&doc, e),
        };
        (member, signed)
    } else {
        // Not signing as the member, so nothing in the body names whose group seals it:
        // `ext["org.openvtc.rooms"].member` does, where the caller may act as several.
        let named = match room_member::named_member(&doc.payload) {
            Ok(n) => n,
            Err(e) => return malformed_request_response(e),
        };
        let member =
            match room_member::require_acting_as(state, auth, &req.room_id, named.as_deref()).await
            {
                Ok(m) => m,
                Err(e) => {
                    if matches!(e, AppError::NotFound(_)) {
                        return reject_declared(
                            &doc,
                            spec::error_codes::NOT_A_MEMBER,
                            e.to_string(),
                        );
                    }
                    return app_error_to_reject(&doc, e);
                }
            };
        (member, plaintext)
    };

    let sealed = match room_groups::seal_record(
        &state.room_groups_ks,
        &member,
        key,
        req.version,
        &plaintext,
    )
    .await
    {
        Ok(s) => s,
        Err(e) => {
            if matches!(e, AppError::NotFound(_)) {
                return reject_declared(&doc, spec::error_codes::NOT_A_MEMBER, e.to_string());
            }
            return app_error_to_reject(&doc, e);
        }
    };

    super::room_group::record(
        state,
        if sign {
            "rooms.keys.seal.sign-as-principal"
        } else {
            "rooms.keys.seal"
        },
        auth,
        &req.room_id,
    )
    .await;
    success_response(
        &doc,
        serde_json::json!({
            "sealed": {
                "ciphertext": sealed.ciphertext,
                "nonce": sealed.nonce,
                "epoch": sealed.epoch,
            }
        }),
    )
}

/// The members a `SealedRecordBody` may carry (`rooms/_shared/0.1/room.schema.json`), and
/// those it must.
const BODY_MEMBERS: &[&str] = &[
    "roomId",
    "key",
    "version",
    "author",
    "title",
    "description",
    "body",
    "tags",
    // Provenance and expiry (trust-tasks-tf #865): inside the signature, never seen by a
    // host, display and weighting only.
    "basis",
    "confidence",
    "evidence",
    "validFor",
    "validUntil",
    "file",
    // What a record is to a reader, what it answers, when it was written and edited
    // (trust-tasks-tf #1027): accepted from `rooms/keys/seal/0.3` only (`BodyMembers`).
    "kind",
    "inReplyTo",
    "writtenAt",
    "editedAt",
];
const BODY_REQUIRED: &[&str] = &["roomId", "key", "version", "author"];

/// Decode an unsigned `SealedRecordBody` (`bodyInvalid` otherwise): JSON, an object, no
/// `proof`, no member `members` does not accept, every required one present and of the right
/// shape.
fn unsigned_body(plaintext: &[u8], members: BodyMembers) -> Result<Value, String> {
    let value: Value =
        serde_json::from_slice(plaintext).map_err(|e| format!("the body is not JSON: {e}"))?;
    let obj = value
        .as_object()
        .ok_or_else(|| "the body is not a JSON object".to_string())?;
    if obj.contains_key("proof") {
        return Err("the body already carries a proof; it is signed here".into());
    }
    if let Some(unknown) = obj.keys().find(|k| !BODY_MEMBERS.contains(&k.as_str())) {
        return Err(format!("the body carries an unknown member `{unknown}`"));
    }
    match members {
        // A 0.2 key holder predates them, inside `file` too: refused, never signed.
        BodyMembers::V0_2 => {
            if let Some(m) = vti_rooms::record_members::used(obj).first() {
                return Err(format!(
                    "the body carries `{m}`, which rooms/keys/seal/0.2 does not accept; \
                     send rooms/keys/seal/0.3"
                ));
            }
        }
        // Their shape is the specification's; whether the room's writers may use them is
        // the writer's to know, and not checked here (Recipient item 3).
        BodyMembers::V0_3 => vti_rooms::record_members::check(obj)?,
    }
    if let Some(missing) = BODY_REQUIRED.iter().find(|k| !obj.contains_key(**k)) {
        return Err(format!("the body lacks `{missing}`"));
    }
    let nonempty = |k: &str| obj[k].as_str().is_some_and(|s| !s.is_empty());
    if !nonempty("roomId") || !nonempty("key") {
        return Err("`roomId` and `key` are non-empty strings".into());
    }
    if obj["version"].as_u64().is_none_or(|v| v == 0) {
        return Err("`version` is an integer from 1".into());
    }
    if !obj["author"]
        .as_str()
        .is_some_and(|a| a.starts_with("did:"))
    {
        return Err("`author` is a DID".into());
    }
    // A record's provenance is the author's to state and this agent's only to check the
    // shape of: it is signed as given, and confers nothing.
    vti_rooms::provenance::check(obj)?;
    Ok(value)
}

/// Sign `body` for `assertionMethod` with `key`, through the gated oracle, and return the
/// signed body's UTF-8 JSON — what is sealed.
pub(super) async fn sign_body(
    state: &AppState,
    auth: &AuthClaims,
    key: crate::operations::persona::PersonaKey,
    mut body: Value,
) -> Result<Vec<u8>, AppError> {
    // The body is the caller's: it is never a document the signing
    // classification keeps to the vault or does not classify (VTI-KEY-089).
    if let Some(refusal) = crate::operations::signing_classification::general_signer_refusal(&body)
    {
        return Err(AppError::Forbidden(refusal.message("rooms/keys/seal")));
    }
    crate::operations::standing_documents::require_authority_over_signer(
        &crate::operations::standing_documents::StandingGate::from_state(state).await,
        auth,
        key.verification_method
            .split('#')
            .next()
            .unwrap_or_default(),
        &body,
        "rooms/keys/seal",
        super::helpers::TRANSPORT_TRUST_TASK,
    )
    .await?;
    let signer = crate::operations::room_issuance::VtaKeySigner::new(
        super::room_group::signing_context(state, auth),
        key.key_id,
        key.verification_method,
    );
    let proof = affinidi_data_integrity::DataIntegrityProof::sign(
        &body,
        &signer,
        affinidi_data_integrity::SignOptions::new().with_proof_purpose("assertionMethod"),
    )
    .await
    .map_err(|e| AppError::Internal(format!("sign the record body: {e}")))?;
    body["proof"] = serde_json::to_value(proof)
        .map_err(|e| AppError::Internal(format!("serialise the proof: {e}")))?;
    serde_json::to_vec(&body).map_err(|e| AppError::Internal(format!("serialise the body: {e}")))
}

#[cfg(test)]
mod tests {
    //! `rooms/keys/act/{0.1,0.2}` and `rooms/keys/seal/0.2`, and the in-place
    //! `rooms/keys/{read,browse,backfill}` change, against real personas held in contexts.
    //!
    //! The end-to-end case runs a real room host in process (`room_host::dispatch`): the
    //! same proof verification, chain authorization and author recording a host applies,
    //! so "the host recorded the persona" is the host's statement, not this test's.

    use std::sync::{Arc, Mutex};

    use base64::Engine as _;
    use dtg_credentials::DTGCredential;
    use serde_json::json;
    use trust_tasks_rs::TypeUri;
    use vti_rooms_dtg::test_support::Party;

    use super::*;
    use crate::operations::persona::test_fixture::{self as personas, Persona};
    use crate::operations::room_groups::Member;
    use crate::operations::room_oracle::{AUTHORITY_TYPE, MEMBERSHIP_TYPE};

    const OFFERS_LIST: &str = "https://trusttasks.org/spec/vtc/rooms/offers/list/0.1";
    const OFFERS_LIST_0_2: &str = "https://trusttasks.org/spec/vtc/rooms/offers/list/0.2";
    const MEMBERSHIPS_LIST: &str = "https://trusttasks.org/spec/vtc/rooms/memberships/list/0.1";
    const ACT_0_8: &str = vta_sdk::trust_tasks::TASK_ROOMS_KEYS_ACT_0_8;
    const ACT_0_9: &str = vta_sdk::trust_tasks::TASK_ROOMS_KEYS_ACT_0_9;
    const OFFERS_LIST_0_3: &str = "https://trusttasks.org/spec/vtc/rooms/offers/list/0.3";
    const OFFERS_LIST_0_4: &str = "https://trusttasks.org/spec/vtc/rooms/offers/list/0.4";
    const OFFERS_ACCEPT: &str = "https://trusttasks.org/spec/vtc/rooms/offers/accept/0.1";
    const COMMUNITY: &str = "did:webvh:example.com:northwind-community";
    const SEAL: &str = vta_sdk::trust_tasks::TASK_ROOMS_KEYS_SEAL_0_2;
    const KEY: &str = "giXFLTGBdnnQJRoIsktuIg";

    fn request(uri: &str, payload: Value) -> TrustTask<Value> {
        let uri: TypeUri = uri.parse().unwrap();
        TrustTask::new(format!("urn:uuid:{}", uuid::Uuid::new_v4()), uri, payload)
    }

    fn body(outcome: TrustTaskOutcome) -> Value {
        serde_json::from_slice(&outcome.body).expect("a document")
    }

    /// The code a refusal carries, as the wire spells it.
    fn code(doc: &Value) -> String {
        doc["payload"]["code"]
            .as_str()
            .unwrap_or_default()
            .to_string()
    }

    fn b64(v: &Value) -> String {
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(serde_json::to_vec(v).unwrap())
    }

    /// A VTA holding `alice`'s and `bob`'s personas in their own contexts, and a room that
    /// granted `actions` to alice's.
    struct Fx {
        state: AppState,
        _dir: tempfile::TempDir,
        room: Party,
        alice: Persona,
        bob: Persona,
    }

    async fn fixture(actions: &[&str]) -> Fx {
        let (state, dir) = crate::test_support::build_signing_test_app_state().await;
        for (id, name) in [("alice", "Alice"), ("bob", "Bob")] {
            crate::contexts::create_context(&state.contexts_ks, id, name)
                .await
                .expect("create context");
        }
        let persona = |context: &'static str, key_id: &'static str| {
            let state = &state;
            async move {
                personas::did_key_persona(
                    &state.keys_ks,
                    &state.internal_ks,
                    &state.contexts_ks,
                    &state.acl_ks,
                    &state.key_engine,
                    &state.audit_sink,
                    context,
                    key_id,
                )
                .await
            }
        };
        let alice = persona("alice", "alice-persona").await;
        let bob = persona("bob", "bob-persona").await;
        let room = Party::new();
        grant(&state, &room, &alice.did, "alice", actions).await;
        Fx {
            state,
            _dir: dir,
            room,
            alice,
            bob,
        }
    }

    /// The room's VAC (conferring `actions`) and VMC to `subject`, stored context-less.
    async fn grant(state: &AppState, room: &Party, subject: &str, tag: &str, actions: &[&str]) {
        let now = crate::clock::now();
        let mut vac = DTGCredential::new_vac(
            room.did.clone(),
            dtg_credentials::IssuerScope::Public,
            subject.to_string(),
            room.did.clone(),
            actions.iter().map(|a| a.to_string()).collect(),
            now - std::time::Duration::from_mins(1),
            now + crate::clock::days(30),
        )
        .expect("the room's grant")
        .with_id(format!("urn:uuid:vac-{tag}"));
        vac.sign(&room.secret, None).await.expect("sign the VAC");
        let mut vmc = DTGCredential::new_vmc(
            room.did.clone(),
            dtg_credentials::IssuerScope::Public,
            subject.to_string(),
            now - std::time::Duration::from_mins(1),
            Some(now + crate::clock::days(30)),
            false,
        );
        vmc.sign(&room.secret, None).await.expect("sign the VMC");
        for (id, tag_type, cred) in [
            (format!("vac-{tag}"), AUTHORITY_TYPE, &vac),
            (format!("vmc-{tag}"), MEMBERSHIP_TYPE, &vmc),
        ] {
            use crate::vault::model::{CredentialFormat, CredentialStatus, StoredCredential};
            crate::vault::storage::put(
                &state.vault_ks,
                &StoredCredential {
                    id,
                    format: CredentialFormat::EddsaJcs2022,
                    types: vec![tag_type.into()],
                    schema_id: None,
                    community_did: None,
                    context_id: None,
                    subject_did: None,
                    issuer_did: Some(room.did.clone()),
                    purpose: None,
                    status: CredentialStatus::Unknown,
                    valid_from: None,
                    valid_until: None,
                    received_at: "2026-01-01T00:00:00Z".into(),
                    source: None,
                    accepted: false,
                    tags: Default::default(),
                    body: serde_json::to_vec(cred).unwrap(),
                    lifecycle: vti_common::vault::VaultStatus::Active,
                    archived_at: None,
                    deleted_at: None,
                    grace_until: None,
                },
            )
            .await
            .expect("store the credential");
        }
    }

    /// A `pnm` session acting in alice's context — its own `did:key`, which is no persona.
    fn alice_client() -> AuthClaims {
        crate::test_support::admin_claims_for_context("alice")
    }

    async fn found_group(f: &Fx, persona: &str) {
        room_groups::create_group(
            &f.state.room_groups_ks,
            &Member::new(&f.room.did, persona).unwrap(),
            0,
        )
        .await
        .expect("found the group");
    }

    /// How this VTA comes to know that a room is sealed, for every member.
    const SEALED_BY: &[&str] = &[
        "group founded",
        "founded group discarded",
        "registration",
        "group of the old layout",
    ];

    /// How it comes to know it for one member, and for no other.
    const SEALED_FOR_ONE_BY: &[&str] = &[
        "pending key package",
        "expired key package",
        "key package discarded at expiry",
        "key package of the old layout",
        "group joined",
        "joined group discarded",
    ];

    /// `member` joins from a Welcome somebody made from a group of their own, for the
    /// KeyPackage this VTA minted.
    async fn join_group(f: &Fx, member: &Member) {
        use base64::Engine as _;
        let kp = minted(f, member.room_id(), member.persona(), 3600, unix_now()).await;
        let kp = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(kp)
            .unwrap();
        let mut group = vti_rooms::mls::RoomGroup::create("did:key:zAnybody").unwrap();
        let welcome = group.add_member_from_bytes(&kp).unwrap().welcome.unwrap();
        room_groups::join(&f.state.room_groups_ks, member, &welcome, unix_now())
            .await
            .expect("join from the Welcome");
    }

    /// Give the VTA `how` ([`SEALED_BY`], [`SEALED_FOR_ONE_BY`]) for the fixture's room, for `persona`.
    async fn known_sealed_by(f: &Fx, how: &str, persona: &str) {
        let groups = &f.state.room_groups_ks;
        let member = Member::new(&f.room.did, persona).unwrap();
        match how {
            "group founded" => found_group(f, persona).await,
            "group joined" => join_group(f, &member).await,
            "joined group discarded" => {
                join_group(f, &member).await;
                room_groups::forget(groups, &member).await.unwrap();
                assert!(room_groups::load(groups, &member).await.unwrap().is_none());
            }
            // Asked for its KeyPackage, and the Welcome has not come: the host passes it on.
            "pending key package" => {
                minted(f, &f.room.did, persona, 3600, unix_now()).await;
            }
            "expired key package" => {
                minted(f, &f.room.did, persona, 1, 0).await;
            }
            "key package of the old layout" => {
                let elsewhere = Member::new("did:key:zElsewhere", persona).unwrap();
                let pending = room_groups::mint_key_package(groups, &elsewhere, 1, 0)
                    .await
                    .unwrap();
                room_groups::legacy_for_test::store_key_package(groups, &f.room.did, &pending)
                    .await;
            }
            "group of the old layout" => {
                let elsewhere = Member::new("did:key:zElsewhere", persona).unwrap();
                room_groups::create_group(groups, &elsewhere, 0)
                    .await
                    .unwrap();
                let record = room_groups::load(groups, &elsewhere).await.unwrap();
                room_groups::legacy_for_test::store_group(groups, &f.room.did, &record.unwrap())
                    .await;
            }
            "key package discarded at expiry" => {
                minted(f, &f.room.did, persona, 1, 0).await;
                assert!(matches!(
                    room_groups::join(groups, &member, b"late", unix_now()).await,
                    Err(room_groups::JoinError::KeyPackageExpired)
                ));
                assert!(
                    room_groups::join(groups, &member, b"late", unix_now())
                        .await
                        .is_err()
                );
            }
            "founded group discarded" => {
                found_group(f, persona).await;
                room_groups::forget(groups, &member).await.unwrap();
                assert!(room_groups::load(groups, &member).await.unwrap().is_none());
            }
            "registration" => {
                crate::operations::room_revocation::record_tier(groups, &f.room.did, "private")
                    .await
                    .unwrap();
            }
            other => panic!("{other}"),
        }
    }

    /// Every way of [`SEALED_BY`] and [`SEALED_FOR_ONE_BY`], and `None` for a room the VTA has nothing of.
    fn sealed_or_not() -> impl Iterator<Item = Option<&'static str>> {
        let ways = SEALED_BY.iter().chain(SEALED_FOR_ONE_BY);
        std::iter::once(None).chain(ways.copied().map(Some))
    }

    /// An open room stays one: registered so, or joined with no KeyPackage, whatever else
    /// this VTA holds of it or of other rooms.
    #[tokio::test]
    async fn an_open_room_is_not_taken_for_a_sealed_one() {
        let f = fixture(&["read", "write"]).await;
        let groups = &f.state.room_groups_ks;
        let known = || room_act::is_known_sealed(&f.state, &f.room.did, Some(&f.alice.did));
        assert!(!known().await.unwrap());
        crate::operations::room_revocation::record_tier(groups, &f.room.did, "open")
            .await
            .unwrap();
        let other = format!("{}:more", f.room.did);
        minted(&f, &other, &f.alice.did, 3600, unix_now()).await;
        let member = Member::new(&f.room.did, &f.alice.did).unwrap();
        room_groups::forget(groups, &member).await.unwrap();
        assert!(!known().await.unwrap());
        // A registration that says `open` is no evidence against a group.
        found_group(&f, &f.bob.did).await;
        assert!(known().await.unwrap());
    }

    /// An unsigned host-bound room request, as a member's client builds one.
    fn unsigned(type_uri: &str, host: &str, payload: Value) -> Value {
        json!({
            "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
            "type": type_uri,
            "recipient": host,
            "issuedAt": vta_sdk::tt_time::now_rfc3339_secs(),
            "payload": payload,
        })
    }

    async fn act(state: &AppState, auth: &AuthClaims, document: Value) -> Value {
        act_v0_9(state, auth, document).await
    }

    async fn act_v0_9(state: &AppState, auth: &AuthClaims, document: Value) -> Value {
        body(
            handle_act_v0_9(
                state,
                auth,
                request(ACT_0_9, json!({ "document": document })),
            )
            .await,
        )
    }

    async fn act_v0_8(state: &AppState, auth: &AuthClaims, document: Value) -> Value {
        body(
            handle_act_v0_8(
                state,
                auth,
                request(ACT_0_8, json!({ "document": document })),
            )
            .await,
        )
    }

    /// A reply to a community's offer, as a member's client builds one: addressed to the
    /// community, `issuer` the DID the offer names (when given).
    fn offer(type_uri: &str, issuer: Option<&str>, payload: Value) -> Value {
        let mut d = unsigned(type_uri, COMMUNITY, payload);
        if let Some(i) = issuer {
            d["issuer"] = json!(i);
        }
        d
    }

    /// A KeyPackage this VTA mints for `persona` in `room`, as `rooms/keys/key-package`
    /// does, living `lifetime` seconds from `now`.
    async fn minted(f: &Fx, room: &str, persona: &str, lifetime: u64, now: u64) -> String {
        room_groups::mint_key_package(
            &f.state.room_groups_ks,
            &Member::new(room, persona).unwrap(),
            lifetime,
            now,
        )
        .await
        .expect("mint a key package")
        .key_package
    }

    fn unix_now() -> u64 {
        u64::try_from(affinidi_time::unix_seconds(crate::clock::now())).unwrap()
    }

    /// `rooms/keys/act/0.3`: an offer type is completed as its named `issuer`, with no
    /// presentation inserted and no room credential needed — the member is not in the room
    /// yet — signed for `authentication`. The document goes back otherwise unchanged.
    #[tokio::test]
    async fn act_0_8_completes_an_offer_type_as_its_issuer_without_a_presentation() {
        let f = fixture(&["read"]).await;
        let board = Party::new(); // a room alice holds nothing from
        for (type_uri, payload) in [
            (OFFERS_LIST, json!({})),
            (OFFERS_ACCEPT, json!({ "roomId": board.did })),
        ] {
            let document = offer(type_uri, Some(&f.alice.did), payload.clone());
            let out = act_v0_8(&f.state, &alice_client(), document.clone()).await;
            assert_eq!(
                out["payload"]["principal"], f.alice.did,
                "{type_uri}: {out}"
            );
            let completed = &out["payload"]["document"];
            assert_eq!(completed["issuer"], f.alice.did, "{out}");
            assert_eq!(completed["recipient"], COMMUNITY, "{out}");
            assert_eq!(completed["id"], document["id"], "{out}");
            assert_eq!(completed["payload"], payload, "nothing inserted: {out}");
            assert_eq!(
                completed["proof"]["proofPurpose"], "authentication",
                "{out}"
            );
            assert!(out["payload"].get("expiresAt").is_none(), "{out}");
            serde_json::from_value::<vti_specs::rooms::keys::act::v0_13::Response>(
                out["payload"].clone(),
            )
            .expect("a 0.3 response");
        }
    }

    /// Producer item 2 / recipient item 2b: an offer type names its member in `issuer`, and
    /// the VTA never picks one — `principalAmbiguous` without it, even where the caller may
    /// act as exactly one persona. A DID the caller may not act as, or one this VTA holds no
    /// `authentication` key for, is `issuerNotPrincipal`.
    #[tokio::test]
    async fn act_0_8_an_offer_type_is_completed_only_as_a_named_issuer_the_caller_acts_as() {
        let f = fixture(&["read"]).await;
        for type_uri in [OFFERS_LIST, OFFERS_ACCEPT] {
            let payload = if type_uri == OFFERS_LIST {
                json!({})
            } else {
                json!({ "roomId": f.room.did })
            };
            let out = act_v0_8(
                &f.state,
                &alice_client(),
                offer(type_uri, None, payload.clone()),
            )
            .await;
            assert_eq!(code(&out), "rooms/keys/act:principalAmbiguous", "{out}");

            let out = act_v0_8(
                &f.state,
                &alice_client(),
                offer(type_uri, Some(&f.bob.did), payload.clone()),
            )
            .await;
            assert_eq!(code(&out), "rooms/keys/act:issuerNotPrincipal", "{out}");
            assert_eq!(out["payload"]["details"]["issuer"], f.bob.did, "{out}");

            let stranger = Party::new().did;
            let out = act_v0_8(
                &f.state,
                &alice_client(),
                offer(type_uri, Some(&stranger), payload),
            )
            .await;
            assert_eq!(code(&out), "rooms/keys/act:issuerNotPrincipal", "{out}");
        }
    }

    /// `rooms/keys/act/0.6`: every community type — 0.5's, and `offers/list/0.3` — is
    /// completed as its named `issuer`, with nothing inserted, and the response is 0.6's.
    /// `issuer` is still required, and never picked.
    #[tokio::test]
    async fn act_0_8_completes_every_community_type_as_its_issuer() {
        let f = fixture(&["read"]).await;
        let board = Party::new();
        for (type_uri, payload) in [
            (OFFERS_LIST, json!({})),
            (OFFERS_LIST_0_2, json!({})),
            (OFFERS_LIST_0_3, json!({ "limit": 10 })),
            (OFFERS_LIST_0_4, json!({ "limit": 10 })),
            (MEMBERSHIPS_LIST, json!({ "limit": 10 })),
            (OFFERS_ACCEPT, json!({ "roomId": board.did })),
        ] {
            let document = offer(type_uri, Some(&f.alice.did), payload.clone());
            let out = act_v0_8(&f.state, &alice_client(), document.clone()).await;
            assert_eq!(
                out["payload"]["principal"], f.alice.did,
                "{type_uri}: {out}"
            );
            let completed = &out["payload"]["document"];
            assert_eq!(completed["issuer"], f.alice.did, "{out}");
            assert_eq!(completed["payload"], payload, "nothing inserted: {out}");
            assert_eq!(
                completed["proof"]["proofPurpose"], "authentication",
                "{out}"
            );
            serde_json::from_value::<vti_specs::rooms::keys::act::v0_13::Response>(
                out["payload"].clone(),
            )
            .expect("a 0.8 response");

            let out = act_v0_8(&f.state, &alice_client(), offer(type_uri, None, payload)).await;
            assert_eq!(code(&out), "rooms/keys/act:principalAmbiguous", "{out}");
        }
    }

    /// 0.8's table has the newer host-bound versions (`rooms/info/0.3` here, `read`) and the
    /// retention requests (`rooms/records/prune/0.2`, `admin`), and narrows a prune to
    /// `admin`, which a reader does not hold.
    #[tokio::test]
    async fn act_0_8_completes_the_newer_host_bound_versions() {
        let f = fixture(&["read"]).await;
        let info = unsigned(
            vti_rooms::wire::ROOMS_INFO_V3_TYPE,
            "did:key:zHost",
            json!({ "roomId": f.room.did }),
        );
        let out = act_v0_8(&f.state, &alice_client(), info.clone()).await;
        assert_eq!(out["payload"]["principal"], f.alice.did, "{out}");
        assert!(
            out["payload"]["document"]["payload"]["presentation"].is_object(),
            "{out}"
        );

        let prune = unsigned(
            vti_rooms::wire::ROOMS_RECORDS_PRUNE_V2_TYPE,
            "did:key:zHost",
            json!({ "roomId": f.room.did, "kinds": ["retracted"], "reason": "agreed" }),
        );
        let out = act_v0_8(&f.state, &alice_client(), prune).await;
        assert_eq!(code(&out), "rooms/keys/act:actionNotHeld", "{out}");
        assert_eq!(out["payload"]["details"]["action"], "admin", "{out}");
    }

    /// Recipient item 10: an acceptance's `keyPackage` is completed only when this VTA
    /// minted it for that room and that member and still holds its private half. A
    /// KeyPackage made anywhere else — even one whose leaf names the member — one minted
    /// for another room or another member, one already used by a Welcome, and one expired
    /// are all `keyPackageNotHeld`, and nothing is signed.
    #[tokio::test]
    async fn act_0_8_an_acceptance_carries_only_a_key_package_this_vta_minted() {
        let f = fixture(&["read"]).await;
        let board = Party::new().did;
        let accept = |kp: &str| {
            offer(
                OFFERS_ACCEPT,
                Some(&f.alice.did),
                json!({ "roomId": board, "keyPackage": kp }),
            )
        };
        let not_held = |out: &Value| {
            assert_eq!(code(out), "rooms/keys/act:keyPackageNotHeld", "{out}");
            assert!(out["payload"].get("document").is_none(), "{out}");
        };

        // Foreign: made by somebody else, its leaf naming alice.
        let (_, foreign) = vti_rooms::mls::IdentitySnapshot::mint(&f.alice.did).unwrap();
        let foreign = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(foreign);
        not_held(&act_v0_8(&f.state, &alice_client(), accept(&foreign)).await);
        // Not a KeyPackage at all.
        not_held(&act_v0_8(&f.state, &alice_client(), accept("AAEAAgADAAQ")).await);

        // Minted here, for another room.
        let other_room = minted(&f, &Party::new().did, &f.alice.did, 3600, unix_now()).await;
        not_held(&act_v0_8(&f.state, &alice_client(), accept(&other_room)).await);

        // Minted here, for this room, for another member.
        let bobs = minted(&f, &board, &f.bob.did, 3600, unix_now()).await;
        not_held(&act_v0_8(&f.state, &alice_client(), accept(&bobs)).await);

        // Expired.
        let expired = minted(&f, &board, &f.alice.did, 60, unix_now() - 120).await;
        not_held(&act_v0_8(&f.state, &alice_client(), accept(&expired)).await);

        // Held: completed — and still held, so a retry after a lost answer completes again.
        let held = minted(&f, &board, &f.alice.did, 3600, unix_now()).await;
        for _ in 0..2 {
            let out = act_v0_8(&f.state, &alice_client(), accept(&held)).await;
            assert_eq!(out["payload"]["principal"], f.alice.did, "{out}");
            assert_eq!(
                out["payload"]["document"]["payload"]["keyPackage"], held,
                "{out}"
            );
        }

        // Used: a Welcome consumed it.
        let mut owner = vti_rooms::mls::RoomGroup::create("did:example:owner").unwrap();
        let change = owner
            .add_member_from_bytes(
                &base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(&held)
                    .unwrap(),
            )
            .unwrap();
        room_groups::join(
            &f.state.room_groups_ks,
            &Member::new(&board, &f.alice.did).unwrap(),
            &change.welcome.unwrap(),
            0,
        )
        .await
        .expect("joins");
        not_held(&act_v0_8(&f.state, &alice_client(), accept(&held)).await);
    }

    /// An open room's acceptance carries no KeyPackage, and item 10 has nothing to check.
    #[tokio::test]
    async fn act_0_8_an_open_rooms_acceptance_needs_no_key_package() {
        let f = fixture(&["read"]).await;
        let out = act_v0_8(
            &f.state,
            &alice_client(),
            offer(
                OFFERS_ACCEPT,
                Some(&f.alice.did),
                json!({ "roomId": Party::new().did }),
            ),
        )
        .await;
        assert_eq!(out["payload"]["principal"], f.alice.did, "{out}");
    }

    /// `rooms/keys/act/0.4` adds `vtc/rooms/offers/list/0.2` to the offer row, on 0.1's
    /// terms: completed as its named `issuer`, nothing inserted, signed for
    /// `authentication`, answered as a 0.4 response.
    #[tokio::test]
    async fn act_0_8_completes_offers_list_0_2_as_its_issuer_without_a_presentation() {
        let f = fixture(&["read"]).await;
        let document = offer(OFFERS_LIST_0_2, Some(&f.alice.did), json!({}));
        let out = act_v0_8(&f.state, &alice_client(), document.clone()).await;
        assert!(
            out["type"].as_str().is_some_and(|t| t.starts_with(ACT_0_8)),
            "{out}"
        );
        assert_eq!(out["payload"]["principal"], f.alice.did, "{out}");
        let completed = &out["payload"]["document"];
        assert_eq!(completed["type"], OFFERS_LIST_0_2, "{out}");
        assert_eq!(completed["issuer"], f.alice.did, "{out}");
        assert_eq!(completed["recipient"], COMMUNITY, "{out}");
        assert_eq!(completed["id"], document["id"], "{out}");
        assert_eq!(completed["payload"], json!({}), "nothing inserted: {out}");
        assert_eq!(
            completed["proof"]["proofPurpose"], "authentication",
            "{out}"
        );
        assert!(out["payload"].get("expiresAt").is_none(), "{out}");
        serde_json::from_value::<vti_specs::rooms::keys::act::v0_13::Response>(
            out["payload"].clone(),
        )
        .expect("a 0.4 response");

        // Recipient item 2b holds for it as for 0.1: named, and only a DID the caller acts as.
        let out = act_v0_8(
            &f.state,
            &alice_client(),
            offer(OFFERS_LIST_0_2, None, json!({})),
        )
        .await;
        assert_eq!(code(&out), "rooms/keys/act:principalAmbiguous", "{out}");
        let out = act_v0_8(
            &f.state,
            &alice_client(),
            offer(OFFERS_LIST_0_2, Some(&f.bob.did), json!({})),
        )
        .await;
        assert_eq!(code(&out), "rooms/keys/act:issuerNotPrincipal", "{out}");
    }

    /// Every `rooms.keys.act` audit row as `(target, detail)`, oldest first. A DID
    /// resource is the row's target (`target_did_plain` beside its hash).
    async fn act_rows(state: &AppState) -> Vec<(Option<String>, Option<String>)> {
        let mut rows: Vec<(String, Option<String>, Option<String>)> = state
            .audit_ks
            .prefix_iter_raw("log:")
            .await
            .expect("scan the audit log")
            .iter()
            .filter_map(|(_, v)| serde_json::from_slice::<Value>(v).ok())
            .filter(|r| r["event"]["data"]["action"] == "rooms.keys.act")
            .map(|r| {
                (
                    r["timestamp"].as_str().unwrap_or_default().to_string(),
                    r["target_did_plain"].as_str().map(str::to_string),
                    r["event"]["data"]["detail"].as_str().map(str::to_string),
                )
            })
            .collect();
        rows.sort_by(|a, b| a.0.cmp(&b.0));
        rows.into_iter().map(|(_, t, d)| (t, d)).collect()
    }

    /// `rooms/keys/act/0.2` recipient item 2a: a type that names no room is completed as
    /// its `issuer` and nobody else. Absent, it is `principalAmbiguous` even where the
    /// caller may act as exactly one member — the VTA never picks one; a member the caller
    /// may not act as is `issuerNotPrincipal`.
    #[tokio::test]
    async fn act_0_8_completes_a_room_less_type_only_as_its_named_issuer() {
        let f = fixture(&["read"]).await;
        let chunk = |issuer: Option<&str>| {
            let mut d = unsigned(
                vti_rooms::wire::ROOMS_BLOBS_CHUNK_TYPE,
                "did:key:zHost",
                json!({ "downloadId": "3e0f5a7c-9b21-4d8e-a6c4-2f1b0d9e8c7a", "index": 0 }),
            );
            if let Some(i) = issuer {
                d["issuer"] = json!(i);
            }
            d
        };

        let out = act_v0_8(&f.state, &alice_client(), chunk(None)).await;
        assert_eq!(code(&out), "rooms/keys/act:principalAmbiguous", "{out}");

        let out = act_v0_8(&f.state, &alice_client(), chunk(Some(&f.bob.did))).await;
        assert_eq!(code(&out), "rooms/keys/act:issuerNotPrincipal", "{out}");
        assert_eq!(out["payload"]["details"]["issuer"], f.bob.did, "{out}");

        let out = act_v0_8(&f.state, &alice_client(), chunk(Some(&f.alice.did))).await;
        assert_eq!(out["payload"]["principal"], f.alice.did, "{out}");
        assert_eq!(out["payload"]["document"]["issuer"], f.alice.did, "{out}");
        assert!(
            out["type"].as_str().is_some_and(|t| t.starts_with(ACT_0_8)),
            "{out}"
        );
        serde_json::from_value::<vti_specs::rooms::keys::act::v0_13::Response>(
            out["payload"].clone(),
        )
        .expect("a 0.2 response");

        // The subject is the member: the audit row's resource.
        let rows = act_rows(&f.state).await;
        let last = rows.last().expect("a row");
        assert_eq!(last.0.as_deref(), Some(f.alice.did.as_str()), "{rows:?}");
    }

    /// `rooms/keys/act/0.2` *The subject*: a policy and an audit row take the member item 2
    /// resolves — when `issuer` is absent, the one member of the room the caller may act as —
    /// never the room, and never "no subject". 0.1 keeps the room as its row's resource.
    #[tokio::test]
    async fn act_0_8_records_and_gates_the_resolved_member_as_the_subject() {
        let f = fixture(&["read"]).await;
        let get = || {
            unsigned(
                vti_rooms::wire::ROOMS_RECORDS_GET_V2_TYPE,
                "did:key:zHost",
                json!({ "roomId": f.room.did, "key": KEY }),
            )
        };

        // The policy gate's subject, before the handler runs.
        let resolved = act_subject(&f.state, &alice_client(), &json!({ "document": get() })).await;
        assert_eq!(resolved.as_deref(), Some(f.alice.did.as_str()));
        let mut named = get();
        named["issuer"] = json!(f.bob.did);
        assert_eq!(
            act_subject(&f.state, &alice_client(), &json!({ "document": named }))
                .await
                .as_deref(),
            Some(f.bob.did.as_str()),
            "the value at subjectPath, when set"
        );
        let nobody = crate::test_support::admin_claims_for_context("bob");
        assert_eq!(
            act_subject(&f.state, &nobody, &json!({ "document": get() })).await,
            None,
            "no member resolves, so the handler refuses"
        );

        let out = act_v0_8(&f.state, &alice_client(), get()).await;
        assert_eq!(out["payload"]["principal"], f.alice.did, "{out}");

        let rows = act_rows(&f.state).await;
        assert_eq!(rows.len(), 1, "{rows:?}");
        let (target, detail) = &rows[0];
        assert_eq!(
            target.as_deref(),
            Some(f.alice.did.as_str()),
            "the row names the member: {rows:?}"
        );
        assert!(
            detail
                .as_deref()
                .is_some_and(|d| d.contains(&format!("roomId={}", f.room.did))),
            "{rows:?}"
        );
    }

    async fn seal(state: &AppState, auth: &AuthClaims, payload: Value) -> Value {
        body(handle_seal_v0_2(state, auth, request(SEAL, payload)).await)
    }

    /// **The point of the task.** A record the member's own client writes is the persona's:
    /// the host records the persona as author, the body's proof is the persona's, and the
    /// client's DID — and this VTA's — appear nowhere the host saw or stored.
    #[tokio::test]
    async fn a_record_written_by_the_members_own_client_is_the_personas() {
        let f = fixture(&["read", "write"]).await;
        found_group(&f, &f.alice.did).await;
        let client = alice_client();
        let vta_did = f.state.config.read().await.vta_did.clone().unwrap();

        // A real host, holding the room on the attributed tier.
        let host_dir = tempfile::tempdir().unwrap();
        let host = room_host::open_state(host_dir.path()).expect("a host");
        vti_rooms::storage::create_room(
            host.rooms(),
            &vti_rooms::Room {
                room_id: f.room.did.clone(),
                owner_did: f.alice.did.clone(),
                visibility: vti_rooms::Visibility::Attributed,
                retention_policy: vti_rooms::RetentionPolicy::Chained,
                anchor_cadence: Default::default(),
                epoch: 1,
                next_version: 1,
                retention_days: 90,
                epoch_expires_at: None,
                created_at: 0,
                updated_at: 0,
                mirror_of: None,
                record_retention: None,
                last_prune: None,
                signal_delay: Default::default(),
                epoch_floor: None,
                frozen_at: None,
            },
        )
        .await
        .expect("seed the room");

        // seal 0.2 under `signAsPrincipal`: the body names the persona, unsigned.
        let unsigned_body = json!({
            "roomId": f.room.did, "key": KEY, "version": 1, "author": f.alice.did,
            "title": "Pricing holds", "body": "Agreed not to reprice.",
        });
        let sealed = seal(
            &f.state,
            &client,
            json!({
                "roomId": f.room.did, "key": KEY, "version": 1,
                "plaintext": b64(&unsigned_body), "signAsPrincipal": true,
            }),
        )
        .await;
        assert!(
            sealed["type"].as_str().unwrap().ends_with("#response"),
            "{sealed}"
        );

        // act: the client's unsigned put, completed as the persona.
        let out = act(
            &f.state,
            &client,
            unsigned(
                vti_rooms::wire::ROOMS_RECORDS_PUT_V3_TYPE,
                "did:key:zHost",
                json!({
                    "roomId": f.room.did, "key": KEY, "expectedVersion": 0,
                    "sealed": sealed["payload"]["sealed"],
                }),
            ),
        )
        .await;
        assert!(
            out["type"].as_str().unwrap().ends_with("#response"),
            "{out}"
        );
        assert_eq!(out["payload"]["principal"], f.alice.did);
        let completed = out["payload"]["document"].clone();
        assert_eq!(completed["issuer"], f.alice.did);
        assert_eq!(completed["proof"]["proofPurpose"], "authentication");
        assert!(
            completed["proof"]["verificationMethod"]
                .as_str()
                .unwrap()
                .starts_with(&format!("{}#", f.alice.did)),
            "{completed}"
        );
        let sent = serde_json::to_string(&completed).unwrap();
        assert!(
            !sent.contains(&client.did),
            "the client's DID reached the host"
        );
        assert!(!sent.contains(&vta_did), "the VTA's DID reached the host");

        // The host verifies the proof, authorizes the chain and records the author.
        let answer = room_host::dispatch(&host, sent.as_bytes()).await;
        assert_eq!(answer.status, 200, "{}", answer.document);
        let stored = vti_rooms::storage::get_record(host.records(), &f.room.did, KEY)
            .await
            .expect("the record");
        assert_eq!(stored.author.as_deref(), Some(f.alice.did.as_str()));
        let stored_json = serde_json::to_string(&stored).unwrap();
        assert!(!stored_json.contains(&client.did));
        assert!(!stored_json.contains(&vta_did));

        // The body opens, and its proof is the persona's, for `assertionMethod`.
        let plaintext = room_groups::open_record(
            &f.state.room_groups_ks,
            &Member::new(&f.room.did, &f.alice.did).unwrap(),
            KEY,
            stored.version,
            stored.sealed.as_deref().unwrap(),
            stored.nonce.as_deref().unwrap(),
            stored.epoch.unwrap(),
        )
        .await
        .expect("the record opens");
        let mut signed: Value = serde_json::from_slice(&plaintext).unwrap();
        assert!(!String::from_utf8_lossy(&plaintext).contains(&client.did));
        let proof: affinidi_data_integrity::DataIntegrityProof =
            serde_json::from_value(signed.as_object_mut().unwrap().remove("proof").unwrap())
                .unwrap();
        assert_eq!(proof.proof_purpose, "assertionMethod");
        assert!(
            proof
                .verification_method
                .starts_with(&format!("{}#", f.alice.did))
        );
        assert_eq!(signed, unsigned_body, "the body is signed, not composed");
        proof
            .verify_with_public_key(
                &signed,
                &f.alice.public_key,
                affinidi_data_integrity::VerifyOptions::new(),
            )
            .expect("the body verifies against the persona's key");
    }

    /// The record case again with a **did:webs** persona: the VTA holds the
    /// did:webs, completes the client's put as it, and a real host that knows
    /// nothing but the document the did:webs host would serve verifies the proof,
    /// authorizes the chain and records the did:webs as author. The body's proof
    /// verifies under the key the did:webs key state names.
    #[cfg(feature = "webs")]
    #[tokio::test]
    async fn a_record_written_by_a_did_webs_personas_own_client_is_the_personas() {
        use crate::operations::did_webs::{
            CreateDidWebsParams, WebsDeps, WebsHost, create_did_webs,
        };
        use crate::webvh_host::RequestUriResponse;

        /// A did-hosting service that keeps the stream it was given.
        #[derive(Default)]
        struct Host(Mutex<Option<String>>);
        impl WebsHost for Host {
            async fn resolve_domain(&self, requested: Option<&str>) -> Result<String, AppError> {
                Ok(requested.unwrap_or("hosting.example").to_string())
            }
            async fn publish(
                &self,
                mnemonic: &str,
                keri_cesr: &str,
                domain: Option<&str>,
            ) -> Result<RequestUriResponse, AppError> {
                *self.0.lock().unwrap() = Some(keri_cesr.to_string());
                let label = domain.unwrap_or("hosting.example").replace(':', "%3A");
                Ok(RequestUriResponse {
                    did_url: format!(
                        "https://{}/{mnemonic}/keri.cesr",
                        domain.unwrap_or("hosting.example")
                    ),
                    mnemonic: mnemonic.to_string(),
                    did_id: Some(format!("did:webs:{label}:{}", mnemonic.replace('/', ":"))),
                })
            }
            async fn delete(&self, _: &str, _: Option<&str>) -> Result<(), AppError> {
                Ok(())
            }
        }

        let f = fixture(&["read", "write"]).await;
        // Carol's persona is a did:webs this VTA holds, in a context of her own, so
        // she is the room's only member her client may act as.
        crate::contexts::create_context(&f.state.contexts_ks, "carol", "Carol")
            .await
            .expect("create context");
        crate::test_support::seed_webvh_server(
            &f.state.webvh_ks,
            "host-1",
            "did:web:hosting.example",
        )
        .await;
        let mut config = f.state.config.read().await.clone();
        config.dids.webs_enabled = true;
        let resolver = affinidi_did_resolver_cache_sdk::DIDCacheClient::new(
            affinidi_did_resolver_cache_sdk::config::DIDCacheConfigBuilder::default().build(),
        )
        .await
        .expect("resolver");
        let webs_host = Host::default();
        let mut params = CreateDidWebsParams::new("carol", "host-1");
        params.path = Some("people/carol".into());
        params.add_tsp_service = Some(false);
        let carol = create_did_webs(
            &WebsDeps::from_app_state(&f.state, &config, &resolver),
            &crate::test_support::super_admin_claims(),
            params,
            &webs_host,
            "test",
        )
        .await
        .expect("a did:webs persona");
        let stream = webs_host.0.lock().unwrap().clone().expect("published");
        let doc = affinidi_did_webs::resolve_from_artifacts(
            &affinidi_did_webs::DidWebs::parse(&carol.did).unwrap(),
            stream.as_bytes(),
            None,
        )
        .expect("the published stream resolves");

        grant(&f.state, &f.room, &carol.did, "carol", &["read", "write"]).await;
        found_group(&f, &carol.did).await;
        let client = crate::test_support::admin_claims_for_context("carol");

        // A real host that resolves the did:webs from what its host serves.
        let mut seen = affinidi_did_resolver_cache_sdk::DIDCacheClient::new(
            affinidi_did_resolver_cache_sdk::config::DIDCacheConfigBuilder::default().build(),
        )
        .await
        .expect("resolver");
        seen.add_did_document(&carol.did, doc).await;
        let host_dir = tempfile::tempdir().unwrap();
        let host = room_host::open_state_with_resolver(
            host_dir.path(),
            vti_common::auth::TrustTaskVmResolver::new(seen),
        )
        .expect("a host");
        vti_rooms::storage::create_room(
            host.rooms(),
            &vti_rooms::Room {
                room_id: f.room.did.clone(),
                owner_did: carol.did.clone(),
                visibility: vti_rooms::Visibility::Attributed,
                retention_policy: vti_rooms::RetentionPolicy::Chained,
                anchor_cadence: Default::default(),
                epoch: 1,
                next_version: 1,
                retention_days: 90,
                epoch_expires_at: None,
                created_at: 0,
                updated_at: 0,
                mirror_of: None,
                record_retention: None,
                last_prune: None,
                signal_delay: Default::default(),
                epoch_floor: None,
                frozen_at: None,
            },
        )
        .await
        .expect("seed the room");

        let unsigned_body = json!({
            "roomId": f.room.did, "key": KEY, "version": 1, "author": carol.did,
            "title": "Pricing holds", "body": "Agreed not to reprice.",
        });
        let sealed = seal(
            &f.state,
            &client,
            json!({
                "roomId": f.room.did, "key": KEY, "version": 1,
                "plaintext": b64(&unsigned_body), "signAsPrincipal": true,
            }),
        )
        .await;
        assert!(
            sealed["type"].as_str().unwrap().ends_with("#response"),
            "{sealed}"
        );
        let out = act(
            &f.state,
            &client,
            unsigned(
                vti_rooms::wire::ROOMS_RECORDS_PUT_V3_TYPE,
                "did:key:zHost",
                json!({
                    "roomId": f.room.did, "key": KEY, "expectedVersion": 0,
                    "sealed": sealed["payload"]["sealed"],
                }),
            ),
        )
        .await;
        assert!(
            out["type"].as_str().unwrap().ends_with("#response"),
            "{out}"
        );
        assert_eq!(out["payload"]["principal"], carol.did);
        let completed = out["payload"]["document"].clone();
        assert_eq!(completed["issuer"], carol.did);
        assert_eq!(
            completed["proof"]["verificationMethod"], carol.signing_key_id,
            "{completed}"
        );

        let answer =
            room_host::dispatch(&host, serde_json::to_string(&completed).unwrap().as_bytes()).await;
        assert_eq!(answer.status, 200, "{}", answer.document);
        let stored = vti_rooms::storage::get_record(host.records(), &f.room.did, KEY)
            .await
            .expect("the record");
        assert_eq!(stored.author.as_deref(), Some(carol.did.as_str()));

        let plaintext = room_groups::open_record(
            &f.state.room_groups_ks,
            &Member::new(&f.room.did, &carol.did).unwrap(),
            KEY,
            stored.version,
            stored.sealed.as_deref().unwrap(),
            stored.nonce.as_deref().unwrap(),
            stored.epoch.unwrap(),
        )
        .await
        .expect("the record opens");
        let mut signed: Value = serde_json::from_slice(&plaintext).unwrap();
        let proof: affinidi_data_integrity::DataIntegrityProof =
            serde_json::from_value(signed.as_object_mut().unwrap().remove("proof").unwrap())
                .unwrap();
        assert_eq!(proof.proof_purpose, "assertionMethod");
        assert_eq!(proof.verification_method, carol.signing_key_id);
        let record: crate::keys::KeyRecord = f
            .state
            .keys_ks
            .get(crate::keys::store_key(&carol.signing_key_id))
            .await
            .unwrap()
            .expect("the signing key record");
        let (_, multikey) = multibase::decode(&record.public_key).unwrap();
        proof
            .verify_with_public_key(
                &signed,
                &multikey[2..],
                affinidi_data_integrity::VerifyOptions::new(),
            )
            .expect("the body verifies against the did:webs signing key");
    }

    /// A file moved by the member's own client is the persona's too: the begin and the
    /// direct commit are completed as the persona, the bytes go straight to storage over
    /// the host's targets, and a proxied upload's chunks are signed by a single-use key —
    /// and neither the client's DID nor the upload key is recorded anywhere.
    #[tokio::test]
    async fn a_file_moved_by_the_members_own_client_is_the_personas() {
        use sha2::{Digest, Sha256};
        use vti_common::blob_store::sha256_digest_multibase as mb;
        use vti_specs::rooms::blobs::upload as up;

        let f = fixture(&["read", "write"]).await;
        let client = alice_client();
        let s3 = vti_common::blob_store::mock_s3::MockS3::start(true).await;
        let store =
            vti_common::blob_store::presigned::PresignedBlobs::new("s3", s3.presigner(), None)
                .unwrap()
                .with_plain_http();
        let host_dir = tempfile::tempdir().unwrap();
        let host = room_host::open_state_with_files(
            host_dir.path(),
            vti_common::auth::TrustTaskVmResolver::did_key_only(),
            room_host::FilesConfig {
                store: Some(std::sync::Arc::new(store)),
                config_id: Some("s3".into()),
                ..Default::default()
            },
        )
        .expect("a host");
        vti_rooms::storage::create_room(
            host.rooms(),
            &vti_rooms::Room {
                room_id: f.room.did.clone(),
                owner_did: f.alice.did.clone(),
                visibility: vti_rooms::Visibility::Attributed,
                retention_policy: vti_rooms::RetentionPolicy::Chained,
                anchor_cadence: Default::default(),
                epoch: 1,
                next_version: 1,
                retention_days: 90,
                epoch_expires_at: None,
                created_at: 0,
                updated_at: 0,
                mirror_of: None,
                record_retention: None,
                last_prune: None,
                signal_delay: Default::default(),
                epoch_floor: None,
                frozen_at: None,
            },
        )
        .await
        .expect("seed the room");

        let manifest = |bytes: &[u8]| {
            let digests: Vec<String> = bytes
                .chunks(16_384)
                .map(|c| mb(&Sha256::digest(c).into()))
                .collect();
            json!({
                "size": bytes.len(),
                "chunks": { "chunkSize": 16_384, "chunkCount": digests.len(), "chunkDigests": digests },
                "digest": mb(&Sha256::digest(bytes).into()),
            })
        };
        // Act, then send the completed document to the host, checking what it carries.
        let send = |doc: Value| {
            let host = host.clone();
            let client_did = client.did.clone();
            async move {
                let sent = serde_json::to_string(&doc).unwrap();
                assert!(
                    !sent.contains(&client_did),
                    "the client's DID reached the host"
                );
                let answer = room_host::dispatch(&host, sent.as_bytes()).await;
                assert_eq!(answer.status, 200, "{}", answer.document);
                answer.document["payload"].clone()
            }
        };
        let completed = |out: Value| {
            assert!(
                out["type"].as_str().unwrap().ends_with("#response"),
                "{out}"
            );
            assert_eq!(out["payload"]["principal"], f.alice.did);
            out["payload"]["document"].clone()
        };

        // Direct: two parts straight to storage, committed as the persona.
        const PART: usize = vti_common::blob_store::MIN_MULTIPART_PART_BYTES as usize;
        let bytes: Vec<u8> = (0..PART + 70_000).map(|i| (i % 253) as u8).collect();
        let plan: Vec<String> = bytes
            .chunks(PART)
            .map(|c| mb(&Sha256::digest(c).into()))
            .collect();
        let key = vta_sdk::did_key::ed25519_multibase_pubkey(&[7; 32]);
        let begin = completed(
            act(
                &f.state,
                &client,
                unsigned(
                    <up::begin::v0_2::Payload as trust_tasks_rs::Payload>::TYPE_URI,
                    "did:key:zHost",
                    json!({
                        "roomId": f.room.did, "manifest": manifest(&bytes),
                        "uploadKey": format!("did:key:{key}"),
                        "directParts": { "partSize": PART, "partCount": 2, "partDigests": plan },
                    }),
                ),
            )
            .await,
        );
        assert_eq!(begin["issuer"], f.alice.did);
        let begun = send(begin).await;
        assert_eq!(begun["mode"], "direct", "{begun}");
        for (t, part) in begun["targets"]
            .as_array()
            .unwrap()
            .iter()
            .zip(bytes.chunks(PART))
        {
            let mut req = reqwest::Client::new().put(
                t["url"]
                    .as_str()
                    .unwrap()
                    .replacen("https://", "http://", 1),
            );
            for (k, v) in t["headers"].as_object().unwrap() {
                req = req.header(k, v.as_str().unwrap());
            }
            assert!(
                req.body(part.to_vec())
                    .send()
                    .await
                    .unwrap()
                    .status()
                    .is_success()
            );
        }
        let mut commit = unsigned(
            <up::commit::v0_2::Payload as trust_tasks_rs::Payload>::TYPE_URI,
            "did:key:zHost",
            json!({ "uploadId": begun["uploadId"] }),
        );
        // No room is named, so the member is.
        commit["issuer"] = json!(f.alice.did);
        let committed = send(completed(act(&f.state, &client, commit).await)).await;
        let blob_ref = committed["blobRef"].as_str().unwrap().to_string();
        let entry = host
            .files()
            .blob(&f.room.did, &blob_ref)
            .await
            .unwrap()
            .expect("committed after verification at storage");
        assert_eq!(entry.charged_to.as_deref(), Some(f.alice.did.as_str()));
        assert!(!serde_json::to_string(&entry).unwrap().contains(&client.did));

        // Proxied: the persona begins, a single-use key sends and commits.
        let small: Vec<u8> = (0..20_000).map(|i| (i % 7) as u8).collect();
        let (key_did, key_secret) = {
            let seed = [9u8; 32];
            let pk = ed25519_dalek::SigningKey::from_bytes(&seed)
                .verifying_key()
                .to_bytes();
            (
                format!(
                    "did:key:{}",
                    vta_sdk::did_key::ed25519_multibase_pubkey(&pk)
                ),
                multibase::encode(multibase::Base::Base58Btc, seed),
            )
        };
        let begin = completed(
            act(
                &f.state,
                &client,
                unsigned(
                    <up::begin::v0_2::Payload as trust_tasks_rs::Payload>::TYPE_URI,
                    "did:key:zHost",
                    json!({ "roomId": f.room.did, "manifest": manifest(&small), "uploadKey": key_did }),
                ),
            )
            .await,
        );
        let begun = send(begin).await;
        assert_eq!(begun["mode"], "proxied", "{begun}");
        let by_key = |type_uri: &'static str, payload: Value| {
            let (key_did, key_secret) = (key_did.clone(), key_secret.clone());
            async move {
                let doc = vta_sdk::trust_task_sign::build_signed(
                    type_uri,
                    payload,
                    &key_did,
                    &key_secret,
                    "did:key:zHost",
                )
                .await
                .unwrap();
                serde_json::from_str::<Value>(&doc).unwrap()
            }
        };
        for (i, c) in small.chunks(16_384).enumerate() {
            let doc = by_key(
                <up::chunk::v0_2::Payload as trust_tasks_rs::Payload>::TYPE_URI,
                json!({ "uploadId": begun["uploadId"], "index": i,
                        "data": base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, c),
                        "digestMultibase": mb(&Sha256::digest(c).into()) }),
            )
            .await;
            send(doc).await;
        }
        let doc = by_key(
            <up::commit::v0_2::Payload as trust_tasks_rs::Payload>::TYPE_URI,
            json!({ "uploadId": begun["uploadId"] }),
        )
        .await;
        let committed = send(doc).await;
        let entry = host
            .files()
            .blob(&f.room.did, committed["blobRef"].as_str().unwrap())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(entry.charged_to.as_deref(), Some(f.alice.did.as_str()));
        let raw = serde_json::to_string(&entry).unwrap();
        assert!(!raw.contains(&key_did) && !raw.contains(&client.did));
    }

    /// `rooms/keys/act/0.9` adds `rooms/records/put/0.4` to the put row, `write`, and 0.8
    /// keeps its own closed table: the same open-room file record is completed at 0.9 with
    /// a presentation inserted, and refused `typeNotActable` at 0.8 (Recipient item 1).
    #[tokio::test]
    async fn act_0_9_completes_put_0_4_and_0_8_does_not() {
        let f = fixture(&["read", "write"]).await;
        let put = || {
            unsigned(
                vti_rooms::wire::ROOMS_RECORDS_PUT_V4_TYPE,
                "did:key:zHost",
                json!({ "roomId": f.room.did, "key": "brochure",
                        "cleartext": { "body": "" }, "expectedVersion": 0 }),
            )
        };

        let out = act_v0_8(&f.state, &alice_client(), put()).await;
        assert_eq!(code(&out), "rooms/keys/act:typeNotActable", "{out}");

        let out = act_v0_9(&f.state, &alice_client(), put()).await;
        assert_eq!(out["payload"]["principal"], f.alice.did, "{out}");
        assert!(
            out["type"].as_str().is_some_and(|t| t.starts_with(ACT_0_9)),
            "{out}"
        );
        let completed = &out["payload"]["document"];
        assert_eq!(completed["issuer"], f.alice.did, "{out}");
        assert!(completed["payload"]["presentation"].is_object(), "{out}");
    }

    /// Item 1: a type outside the table is refused before anything is resolved.
    #[tokio::test]
    async fn act_refuses_a_type_outside_the_table() {
        let f = fixture(&["read", "write", "admin"]).await;
        let out = act(
            &f.state,
            &alice_client(),
            unsigned(
                vti_rooms::wire::ROOMS_EPOCH_PRUNE_V2_TYPE,
                "did:key:zHost",
                json!({ "roomId": f.room.did, "beforeEpoch": 2 }),
            ),
        )
        .await;
        assert_eq!(code(&out), "rooms/keys/act:typeNotActable", "{out}");
        assert_eq!(
            out["payload"]["details"]["type"],
            vti_rooms::wire::ROOMS_EPOCH_PRUNE_V2_TYPE
        );
    }

    /// Item 9: a mint for a room whose group this VTA holds — for any member, even one the
    /// caller cannot act as — is `sealedRoomMint`; an open room (no group here) still mints.
    #[tokio::test]
    async fn act_refuses_a_mint_for_a_sealed_room_and_completes_one_for_an_open_room() {
        let f = fixture(&["read", "write", "admin"]).await;
        let mint = |room: &str| {
            unsigned(
                vti_rooms::wire::ROOMS_EPOCH_MINT_TYPE,
                "did:key:zHost",
                json!({ "roomId": room, "epoch": 2 }),
            )
        };

        // Open: no group state, so the table applies.
        let out = act(&f.state, &alice_client(), mint(&f.room.did)).await;
        assert_eq!(out["payload"]["principal"], f.alice.did, "{out}");

        // Sealed: bob's persona holds the group — another member, another context.
        found_group(&f, &f.bob.did).await;
        let out = act(&f.state, &alice_client(), mint(&f.room.did)).await;
        assert_eq!(code(&out), "rooms/keys/act:sealedRoomMint", "{out}");
        assert!(
            out["payload"]["message"]
                .as_str()
                .unwrap_or_default()
                .contains("group-renew"),
            "{out}"
        );
    }

    /// Item 2: no member here the caller may act as — whether nobody holds the room, or only
    /// someone in another context does.
    #[tokio::test]
    async fn act_refuses_a_caller_who_is_not_a_member() {
        let f = fixture(&["read"]).await;
        let get = |room: &str| {
            unsigned(
                vti_rooms::wire::ROOMS_RECORDS_GET_V2_TYPE,
                "did:key:zHost",
                json!({ "roomId": room, "key": KEY }),
            )
        };
        let nobody = act(&f.state, &alice_client(), get(&Party::new().did)).await;
        assert_eq!(code(&nobody), "rooms/keys/act:notAMember", "{nobody}");
        let bobs_caller = crate::test_support::admin_claims_for_context("bob");
        let elsewhere = act(&f.state, &bobs_caller, get(&f.room.did)).await;
        assert_eq!(code(&elsewhere), "rooms/keys/act:notAMember", "{elsewhere}");
    }

    /// Item 2: a caller acting as two members of the room must name one; naming one that is
    /// not a member it may act as is `issuerNotPrincipal`.
    #[tokio::test]
    async fn act_asks_an_ambiguous_caller_to_name_the_member() {
        let f = fixture(&["read"]).await;
        grant(&f.state, &f.room, &f.bob.did, "bob", &["read"]).await;
        let both = AuthClaims {
            allowed_contexts: vec!["alice".into(), "bob".into()],
            ..crate::test_support::super_admin_claims()
        };
        let get = |issuer: Option<&str>| {
            let mut d = unsigned(
                vti_rooms::wire::ROOMS_RECORDS_GET_V2_TYPE,
                "did:key:zHost",
                json!({ "roomId": f.room.did, "key": KEY }),
            );
            if let Some(i) = issuer {
                d["issuer"] = json!(i);
            }
            d
        };
        let out = act(&f.state, &both, get(None)).await;
        assert_eq!(code(&out), "rooms/keys/act:principalAmbiguous", "{out}");

        let named = act(&f.state, &both, get(Some(&f.bob.did))).await;
        assert_eq!(named["payload"]["principal"], f.bob.did, "{named}");

        // Alice's caller cannot name bob — and a DID nobody holds reads the same.
        for stranger in [
            f.bob.did.as_str(),
            "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
        ] {
            let out = act(&f.state, &alice_client(), get(Some(stranger))).await;
            assert_eq!(code(&out), "rooms/keys/act:issuerNotPrincipal", "{out}");
            assert_eq!(out["payload"]["details"]["issuer"], stranger);
        }
    }

    /// Item 4: the member's credentials must confer the table's action for the type.
    #[tokio::test]
    async fn act_refuses_an_action_the_member_does_not_hold() {
        let f = fixture(&["read"]).await;
        let out = act(
            &f.state,
            &alice_client(),
            unsigned(
                vti_rooms::wire::ROOMS_RECORDS_PUT_V3_TYPE,
                "did:key:zHost",
                json!({
                    "roomId": f.room.did, "key": KEY, "expectedVersion": 0,
                    "cleartext": { "title": "x" },
                }),
            ),
        )
        .await;
        assert_eq!(code(&out), "rooms/keys/act:actionNotHeld", "{out}");
        assert_eq!(out["payload"]["details"]["action"], "write");
    }

    /// The presentation inserted is narrowed to exactly the table's action, granted to the
    /// member.
    #[tokio::test]
    async fn act_narrows_to_exactly_the_tables_action_granted_to_the_member() {
        let f = fixture(&["read", "write", "admin"]).await;
        let out = act(
            &f.state,
            &alice_client(),
            unsigned(
                vti_rooms::wire::ROOMS_RECORDS_GET_V2_TYPE,
                "did:key:zHost",
                json!({ "roomId": f.room.did, "key": KEY }),
            ),
        )
        .await;
        let leaf: Value = serde_json::from_str(
            out["payload"]["document"]["payload"]["presentation"]["authority"][0]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(leaf["credentialSubject"]["id"], f.alice.did);
        assert_eq!(
            leaf["credentialSubject"]["authority"]["actions"],
            json!(["read"])
        );
        assert!(out["payload"]["expiresAt"].is_string());
    }

    /// Item 3: a delegate — an agent the member equipped — is refused with the standard
    /// `permissionDenied`, on `act` and on `seal` under `signAsPrincipal`.
    #[tokio::test]
    async fn a_delegate_is_refused() {
        let f = fixture(&["read", "write"]).await;
        found_group(&f, &f.alice.did).await;
        let agent = Party::new();
        let entry: vti_common::acl::AclEntry = serde_json::from_value(json!({
            "did": agent.did, "role": "application", "label": null,
            "allowed_contexts": ["alice"], "created_at": 0, "created_by": "test",
            "kind": { "kind": "service", "serviceKind": "ai-agent" },
        }))
        .unwrap();
        vti_common::acl::store_acl_entry(&f.state.acl_ks, &entry)
            .await
            .unwrap();
        let auth = AuthClaims {
            did: agent.did.clone(),
            role: vti_common::acl::Role::Application,
            allowed_contexts: vec!["alice".into()],
            ..crate::test_support::super_admin_claims()
        };
        let out = act(
            &f.state,
            &auth,
            unsigned(
                vti_rooms::wire::ROOMS_RECORDS_GET_V2_TYPE,
                "did:key:zHost",
                json!({ "roomId": f.room.did, "key": KEY }),
            ),
        )
        .await;
        assert_eq!(code(&out), "permissionDenied", "{out}");

        let body = json!({ "roomId": f.room.did, "key": KEY, "version": 1, "author": f.alice.did });
        let out = seal(
            &f.state,
            &auth,
            json!({
                "roomId": f.room.did, "key": KEY, "version": 1,
                "plaintext": b64(&body), "signAsPrincipal": true,
            }),
        )
        .await;
        assert_eq!(code(&out), "permissionDenied", "{out}");
    }

    /// Item 3 rests on what the grantor set, not on what the caller declared: an
    /// `application` entry is a delegate whether it never registered (the default
    /// `Service { Daemon }` kind) or registered itself as a daemon or a companion. An
    /// `admin` entry that registered itself as an AI agent is a delegate too.
    #[tokio::test]
    async fn a_delegate_cannot_declare_itself_the_member() {
        let f = fixture(&["read", "write"]).await;
        found_group(&f, &f.alice.did).await;
        for (role, kind) in [
            (Role::Application, None),
            (
                Role::Application,
                Some(json!({ "kind": "service", "serviceKind": "daemon" })),
            ),
            (
                Role::Application,
                Some(json!({ "kind": "companion", "form-factor": "mobile" })),
            ),
            (Role::Initiator, None),
            (
                Role::Admin,
                Some(json!({ "kind": "service", "serviceKind": "ai-agent" })),
            ),
        ] {
            let agent = Party::new();
            let mut row = json!({
                "did": agent.did, "role": role.to_string(), "label": null,
                "allowed_contexts": ["alice"], "created_at": 0, "created_by": "test",
            });
            if let Some(k) = &kind {
                row["kind"] = k.clone();
            }
            let entry: vti_common::acl::AclEntry = serde_json::from_value(row).unwrap();
            vti_common::acl::store_acl_entry(&f.state.acl_ks, &entry)
                .await
                .unwrap();
            let auth = AuthClaims {
                did: agent.did.clone(),
                role: role.clone(),
                allowed_contexts: vec!["alice".into()],
                ..crate::test_support::super_admin_claims()
            };
            let out = act(
                &f.state,
                &auth,
                unsigned(
                    vti_rooms::wire::ROOMS_RECORDS_GET_V2_TYPE,
                    "did:key:zHost",
                    json!({ "roomId": f.room.did, "key": KEY }),
                ),
            )
            .await;
            assert_eq!(code(&out), "permissionDenied", "{role} {kind:?}: {out}");

            let body =
                json!({ "roomId": f.room.did, "key": KEY, "version": 1, "author": f.alice.did });
            let out = seal(
                &f.state,
                &auth,
                json!({
                    "roomId": f.room.did, "key": KEY, "version": 1,
                    "plaintext": b64(&body), "signAsPrincipal": true,
                }),
            )
            .await;
            assert_eq!(code(&out), "permissionDenied", "{role} {kind:?}: {out}");
        }
    }

    /// An ACL entry for `did`, of `role` and (when given) declared `kind`, acting in
    /// alice's context, and the claims it signs in with.
    async fn entry_for(f: &Fx, did: &str, role: Role, kind: Option<Value>) -> AuthClaims {
        let mut row = json!({
            "did": did, "role": role.to_string(), "label": null,
            "allowed_contexts": ["alice"], "created_at": 0, "created_by": "test",
        });
        if let Some(k) = kind {
            row["kind"] = k;
        }
        let entry: vti_common::acl::AclEntry = serde_json::from_value(row).unwrap();
        vti_common::acl::store_acl_entry(&f.state.acl_ks, &entry)
            .await
            .unwrap();
        AuthClaims {
            did: did.to_string(),
            role,
            allowed_contexts: vec!["alice".into()],
            ..crate::test_support::super_admin_claims()
        }
    }

    /// A caller whose own DID is the member is nobody's delegate: an `initiator` entry
    /// acting as itself — a persona this VTA holds for it — completes `act` naming itself as
    /// `issuer`, and has `seal` sign a body whose `author` is itself. Unnamed, `act` is
    /// still refused: a delegate names the member it acts as.
    #[tokio::test]
    async fn a_delegate_acting_as_itself_is_admitted() {
        let f = fixture(&["read", "write"]).await;
        found_group(&f, &f.alice.did).await;
        let auth = entry_for(&f, &f.alice.did, Role::Initiator, None).await;

        let mut named = unsigned(
            vti_rooms::wire::ROOMS_RECORDS_GET_V2_TYPE,
            "did:key:zHost",
            json!({ "roomId": f.room.did, "key": KEY }),
        );
        named["issuer"] = json!(f.alice.did);
        let out = act(&f.state, &auth, named).await;
        assert_eq!(out["payload"]["principal"], f.alice.did, "{out}");
        assert_eq!(out["payload"]["document"]["issuer"], f.alice.did, "{out}");

        let unnamed = unsigned(
            vti_rooms::wire::ROOMS_RECORDS_GET_V2_TYPE,
            "did:key:zHost",
            json!({ "roomId": f.room.did, "key": KEY }),
        );
        let out = act(&f.state, &auth, unnamed).await;
        assert_eq!(code(&out), "permissionDenied", "{out}");

        let body = json!({ "roomId": f.room.did, "key": KEY, "version": 1, "author": f.alice.did });
        let out = seal(
            &f.state,
            &auth,
            json!({
                "roomId": f.room.did, "key": KEY, "version": 1,
                "plaintext": b64(&body), "signAsPrincipal": true,
            }),
        )
        .await;
        assert!(out["payload"]["sealed"]["ciphertext"].is_string(), "{out}");
    }

    /// Naming another member never helps a delegate, whatever its role or declared kind:
    /// an `initiator`, and an `admin` that declared itself an AI agent or a mediator, each
    /// naming alice — the principal — as `issuer` or `author`, are refused
    /// `permissionDenied`.
    #[tokio::test]
    async fn a_delegate_naming_another_member_is_refused() {
        let f = fixture(&["read", "write"]).await;
        found_group(&f, &f.alice.did).await;
        for (role, kind) in [
            (Role::Initiator, None),
            (Role::Application, None),
            (
                Role::Admin,
                Some(json!({ "kind": "service", "serviceKind": "ai-agent" })),
            ),
            (
                Role::Admin,
                Some(json!({ "kind": "service", "serviceKind": "mediator" })),
            ),
        ] {
            let agent = Party::new();
            let auth = entry_for(&f, &agent.did, role.clone(), kind.clone()).await;
            let mut named = unsigned(
                vti_rooms::wire::ROOMS_RECORDS_GET_V2_TYPE,
                "did:key:zHost",
                json!({ "roomId": f.room.did, "key": KEY }),
            );
            named["issuer"] = json!(f.alice.did);
            let out = act(&f.state, &auth, named).await;
            assert_eq!(code(&out), "permissionDenied", "{role} {kind:?}: {out}");

            let body =
                json!({ "roomId": f.room.did, "key": KEY, "version": 1, "author": f.alice.did });
            let out = seal(
                &f.state,
                &auth,
                json!({
                    "roomId": f.room.did, "key": KEY, "version": 1,
                    "plaintext": b64(&body), "signAsPrincipal": true,
                }),
            )
            .await;
            assert_eq!(code(&out), "permissionDenied", "{role} {kind:?}: {out}");
        }
    }

    #[test]
    fn acting_as_itself_is_an_exact_match_on_the_authenticated_did() {
        let auth = AuthClaims {
            did: "did:key:z6MkCaller".into(),
            ..crate::test_support::super_admin_claims()
        };
        assert!(acts_as_itself(&auth, "did:key:z6MkCaller"));
        assert!(!acts_as_itself(&auth, "did:key:z6MkOther"));
        assert!(!acts_as_itself(&auth, "did:key:z6MkCaller#z6MkCaller"));
        assert!(!acts_as_itself(&auth, ""));
        let anonymous = AuthClaims {
            did: String::new(),
            ..auth
        };
        assert!(
            !acts_as_itself(&anonymous, ""),
            "an empty member never matches"
        );
    }

    /// An entry's room scope (`ext["org.openvtc.rooms"]`, `presentation_rooms`):
    /// absent is every room, a list is only those rooms, and an empty list is no
    /// room — never a wildcard. Read from the stored entry on each request.
    #[tokio::test]
    async fn an_entrys_room_scope_limits_where_it_presents() {
        let f = fixture(&["read", "write"]).await;
        found_group(&f, &f.alice.did).await;
        let client = Party::new();
        let auth = AuthClaims {
            did: client.did.clone(),
            role: Role::Admin,
            allowed_contexts: vec!["alice".into()],
            ..crate::test_support::super_admin_claims()
        };
        let store = |rooms: Option<Vec<&str>>| {
            let mut row = json!({
                "did": client.did, "role": "admin", "label": null,
                "allowed_contexts": ["alice"], "created_at": 0, "created_by": "test",
            });
            if let Some(rooms) = rooms {
                row["presentation_rooms"] = json!(rooms);
            }
            let entry: vti_common::acl::AclEntry = serde_json::from_value(row).unwrap();
            let ks = f.state.acl_ks.clone();
            async move { vti_common::acl::store_acl_entry(&ks, &entry).await.unwrap() }
        };
        let gate =
            || crate::operations::room_member::require_room_in_scope(&f.state, &auth, &f.room.did);

        store(None).await;
        assert!(gate().await.is_ok(), "no list: every room");
        store(Some(vec![f.room.did.as_str()])).await;
        assert!(gate().await.is_ok(), "the room is listed");
        store(Some(vec!["did:key:zSomeOtherRoom"])).await;
        assert!(
            matches!(gate().await, Err(AppError::Forbidden(_))),
            "an unlisted room is refused"
        );
        store(Some(vec![])).await;
        assert!(
            matches!(gate().await, Err(AppError::Forbidden(_))),
            "an empty list is no room, never every room"
        );

        // End to end: act and seal are refused in a room outside the scope.
        store(Some(vec!["did:key:zSomeOtherRoom"])).await;
        let out = act(
            &f.state,
            &auth,
            unsigned(
                vti_rooms::wire::ROOMS_RECORDS_GET_V2_TYPE,
                "did:key:zHost",
                json!({ "roomId": f.room.did, "key": KEY }),
            ),
        )
        .await;
        assert_eq!(code(&out), "permissionDenied", "{out}");
        let body = json!({ "roomId": f.room.did, "key": KEY, "version": 1, "author": f.alice.did });
        let out = seal(
            &f.state,
            &auth,
            json!({
                "roomId": f.room.did, "key": KEY, "version": 1,
                "plaintext": b64(&body), "signAsPrincipal": true,
            }),
        )
        .await;
        assert_eq!(code(&out), "permissionDenied", "{out}");
    }

    /// A room's end time on the entry (`{ "roomId", "until" }`) and the entry's
    /// presentation lifetime cap bound the leaf `rooms/keys/present` mints: no end
    /// time and no cap give the four-hour leaf as before; an end time 30 minutes
    /// away is the leaf's `validUntil`; a one-hour cap gives a one-hour leaf; and
    /// once the end time has passed the room is out of scope and nothing is
    /// minted.
    #[tokio::test]
    async fn an_entrys_room_end_time_and_cap_bound_the_leaf() {
        let f = fixture(&["read", "write"]).await;
        let client = Party::new();
        let auth = AuthClaims {
            did: client.did.clone(),
            role: Role::Admin,
            allowed_contexts: vec!["alice".into()],
            ..crate::test_support::super_admin_claims()
        };
        let store = |until: Option<u64>, cap: Option<u64>| {
            let mut row = json!({
                "did": client.did, "role": "admin", "label": null,
                "allowed_contexts": ["alice"], "created_at": 0, "created_by": "test",
                "presentation_rooms": [f.room.did],
            });
            if let Some(until) = until {
                row["presentation_room_until"] = json!({ f.room.did.clone(): until });
            }
            if let Some(cap) = cap {
                row["presentation_lifetime_secs"] = json!(cap);
            }
            let entry: vti_common::acl::AclEntry = serde_json::from_value(row).unwrap();
            let ks = f.state.acl_ks.clone();
            async move { vti_common::acl::store_acl_entry(&ks, &entry).await.unwrap() }
        };
        let present = || {
            crate::operations::room_oracle::present(
                &f.state,
                &auth,
                &client.did,
                &f.room.did,
                "read",
            )
        };
        // The leaf's own `validUntil`, which is what a host checks, and the
        // `expiresAt` the caller is told: always the same instant.
        let valid_until = |m: &crate::operations::room_oracle::MintedPresentation| {
            let leaf: Value =
                serde_json::from_str(m.presentation["authority"][0].as_str().unwrap()).unwrap();
            let t: std::time::SystemTime =
                crate::clock::parse(leaf["validUntil"].as_str().unwrap()).unwrap();
            let told: std::time::SystemTime = crate::clock::parse(&m.expires_at).unwrap();
            assert_eq!(t, told, "the leaf and expiresAt agree");
            t
        };
        let near = |a: std::time::SystemTime, b: std::time::SystemTime| {
            a.duration_since(b)
                .unwrap_or_else(|e| e.duration())
                .as_secs()
                <= 5
        };
        let now = crate::clock::now;

        // No end time, no cap: the four-hour leaf as before.
        store(None, None).await;
        let m = present().await.expect("mint");
        assert!(near(
            valid_until(&m),
            now() + std::time::Duration::from_hours(4)
        ));
        assert_eq!(m.room_until, None);
        assert_eq!(m.lifetime_cap_secs, None);

        // An end time 30 minutes away is the leaf's `validUntil`, exactly.
        let end = vti_common::auth::session::now_epoch() + 30 * 60;
        store(Some(end), None).await;
        let m = present().await.expect("mint");
        let end_t = crate::clock::from_unix_secs(end as i64).unwrap();
        assert_eq!(valid_until(&m), end_t);
        let detail: Value = serde_json::from_str(&m.audit_detail()).unwrap();
        assert_eq!(
            detail["roomUntil"],
            json!(crate::clock::rfc3339_secs(end_t)),
            "the audit row records the end time applied: {detail}"
        );
        assert_eq!(detail["validUntil"], json!(m.expires_at));

        // A one-hour cap gives a one-hour leaf; with an end time 30 minutes away
        // too, the earlier of the two.
        store(None, Some(3_600)).await;
        let m = present().await.expect("mint");
        assert!(near(
            valid_until(&m),
            now() + std::time::Duration::from_hours(1)
        ));
        assert_eq!(
            serde_json::from_str::<Value>(&m.audit_detail()).unwrap()["lifetimeCapSecs"],
            json!(3_600)
        );
        store(Some(end), Some(3_600)).await;
        assert_eq!(valid_until(&present().await.expect("mint")), end_t);

        // After the end time, the room is out of scope: nothing is minted, the
        // scope gate every member task uses refuses it too, act and seal with
        // `signAsPrincipal` are refused, and `rooms/keys/list` drops the room.
        found_group(&f, &f.alice.did).await;
        let room_did = f.room.did.as_str();
        let listed = |auth: AuthClaims| {
            let state = &f.state;
            async move {
                crate::operations::room_member::held_by_caller(state, &auth)
                    .await
                    .unwrap()
                    .iter()
                    .any(|m| m.room_id() == room_did)
            }
        };
        assert!(listed(auth.clone()).await, "listed before its end");
        let past = vti_common::auth::session::now_epoch() - 1;
        store(Some(past), None).await;
        assert!(
            !listed(auth.clone()).await,
            "dropped from the list after its end"
        );
        let out = act(
            &f.state,
            &auth,
            unsigned(
                vti_rooms::wire::ROOMS_RECORDS_GET_V2_TYPE,
                "did:key:zHost",
                json!({ "roomId": f.room.did, "key": KEY }),
            ),
        )
        .await;
        assert_eq!(code(&out), "permissionDenied", "act after the end: {out}");
        let body = json!({ "roomId": f.room.did, "key": KEY, "version": 1, "author": f.alice.did });
        let out = seal(
            &f.state,
            &auth,
            json!({
                "roomId": f.room.did, "key": KEY, "version": 1,
                "plaintext": b64(&body), "signAsPrincipal": true,
            }),
        )
        .await;
        assert_eq!(code(&out), "permissionDenied", "seal after the end: {out}");
        assert!(
            matches!(present().await, Err(AppError::Forbidden(_))),
            "present after the end time"
        );
        assert!(matches!(
            crate::operations::room_member::require_room_in_scope(&f.state, &auth, &f.room.did)
                .await,
            Err(AppError::Forbidden(_))
        ));
    }

    // ─── rooms/keys/present/0.3 ─────────────────────────────────────────────

    const PRESENT_0_2: &str = vta_sdk::trust_tasks::TASK_ROOMS_KEYS_PRESENT_0_2;
    const PRESENT_0_3: &str = vta_sdk::trust_tasks::TASK_ROOMS_KEYS_PRESENT_0_3;

    /// A delegate-free caller (`admin`, alice's context) whose entry presents in `f`'s room,
    /// with an optional end time for it (epoch seconds) and leaf-lifetime cap.
    async fn present_caller(f: &Fx, until: Option<u64>, cap: Option<u64>) -> AuthClaims {
        let client = Party::new();
        let mut row = json!({
            "did": client.did, "role": "admin", "label": null,
            "allowed_contexts": ["alice"], "created_at": 0, "created_by": "test",
            "presentation_rooms": [f.room.did],
        });
        if let Some(until) = until {
            row["presentation_room_until"] = json!({ f.room.did.clone(): until });
        }
        if let Some(cap) = cap {
            row["presentation_lifetime_secs"] = json!(cap);
        }
        let entry: vti_common::acl::AclEntry = serde_json::from_value(row).unwrap();
        vti_common::acl::store_acl_entry(&f.state.acl_ks, &entry)
            .await
            .unwrap();
        AuthClaims {
            did: client.did.clone(),
            role: Role::Admin,
            allowed_contexts: vec!["alice".into()],
            ..crate::test_support::super_admin_claims()
        }
    }

    /// `rooms/keys/present` at `uri`, through its handler, as the wire answers it.
    async fn present_doc(f: &Fx, auth: &AuthClaims, uri: &str, payload: Value) -> Value {
        let doc = request(uri, payload);
        let out = if uri == PRESENT_0_3 {
            super::super::room_keys::handle_present_v0_3(&f.state, auth, doc).await
        } else {
            super::super::room_keys::handle_present(&f.state, auth, doc).await
        };
        body(out)
    }

    /// The minted leaf's `validUntil`, checked against the `expiresAt` the caller is told.
    fn leaf_until(out: &Value) -> std::time::SystemTime {
        let p = &out["payload"];
        let leaf: Value =
            serde_json::from_str(p["presentation"]["authority"][0].as_str().expect("a leaf"))
                .unwrap();
        let t: std::time::SystemTime =
            crate::clock::parse(leaf["validUntil"].as_str().unwrap()).unwrap();
        let told: std::time::SystemTime =
            crate::clock::parse(p["expiresAt"].as_str().unwrap()).unwrap();
        assert_eq!(t, told, "the leaf and expiresAt agree: {out}");
        t
    }

    /// Every `rooms.keys.present` audit row's `(outcome, detail)`, oldest first.
    async fn present_rows(state: &AppState) -> Vec<(String, Value)> {
        let mut rows: Vec<(String, String, Value)> = state
            .audit_ks
            .prefix_iter_raw("log:")
            .await
            .expect("scan the audit log")
            .iter()
            .filter_map(|(_, v)| serde_json::from_slice::<Value>(v).ok())
            .filter(|r| r["event"]["data"]["action"] == "rooms.keys.present")
            .map(|r| {
                (
                    r["timestamp"].as_str().unwrap_or_default().to_string(),
                    r["event"]["data"]["outcome"]
                        .as_str()
                        .unwrap_or_default()
                        .to_string(),
                    r["event"]["data"]["detail"]
                        .as_str()
                        .and_then(|d| serde_json::from_str(d).ok())
                        .unwrap_or(Value::Null),
                )
            })
            .collect();
        rows.sort_by(|a, b| a.0.cmp(&b.0));
        rows.into_iter().map(|(_, o, d)| (o, d)).collect()
    }

    fn whole(t: std::time::SystemTime) -> std::time::SystemTime {
        vta_sdk::tt_time::truncate_to_seconds(t)
    }

    fn rfc3339(t: std::time::SystemTime) -> String {
        crate::clock::rfc3339_secs(t)
    }

    fn near(a: std::time::SystemTime, b: std::time::SystemTime) -> bool {
        a.duration_since(b)
            .unwrap_or_else(|e| e.duration())
            .as_secs()
            <= 5
    }

    /// `rooms/keys/present/0.3` *Leaf lifetime*: an earlier `validUntil` is the leaf's end,
    /// exactly; a later one changes nothing (the four hours stand); and with the entry's end
    /// time for the room and its leaf-lifetime cap, the earliest of all of them wins.
    #[tokio::test]
    async fn present_0_3_valid_until_only_narrows_the_leaf() {
        let f = fixture(&["read", "write"]).await;
        let ask = |auth: AuthClaims, until: std::time::SystemTime| {
            let f = &f;
            async move {
                present_doc(
                    f,
                    &auth,
                    PRESENT_0_3,
                    json!({ "roomId": f.room.did, "action": "read", "validUntil": rfc3339(until) }),
                )
                .await
            }
        };

        // No entry limits: an end 30 minutes away is the leaf's end, exactly.
        let auth = present_caller(&f, None, None).await;
        let end = whole(crate::clock::now() + std::time::Duration::from_mins(30));
        assert_eq!(leaf_until(&ask(auth.clone(), end).await), end);
        // Ten hours away is later than the four-hour maximum: nothing changes.
        let out = ask(
            auth.clone(),
            crate::clock::now() + std::time::Duration::from_hours(10),
        )
        .await;
        assert!(
            near(
                leaf_until(&out),
                crate::clock::now() + std::time::Duration::from_hours(4)
            ),
            "{out}"
        );

        // The room's end time (20 minutes) is earlier than the request's 30: it wins.
        let room_end = crate::clock::now() + std::time::Duration::from_mins(20);
        let auth =
            present_caller(&f, Some(affinidi_time::unix_seconds(room_end) as u64), None).await;
        assert_eq!(leaf_until(&ask(auth.clone(), end).await), whole(room_end));
        // A request for 10 minutes is earlier than the room's 20: it wins.
        let ten = whole(crate::clock::now() + std::time::Duration::from_mins(10));
        assert_eq!(leaf_until(&ask(auth, ten).await), ten);

        // A one-hour cap is earlier than a request for two hours: the cap wins.
        let auth = present_caller(&f, None, Some(3_600)).await;
        let out = ask(
            auth.clone(),
            crate::clock::now() + std::time::Duration::from_hours(2),
        )
        .await;
        assert!(
            near(
                leaf_until(&out),
                crate::clock::now() + std::time::Duration::from_hours(1)
            ),
            "{out}"
        );
        // A request for 30 minutes is earlier than the cap: it wins.
        assert_eq!(leaf_until(&ask(auth, end).await), end);

        // All three: the room's 20 minutes is the earliest of request, room end and cap.
        let auth = present_caller(
            &f,
            Some(affinidi_time::unix_seconds(room_end) as u64),
            Some(3_600),
        )
        .await;
        assert_eq!(leaf_until(&ask(auth, end).await), whole(room_end));
    }

    /// A `validUntil` at or before the oracle's current time is `malformedRequest`, and
    /// nothing is minted: no presentation, no success audit row.
    #[tokio::test]
    async fn present_0_3_refuses_a_past_valid_until_and_mints_nothing() {
        let f = fixture(&["read"]).await;
        let auth = present_caller(&f, None, None).await;
        for until in [
            crate::clock::now() - std::time::Duration::from_secs(1),
            crate::clock::now() - crate::clock::days(1),
            whole(crate::clock::now()),
        ] {
            let out = present_doc(
                &f,
                &auth,
                PRESENT_0_3,
                json!({ "roomId": f.room.did, "action": "read", "validUntil": rfc3339(until) }),
            )
            .await;
            assert_eq!(code(&out), "malformedRequest", "{out}");
            assert!(out["payload"].get("presentation").is_none(), "{out}");
        }
        assert!(
            present_rows(&f.state).await.is_empty(),
            "no audit row of a mint that did not happen"
        );
    }

    /// `grantId` is recorded in the `rooms.keys.present` audit row as received, beside the
    /// requested end, and is never placed in the presentation.
    #[tokio::test]
    async fn present_0_3_records_the_grant_id_and_keeps_it_out_of_the_presentation() {
        let f = fixture(&["read"]).await;
        let auth = present_caller(&f, None, None).await;
        let grant = "6f1c2a9e-4b7d-4c1e-9a53-2f8d0b7e1c44";
        let end = whole(crate::clock::now() + std::time::Duration::from_mins(45));
        let out = present_doc(
            &f,
            &auth,
            PRESENT_0_3,
            json!({
                "roomId": f.room.did, "action": "read",
                "validUntil": rfc3339(end), "grantId": grant,
                // A client's own description of the grant: ignored, never verified.
                "ext": { "com.example.client": { "readGrant": { "grantId": grant } } },
            }),
        )
        .await;
        assert_eq!(leaf_until(&out), end);
        let presentation = out["payload"]["presentation"].to_string();
        assert!(
            !presentation.contains(grant),
            "the grant id is never in the presentation: {presentation}"
        );
        assert!(!presentation.contains("com.example.client"));

        let rows = present_rows(&f.state).await;
        assert_eq!(rows.len(), 1, "{rows:?}");
        let (outcome, detail) = &rows[0];
        assert_eq!(outcome, "success");
        assert_eq!(detail["grantId"], json!(grant), "{detail}");
        assert_eq!(
            detail["requestedValidUntil"],
            json!(rfc3339(end)),
            "{detail}"
        );
        assert_eq!(detail["validUntil"], json!(rfc3339(end)), "{detail}");
        assert!(detail.get("ext").is_none(), "{detail}");

        // Without either member the row carries neither.
        present_doc(
            &f,
            &auth,
            PRESENT_0_3,
            json!({ "roomId": f.room.did, "action": "read" }),
        )
        .await;
        let rows = present_rows(&f.state).await;
        assert_eq!(rows.len(), 2);
        assert!(rows[1].1.get("grantId").is_none(), "{:?}", rows[1]);
        assert!(
            rows[1].1.get("requestedValidUntil").is_none(),
            "{:?}",
            rows[1]
        );
    }

    /// Two requests that differ only in `grantId` are decided identically: the same leaf for
    /// one the principal holds, the same refusal for one it does not and for a room outside
    /// the caller's entry.
    #[tokio::test]
    async fn present_0_3_grant_id_never_changes_the_decision() {
        let f = fixture(&["read"]).await;
        let auth = present_caller(&f, None, Some(3_600)).await;
        let with_and_without = |payload: Value| {
            let f = &f;
            let auth = auth.clone();
            async move {
                let mut granted = payload.clone();
                granted["grantId"] = json!("grant-0001");
                (
                    present_doc(f, &auth, PRESENT_0_3, payload).await,
                    present_doc(f, &auth, PRESENT_0_3, granted).await,
                )
            }
        };

        // Granted: the same action, the same lifetime.
        let (a, b) = with_and_without(json!({ "roomId": f.room.did, "action": "read" })).await;
        assert!(near(leaf_until(&a), leaf_until(&b)), "{a}\n{b}");
        let actions = |out: &Value| {
            let leaf: Value = serde_json::from_str(
                out["payload"]["presentation"]["authority"][0]
                    .as_str()
                    .unwrap(),
            )
            .unwrap();
            leaf["credentialSubject"].clone()
        };
        assert_eq!(
            actions(&a)["actions"].clone(),
            actions(&b)["actions"].clone()
        );

        // Refused: an action the principal does not hold, either way.
        let (a, b) = with_and_without(json!({ "roomId": f.room.did, "action": "admin" })).await;
        assert_eq!(code(&a), "rooms/keys/present:actionNotHeld", "{a}");
        assert_eq!(code(&a), code(&b), "{a}\n{b}");

        // Refused: a room the caller's entry does not name, either way.
        let (a, b) =
            with_and_without(json!({ "roomId": "did:key:zElsewhere", "action": "read" })).await;
        assert_eq!(code(&a), "permissionDenied", "{a}");
        assert_eq!(code(&a), code(&b), "{a}\n{b}");
    }

    /// A `grantId` outside the schema's 1–128 printable ASCII characters, no whitespace, is
    /// `malformedRequest`, and nothing is minted.
    #[tokio::test]
    async fn present_0_3_refuses_a_malformed_grant_id() {
        let f = fixture(&["read"]).await;
        let auth = present_caller(&f, None, None).await;
        for bad in [
            "x".repeat(129),
            "has space".to_string(),
            "tab\there".to_string(),
            "line\nbreak".to_string(),
            String::new(),
            "caf\u{e9}".to_string(),
        ] {
            let out = present_doc(
                &f,
                &auth,
                PRESENT_0_3,
                json!({ "roomId": f.room.did, "action": "read", "grantId": bad }),
            )
            .await;
            assert_eq!(code(&out), "malformedRequest", "{bad:?}: {out}");
        }
        // The longest the schema allows is fine.
        let out = present_doc(
            &f,
            &auth,
            PRESENT_0_3,
            json!({ "roomId": f.room.did, "action": "read", "grantId": "~".repeat(128) }),
        )
        .await;
        assert!(out["payload"]["presentation"].is_object(), "{out}");
        assert_eq!(present_rows(&f.state).await.len(), 1, "only the good one");
    }

    /// 0.2 is served unchanged beside 0.3: the four-hour leaf, an audit row with neither of
    /// 0.3's members, and its closed request still refusing them.
    #[tokio::test]
    async fn present_0_2_is_unchanged_beside_0_3() {
        let f = fixture(&["read"]).await;
        let auth = present_caller(&f, None, None).await;
        let out = present_doc(
            &f,
            &auth,
            PRESENT_0_2,
            json!({ "roomId": f.room.did, "action": "read" }),
        )
        .await;
        assert!(
            out["type"].as_str().unwrap().starts_with(PRESENT_0_2),
            "{out}"
        );
        assert!(
            near(
                leaf_until(&out),
                crate::clock::now() + std::time::Duration::from_hours(4)
            ),
            "{out}"
        );
        let rows = present_rows(&f.state).await;
        assert_eq!(rows.len(), 1);
        assert!(rows[0].1.get("grantId").is_none());
        assert!(rows[0].1.get("requestedValidUntil").is_none());

        let out = present_doc(
            &f,
            &auth,
            PRESENT_0_2,
            json!({
                "roomId": f.room.did, "action": "read",
                "validUntil": rfc3339(crate::clock::now() + std::time::Duration::from_mins(5)),
            }),
        )
        .await;
        assert_eq!(
            code(&out),
            "malformedRequest",
            "0.2 has no validUntil: {out}"
        );
    }

    /// An action the principal's credentials do not confer is the task's declared
    /// `actionNotHeld` on 0.2 and 0.3, as on `rooms/keys/act`, with nothing minted or
    /// recorded. A room outside the caller's scope is still `permissionDenied` first
    /// (`present_0_3_grant_id_never_changes_the_decision`), so the refusal says nothing about
    /// what the principal holds there.
    #[tokio::test]
    async fn present_refuses_an_action_not_held_in_the_tasks_own_words() {
        let f = fixture(&["read"]).await;
        let auth = alice_client();
        for (ty, prefix) in [
            (PRESENT_0_2, "rooms/keys/present"),
            (PRESENT_0_3, "rooms/keys/present"),
        ] {
            let out = present_doc(
                &f,
                &auth,
                ty,
                json!({ "roomId": f.room.did, "action": "write" }),
            )
            .await;
            assert_eq!(code(&out), format!("{prefix}:actionNotHeld"), "{ty}: {out}");
            assert_eq!(out["payload"]["details"]["action"], "write", "{ty}: {out}");
            assert!(out["payload"].get("presentation").is_none(), "{ty}: {out}");
        }
        assert!(present_rows(&f.state).await.is_empty());
    }

    /// The stored role wins over the token's: an entry narrowed from `admin` to
    /// `application` after sign-in is a delegate on its next request.
    #[tokio::test]
    async fn a_role_narrowed_since_sign_in_is_a_delegate() {
        let f = fixture(&["read", "write"]).await;
        let client = Party::new();
        let entry: vti_common::acl::AclEntry = serde_json::from_value(json!({
            "did": client.did, "role": "application", "label": null,
            "allowed_contexts": ["alice"], "created_at": 0, "created_by": "test",
        }))
        .unwrap();
        vti_common::acl::store_acl_entry(&f.state.acl_ks, &entry)
            .await
            .unwrap();
        let stale_admin_token = AuthClaims {
            did: client.did.clone(),
            ..alice_client()
        };
        assert!(is_delegate(&f.state, &stale_admin_token).await.unwrap());
        // The member's own client: an `admin` entry, registered or not.
        let own = Party::new();
        let entry: vti_common::acl::AclEntry = serde_json::from_value(json!({
            "did": own.did, "role": "admin", "label": null,
            "allowed_contexts": ["alice"], "created_at": 0, "created_by": "test",
            "kind": { "kind": "companion", "form-factor": "browser" },
        }))
        .unwrap();
        vti_common::acl::store_acl_entry(&f.state.acl_ks, &entry)
            .await
            .unwrap();
        let own_auth = AuthClaims {
            did: own.did.clone(),
            ..alice_client()
        };
        assert!(!is_delegate(&f.state, &own_auth).await.unwrap());
    }

    /// Item 8: a document already carrying a presentation, or not fresh, is malformed.
    #[tokio::test]
    async fn act_refuses_a_stale_or_pre_presented_document() {
        let f = fixture(&["read"]).await;
        let mut stale = unsigned(
            vti_rooms::wire::ROOMS_RECORDS_GET_V2_TYPE,
            "did:key:zHost",
            json!({ "roomId": f.room.did, "key": KEY }),
        );
        stale["issuedAt"] = json!("2020-01-01T00:00:00Z");
        assert_eq!(
            code(&act(&f.state, &alice_client(), stale).await),
            "malformedRequest"
        );
        let presented = unsigned(
            vti_rooms::wire::ROOMS_RECORDS_GET_V2_TYPE,
            "did:key:zHost",
            json!({ "roomId": f.room.did, "key": KEY, "presentation": {} }),
        );
        assert_eq!(
            code(&act(&f.state, &alice_client(), presented).await),
            "malformedRequest"
        );
    }

    /// seal 0.2's author checks, in the specification's words.
    #[tokio::test]
    async fn seal_v0_2_checks_the_author_and_the_location() {
        let f = fixture(&["read", "write"]).await;
        let client = alice_client();
        let payload = |body: &Value, version: u64| {
            json!({
                "roomId": f.room.did, "key": KEY, "version": version,
                "plaintext": b64(body), "signAsPrincipal": true,
            })
        };
        let good = json!({ "roomId": f.room.did, "key": KEY, "version": 1, "author": f.alice.did });

        // No group state for alice's persona yet.
        let out = seal(&f.state, &client, payload(&good, 1)).await;
        assert_eq!(code(&out), "rooms/keys/seal:notAMember", "{out}");
        found_group(&f, &f.alice.did).await;

        // An unknown member, and a proof already present.
        let mut unknown = good.clone();
        unknown["colour"] = json!("blue");
        let out = seal(&f.state, &client, payload(&unknown, 1)).await;
        assert_eq!(code(&out), "rooms/keys/seal:bodyInvalid", "{out}");
        let mut proofed = good.clone();
        proofed["proof"] = json!({});
        let out = seal(&f.state, &client, payload(&proofed, 1)).await;
        assert_eq!(code(&out), "rooms/keys/seal:bodyInvalid", "{out}");

        // An author the caller does not act as.
        let mut bobs = good.clone();
        bobs["author"] = json!(f.bob.did);
        let out = seal(&f.state, &client, payload(&bobs, 1)).await;
        assert_eq!(code(&out), "rooms/keys/seal:authorNotPrincipal", "{out}");
        assert_eq!(out["payload"]["details"]["author"], f.bob.did);

        // A body signed for one version and sealed for another.
        let out = seal(&f.state, &client, payload(&good, 2)).await;
        assert_eq!(code(&out), "rooms/keys/seal:locationMismatch", "{out}");

        // And the good one seals.
        let out = seal(&f.state, &client, payload(&good, 1)).await;
        assert!(out["payload"]["sealed"]["ciphertext"].is_string(), "{out}");
    }

    async fn seal_v0_3(state: &AppState, auth: &AuthClaims, payload: Value) -> Value {
        body(
            handle_seal_v0_3(
                state,
                auth,
                request(vta_sdk::trust_tasks::TASK_ROOMS_KEYS_SEAL_0_3, payload),
            )
            .await,
        )
    }

    /// **seal/0.3 accepts what 0.2 refuses** (Recipient item 3, trust-tasks-tf #1027): a
    /// message answering another record, with when it was written and edited, and a file
    /// carrying an image's size and preview. 0.2 refuses each of them `bodyInvalid`; 0.3 signs
    /// the body as given — every member kept, under the persona's proof — and seals it. It
    /// does not consult the room's `recordMembers`: this room has no profile at all.
    #[tokio::test]
    async fn seal_v0_3_accepts_what_0_2_refuses_and_signs_it_as_given() {
        let f = fixture(&["read", "write"]).await;
        found_group(&f, &f.alice.did).await;
        let client = alice_client();
        let payload = |body: &Value| {
            json!({
                "roomId": f.room.did, "key": KEY, "version": 1,
                "plaintext": b64(body), "signAsPrincipal": true,
            })
        };
        let base = json!({ "roomId": f.room.did, "key": KEY, "version": 1, "author": f.alice.did });
        let with = |member: &str, value: Value| {
            let mut b = base.clone();
            b[member] = value;
            b
        };
        let file = |member: &str, value: Value| {
            let mut manifest = json!({ "fileId": "A".repeat(43), "name": "photo.png" });
            manifest[member] = value;
            with("file", manifest)
        };
        let governed = [
            with("kind", json!("message")),
            with(
                "inReplyTo",
                json!({ "key": "giXFLTGBdnnQJRoIsktuIg", "version": 2 }),
            ),
            with("writtenAt", json!("2026-01-01T00:00:00Z")),
            with("editedAt", json!("2026-01-01T00:05:00.5Z")),
            file("width", json!(640)),
            file("height", json!(480)),
            file(
                "preview",
                json!({ "mediaType": "image/webp", "data": "UklGRhIAAABXRUJQ" }),
            ),
        ];
        for body in &governed {
            let out = seal(&f.state, &client, payload(body)).await;
            assert_eq!(
                code(&out),
                "rooms/keys/seal:bodyInvalid",
                "0.2: {body} {out}"
            );
            let out = seal_v0_3(&f.state, &client, payload(body)).await;
            assert!(
                out["payload"]["sealed"]["ciphertext"].is_string(),
                "0.3: {body} {out}"
            );
        }

        // All of them at once, opened again: signed as the persona, every member as sent.
        let mut message = with("kind", json!("message"));
        message["body"] = json!("Do not reprice before renewal.");
        message["inReplyTo"] = json!({ "key": "giXFLTGBdnnQJRoIsktuIg" });
        message["writtenAt"] = json!("2026-01-01T00:00:00Z");
        let out = seal_v0_3(&f.state, &client, payload(&message)).await;
        let sealed = &out["payload"]["sealed"];
        let opened = room_groups::open_record(
            &f.state.room_groups_ks,
            &Member::new(&f.room.did, &f.alice.did).unwrap(),
            KEY,
            1,
            sealed["ciphertext"].as_str().unwrap(),
            sealed["nonce"].as_str().unwrap(),
            sealed["epoch"].as_u64().unwrap() as u32,
        )
        .await
        .unwrap();
        let mut signed: Value = serde_json::from_slice(&opened).unwrap();
        assert!(signed["proof"].is_object(), "{signed}");
        signed.as_object_mut().unwrap().remove("proof");
        assert_eq!(signed, message);
    }

    /// seal/0.3 checks each new member's shape, and still refuses what 0.2 refuses: an
    /// unknown member is unknown in both.
    #[tokio::test]
    async fn seal_v0_3_refuses_a_malformed_member() {
        let f = fixture(&["read", "write"]).await;
        found_group(&f, &f.alice.did).await;
        let client = alice_client();
        let base = json!({ "roomId": f.room.did, "key": KEY, "version": 1, "author": f.alice.did });
        for (member, value) in [
            ("kind", json!("Message")),
            ("kind", json!("")),
            ("inReplyTo", json!("giXFLTGBdnnQJRoIsktuIg")),
            ("inReplyTo", json!({ "key": "k", "version": 0 })),
            ("writtenAt", json!("2026-01-01T09:00:00+09:00")),
            ("editedAt", json!("2026-01-01")),
            ("file", json!({ "width": 0 })),
            (
                "file",
                json!({ "preview": { "mediaType": "image/svg+xml", "data": "PHN2Zz4" } }),
            ),
            ("colour", json!("blue")),
        ] {
            let mut body = base.clone();
            body[member] = value;
            let out = seal_v0_3(
                &f.state,
                &client,
                json!({
                    "roomId": f.room.did, "key": KEY, "version": 1,
                    "plaintext": b64(&body), "signAsPrincipal": true,
                }),
            )
            .await;
            assert_eq!(code(&out), "rooms/keys/seal:bodyInvalid", "{body} {out}");
        }
    }

    /// Without `signAsPrincipal`, 0.2 is 0.1: the bytes are sealed exactly as given.
    #[tokio::test]
    async fn seal_v0_2_without_the_flag_seals_the_bytes_given() {
        let f = fixture(&["read", "write"]).await;
        found_group(&f, &f.alice.did).await;
        let bytes = json!({ "anything": "the writer signed" });
        let out = seal(
            &f.state,
            &alice_client(),
            json!({ "roomId": f.room.did, "key": KEY, "version": 1, "plaintext": b64(&bytes) }),
        )
        .await;
        let sealed = &out["payload"]["sealed"];
        let opened = room_groups::open_record(
            &f.state.room_groups_ks,
            &Member::new(&f.room.did, &f.alice.did).unwrap(),
            KEY,
            1,
            sealed["ciphertext"].as_str().unwrap(),
            sealed["nonce"].as_str().unwrap(),
            sealed["epoch"].as_u64().unwrap() as u32,
        )
        .await
        .unwrap();
        assert_eq!(opened, serde_json::to_vec(&bytes).unwrap());
    }

    // ─── read / browse / backfill: as the principal, never as this VTA ──────

    /// A stand-in host on loopback that records every document it receives and answers
    /// `rooms/records/{get,list}` and `rooms/epoch/chain` signed as itself.
    async fn recording_host() -> (Party, Value, Arc<Mutex<Vec<Value>>>) {
        recording_host_serving(json!({ "cleartext": { "title": "t" } })).await
    }

    /// [`recording_host`], answering `rooms/records/get` with `content` (`cleartext` or
    /// `sealed`) for the requested key at version 1, and `rooms/records/list` with its
    /// `listed` rows.
    async fn recording_host_serving(content: Value) -> (Party, Value, Arc<Mutex<Vec<Value>>>) {
        recording_host_during(content, None).await
    }

    /// [`recording_host_serving`], and the entry of `ends` is removed before it answers.
    async fn recording_host_during(
        content: Value,
        ends: Option<(vti_common::store::KeyspaceHandle, String)>,
    ) -> (Party, Value, Arc<Mutex<Vec<Value>>>) {
        let party = Party::new();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let host_did = party.did.clone();
        let secret = party.secret_multibase.clone();
        let log = seen.clone();
        let app = axum::Router::new().route(
            "/trust-tasks",
            axum::routing::post(move |axum::Json(req): axum::Json<Value>| {
                let host_did = host_did.clone();
                let secret = secret.clone();
                let log = log.clone();
                let content = content.clone();
                let ends = ends.clone();
                async move {
                    log.lock().unwrap().push(req.clone());
                    if let Some((acl_ks, did)) = ends {
                        vti_common::acl::delete_acl_entry(&acl_ks, &did)
                            .await
                            .unwrap();
                    }
                    let task = req["type"].as_str().unwrap_or_default().to_string();
                    let room_id = req["payload"]["roomId"].clone();
                    let payload = if task == vti_rooms::wire::ROOMS_RECORDS_GET_V2_TYPE {
                        let mut record = json!({
                            "key": req["payload"]["key"], "version": 1, "status": "active",
                            "updatedAt": "2026-01-01T00:00:00Z",
                        });
                        for (k, v) in content.as_object().unwrap() {
                            if ["listed", "head", "chain"].contains(&k.as_str()) {
                                continue;
                            }
                            record[k] = v.clone();
                        }
                        record
                    } else if [
                        vti_rooms::wire::ROOMS_RECORDS_LIST_V5_TYPE,
                        vti_rooms::wire::ROOMS_RECORDS_LIST_V6_TYPE,
                    ]
                    .contains(&task.as_str())
                    {
                        json!({ "records": content.get("listed").cloned().unwrap_or(json!([])) })
                    } else {
                        let mut chain = json!({ "roomId": room_id, "links": [] });
                        if let Some(more) = content.get("chain").and_then(Value::as_object) {
                            chain.as_object_mut().unwrap().extend(more.clone());
                        }
                        chain
                    };
                    let mut payload = payload;
                    if let Some(head) = content.get("head").and_then(Value::as_object)
                        && task.contains("rooms/records/")
                    {
                        payload.as_object_mut().unwrap().extend(head.clone());
                    }
                    let mut doc: TrustTask<Value> = serde_json::from_value(json!({
                        "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
                        "type": format!("{task}#response"),
                        "issuer": host_did,
                        "recipient": req["issuer"],
                        "issuedAt": vta_sdk::tt_time::now_rfc3339_offset(),
                        "threadId": req["id"],
                        "payload": payload,
                    }))
                    .unwrap();
                    vta_sdk::trust_task_sign::sign_in_place(&mut doc, &host_did, &secret)
                        .await
                        .unwrap();
                    (
                        axum::http::StatusCode::OK,
                        serde_json::to_string(&doc).unwrap(),
                    )
                }
            }),
        );
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let mb = party.did.strip_prefix("did:key:").unwrap().to_string();
        let vm = format!("{}#{mb}", party.did);
        let doc = json!({
            "@context": ["https://www.w3.org/ns/did/v1"],
            "id": party.did,
            "verificationMethod": [{
                "id": vm, "type": "Multikey", "controller": party.did, "publicKeyMultibase": mb,
            }],
            "authentication": [vm],
            "assertionMethod": [vm],
            "service": [{
                "id": format!("{}#rest", party.did), "type": "TrustTaskHTTPS",
                "serviceEndpoint": format!("http://127.0.0.1:{port}"),
            }],
        });
        (party, doc, seen)
    }

    /// Who signed the epoch floor of [`a_signed_floor`]; nothing answers for it.
    const PRUNER: &str = "did:web:127.0.0.1%3A9";

    /// An epoch floor's authority for `room`, whose signer has to be looked up.
    fn a_signed_floor(room: &str) -> Value {
        let mut doc = request(
            vti_rooms::wire::ROOMS_EPOCH_PRUNE_V2_TYPE,
            json!({ "roomId": room, "beforeEpoch": 2,
                    "presentation": { "membership": "none", "authority": ["none"] } }),
        );
        doc.issuer = Some(PRUNER.into());
        doc.issued_at = Some(trust_tasks_rs::issued_at_now());
        let vm = format!("{PRUNER}#k");
        crate::test_support::sign_with_vm(9, &vm, "assertionMethod", &mut doc);
        json!({ "epochFloor": 1, "epochFloorAuthority": doc })
    }

    /// Removes an entry as `room` is looked up, once its host was asked.
    struct AtTheAnchor {
        room: String,
        asked: Arc<Mutex<Vec<Value>>>,
        ends: (vti_common::store::KeyspaceHandle, String),
    }

    impl affinidi_did_resolver_cache_sdk::AsyncResolver for AtTheAnchor {
        fn name(&self) -> &str {
            "test-at-the-anchor"
        }

        fn resolve<'a>(
            &'a self,
            did: &'a affinidi_tdk::did_common::DID,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<Output = affinidi_did_resolver_cache_sdk::Resolution>
                    + Send
                    + 'a,
            >,
        > {
            Box::pin(async move {
                if did.to_string() == self.room && !self.asked.lock().unwrap().is_empty() {
                    let (acl_ks, did) = &self.ends;
                    vti_common::acl::delete_acl_entry(acl_ks, did)
                        .await
                        .unwrap();
                }
                None
            })
        }
    }

    /// What a room's host answers is opened, kept and handed back only for a caller whose
    /// access is as it was when the host has answered.
    #[tokio::test]
    async fn a_hosts_answer_is_used_only_for_a_caller_who_still_stands() {
        use super::super::room_group as rooms;
        use crate::auth::standing::{ClaimsSource, with_dispatch};
        // `anchor`: once the host has answered, as the room's own log is looked up to
        // compare the answer with, or whoever signed the epoch floor it carries. `chain` is
        // handed such a floor by its caller, and asks no host.
        for ends_at in ["", "host", "anchor"] {
            for task in ["read", "browse", "backfill", "chain"] {
                let ends = !ends_at.is_empty();
                if ends_at == "host" && task == "chain" {
                    continue;
                }
                let floored = ["backfill", "chain"].contains(&task);
                let mut f = fixture(&["read", "write"]).await;
                found_group(&f, &f.alice.did).await;
                let caller = Party::new().did;
                let entry =
                    vti_common::acl::AclEntry::new(&caller, vti_common::acl::Role::Admin, "test")
                        .with_contexts(vec!["alice".into()]);
                let acl_ks = f.state.acl_ks.clone();
                vti_common::acl::store_acl_entry(&acl_ks, &entry)
                    .await
                    .unwrap();
                let (host, host_doc, seen) = recording_host_during(
                    json!({ "status": "retracted", "chain": a_signed_floor(&f.room.did), "head": {
                        "dataCommitment": "AAAA", "recordCount": 1, "headVersion": 1 } }),
                    (ends_at == "host").then(|| (acl_ks.clone(), caller.clone())),
                )
                .await;
                let mut resolver = affinidi_did_resolver_cache_sdk::DIDCacheClient::new(
                    affinidi_did_resolver_cache_sdk::config::DIDCacheConfigBuilder::default()
                        .build(),
                )
                .await
                .unwrap();
                if ends_at == "anchor" {
                    use affinidi_did_resolver_cache_sdk::MethodName;
                    let (room, method) = if floored {
                        (PRUNER.to_string(), MethodName::Web)
                    } else {
                        (f.room.did.clone(), MethodName::Key)
                    };
                    let asked = if task == "chain" {
                        Arc::new(Mutex::new(vec![Value::Null]))
                    } else {
                        seen.clone()
                    };
                    let looked_up = AtTheAnchor {
                        room,
                        asked,
                        ends: (acl_ks.clone(), caller.clone()),
                    };
                    resolver
                        .prepend_resolver(method, Box::new(looked_up))
                        .unwrap();
                }
                resolver
                    .add_did_document(&host.did, serde_json::from_value(host_doc).unwrap())
                    .await;
                f.state.did_resolver = Some(resolver);
                let auth =
                    crate::messaging::auth::auth_from_did(&caller, &acl_ks, &f.state.sessions_ks)
                        .await
                        .unwrap();
                let about = json!({ "roomId": f.room.did, "host": host.did });
                let mut about_key = about.clone();
                about_key["key"] = json!(KEY);
                let ask = async {
                    use vta_sdk::trust_tasks as uris;
                    match task {
                        "read" => {
                            let doc = request(uris::TASK_ROOMS_KEYS_READ_0_1, about_key);
                            rooms::handle_read(&f.state, &auth, doc).await
                        }
                        "browse" => {
                            let doc = request(uris::TASK_ROOMS_KEYS_BROWSE_0_3, about);
                            rooms::handle_browse_v0_3(&f.state, &auth, doc).await
                        }
                        "chain" => {
                            let mut floor = a_signed_floor(&f.room.did);
                            floor["roomId"] = json!(f.room.did);
                            let doc = request(uris::TASK_ROOMS_KEYS_CHAIN_0_3, floor);
                            rooms::handle_chain_v0_3(&f.state, &auth, doc).await
                        }
                        _ => {
                            let doc = request(uris::TASK_ROOMS_KEYS_BACKFILL_0_2, about);
                            rooms::handle_backfill_v0_2(&f.state, &auth, doc).await
                        }
                    }
                };
                let sender = ClaimsSource::Sender;
                let out = with_dispatch(&f.state, sender, &auth, Vec::new(), ask).await;
                let out = body(out);
                let asked = usize::from(task != "chain");
                assert_eq!(
                    seen.lock().unwrap().len(),
                    asked,
                    "{task}: the host was asked"
                );
                assert_eq!(code(&out) == "permissionDenied", ends, "{task}: {out}");
                if !ends {
                    assert!(
                        out["type"].as_str().unwrap().ends_with("#response"),
                        "{out}"
                    );
                }
            }
        }
    }

    /// **The defect, found live**: a context-scoped caller's `read` / `browse` / `backfill`
    /// presented to, and signed as, this VTA's own DID — and failed, because the caller may
    /// not sign with the VTA's `#key-0`. Now each document the host receives is the
    /// persona's: issuer, signer and leaf subject, and the VTA's DID is in none of them.
    #[tokio::test]
    async fn read_browse_and_backfill_act_as_the_principal_for_a_context_scoped_caller() {
        let mut f = fixture(&["read", "write"]).await;
        found_group(&f, &f.alice.did).await;
        let (host, host_doc, seen) = recording_host_serving(json!({ "status": "retracted" })).await;
        let mut resolver = affinidi_did_resolver_cache_sdk::DIDCacheClient::new(
            affinidi_did_resolver_cache_sdk::config::DIDCacheConfigBuilder::default().build(),
        )
        .await
        .unwrap();
        resolver
            .add_did_document(&host.did, serde_json::from_value(host_doc).unwrap())
            .await;
        f.state.did_resolver = Some(resolver);
        let vta_did = f.state.config.read().await.vta_did.clone().unwrap();
        let client = alice_client();
        assert!(!client.is_super_admin(), "the caller the defect hit");

        let read = body(
            super::super::room_group::handle_read(
                &f.state,
                &client,
                request(
                    vta_sdk::trust_tasks::TASK_ROOMS_KEYS_READ_0_1,
                    json!({ "roomId": f.room.did, "key": KEY, "host": host.did }),
                ),
            )
            .await,
        );
        assert!(
            read["type"].as_str().unwrap().ends_with("#response"),
            "{read}"
        );
        let browse = body(
            super::super::room_group::handle_browse_v0_3(
                &f.state,
                &client,
                request(
                    vta_sdk::trust_tasks::TASK_ROOMS_KEYS_BROWSE_0_3,
                    json!({ "roomId": f.room.did, "host": host.did }),
                ),
            )
            .await,
        );
        assert!(
            browse["type"].as_str().unwrap().ends_with("#response"),
            "{browse}"
        );
        let backfill = body(
            super::super::room_group::handle_backfill_v0_2(
                &f.state,
                &client,
                request(
                    vta_sdk::trust_tasks::TASK_ROOMS_KEYS_BACKFILL_0_2,
                    json!({ "roomId": f.room.did, "host": host.did }),
                ),
            )
            .await,
        );
        assert!(
            backfill["type"].as_str().unwrap().ends_with("#response"),
            "{backfill}"
        );

        let received = seen.lock().unwrap().clone();
        assert_eq!(received.len(), 3);
        for doc in &received {
            let text = doc.to_string();
            assert!(
                !text.contains(&vta_did),
                "the VTA's DID reached the host: {text}"
            );
            assert!(
                !text.contains(&client.did),
                "the client's DID reached the host"
            );
            assert_eq!(doc["issuer"], f.alice.did);
            assert!(
                doc["proof"]["verificationMethod"]
                    .as_str()
                    .unwrap()
                    .starts_with(&format!("{}#", f.alice.did))
            );
            let leaf: Value = serde_json::from_str(
                doc["payload"]["presentation"]["authority"][0]
                    .as_str()
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(leaf["credentialSubject"]["id"], f.alice.did);
            assert_eq!(
                leaf["credentialSubject"]["authority"]["actions"],
                json!(["read"])
            );
        }
    }

    /// A room this VTA holds a group for is sealed: a record its host answers in the clear
    /// is refused, not passed on as an open room's. With no group it is an open room's.
    #[tokio::test]
    async fn read_refuses_cleartext_for_a_room_known_to_be_sealed() {
        for how in sealed_or_not() {
            let held = how.is_some();
            let mut f = fixture(&["read", "write"]).await;
            if let Some(how) = how {
                known_sealed_by(&f, how, &f.alice.did).await;
            }
            let (host, host_doc, _seen) = recording_host().await;
            f.state.did_resolver = Some(resolver_with(&host.did, host_doc).await);
            let read = body(
                super::super::room_group::handle_read(
                    &f.state,
                    &alice_client(),
                    request(
                        vta_sdk::trust_tasks::TASK_ROOMS_KEYS_READ_0_1,
                        json!({ "roomId": f.room.did, "key": KEY, "host": host.did }),
                    ),
                )
                .await,
            );
            let shown = &read["payload"]["cleartext"];
            // Said only by an agent that looked, so a client can tell one that did not.
            assert_eq!(
                read["payload"]["ext"]["org.openvtc.rooms"]["notKnownSealed"] == true,
                !held,
                "{how:?}: {read}"
            );
            if held {
                assert!(shown.is_null(), "{how:?}: {read}");
                assert!(read.to_string().contains("sealed"), "{read}");
            } else {
                assert_eq!(shown["title"], "t", "{read}");
            }
        }
    }

    /// `rooms/keys/act` at any version this VTA serves.
    async fn act_at(version: &str, state: &AppState, auth: &AuthClaims, document: Value) -> Value {
        use vta_sdk::trust_tasks::*;
        let doc = request(version, json!({ "document": document }));
        body(match version {
            TASK_ROOMS_KEYS_ACT_0_8 => handle_act_v0_8(state, auth, doc).await,
            TASK_ROOMS_KEYS_ACT_0_9 => handle_act_v0_9(state, auth, doc).await,
            TASK_ROOMS_KEYS_ACT_0_10 => handle_act_v0_10(state, auth, doc).await,
            TASK_ROOMS_KEYS_ACT_0_11 => handle_act_v0_11(state, auth, doc).await,
            TASK_ROOMS_KEYS_ACT_0_12 => handle_act_v0_12(state, auth, doc).await,
            TASK_ROOMS_KEYS_ACT_0_13 => handle_act_v0_13(state, auth, doc).await,
            other => panic!("not served: {other}"),
        })
    }

    #[allow(deprecated)] // the versions still served
    const ACT_VERSIONS: &[&str] = &[
        vta_sdk::trust_tasks::TASK_ROOMS_KEYS_ACT_0_8,
        vta_sdk::trust_tasks::TASK_ROOMS_KEYS_ACT_0_9,
        vta_sdk::trust_tasks::TASK_ROOMS_KEYS_ACT_0_10,
        vta_sdk::trust_tasks::TASK_ROOMS_KEYS_ACT_0_11,
        vta_sdk::trust_tasks::TASK_ROOMS_KEYS_ACT_0_12,
        vta_sdk::trust_tasks::TASK_ROOMS_KEYS_ACT_0_13,
    ];

    /// An open room's record at each `rooms/records/put` version, and from 0.4 one naming a
    /// file, whose key the record carries: `(type, payload)`.
    #[allow(deprecated)] // the table names the superseded versions
    fn cleartext_puts(room: &str) -> Vec<(&'static str, Value)> {
        use trust_tasks_rs::Payload as _;
        use vti_rooms::files;
        use vti_specs::rooms::records::put;
        let put = |cleartext: Value| json!({ "roomId": room, "key": KEY, "expectedVersion": 0, "cleartext": cleartext });
        let key = files::new_file_key();
        let mut sealed = files::seal_file(
            &key,
            files::FileBinding {
                room_id: room.to_string(),
                file_id: files::new_file_id(),
                epoch: 1,
                segment_size: files::DEFAULT_SEGMENT_SIZE,
            },
            "terms.txt",
            None,
            b"for the members only",
            files::Padding::None,
        )
        .unwrap();
        sealed.file.file_key = Some(files::encode_file_key(&key));
        let file = || {
            let mut p = put(json!({ "body": "", "file": sealed.file }));
            p["blobs"] = json!([sealed.file.blob_ref]);
            p
        };
        let text = || put(json!({ "title": "Terms", "body": "for the members only" }));
        vec![
            (put::v0_1::Payload::TYPE_URI, text()),
            (put::v0_2::Payload::TYPE_URI, text()),
            (put::v0_3::Payload::TYPE_URI, text()),
            (put::v0_4::Payload::TYPE_URI, text()),
            (put::v0_4::Payload::TYPE_URI, file()),
            (put::v0_5::Payload::TYPE_URI, text()),
            (put::v0_5::Payload::TYPE_URI, file()),
        ]
    }

    /// A record in the clear, or a file whose key the record carries, is completed for no
    /// room this VTA knows to be sealed for the member, however it knows it, at any version
    /// of the request or of the write, whatever the client was told the room is. The host
    /// then gets nothing: a client has only the completed document to send. With no group, or
    /// where only another member's KeyPackage or group is held, each is an open room's.
    #[tokio::test]
    async fn act_completes_no_cleartext_write_for_a_room_known_to_be_sealed() {
        let alices = SEALED_FOR_ONE_BY.iter().map(|how| (Some(*how), "alice"));
        let cases = sealed_or_not().map(|how| (how, "bob")).chain(alices);
        for holder in cases {
            let f = fixture(&["read", "write"]).await;
            let (how, whose) = holder;
            let sealed = how.filter(|h| whose == "alice" || SEALED_BY.contains(h));
            if let Some(how) = how {
                let persona = if whose == "alice" {
                    &f.alice.did
                } else {
                    &f.bob.did
                };
                known_sealed_by(&f, how, persona).await;
            }
            let mut completed = 0;
            for version in ACT_VERSIONS {
                for (put, payload) in cleartext_puts(&f.room.did) {
                    let case = format!("{version} {put} held by {holder:?}");
                    let document = unsigned(put, "did:key:zHost", payload);
                    let out = act_at(version, &f.state, &alice_client(), document).await;
                    if code(&out) == "rooms/keys/act:typeNotActable" {
                        continue;
                    }
                    let document = &out["payload"]["document"];
                    if sealed.is_some() {
                        assert!(document.is_null(), "{case}: {out}");
                        assert!(out.to_string().contains("is sealed"), "{case}: {out}");
                        assert!(!out.to_string().contains("members only"), "{case}: {out}");
                    } else {
                        assert!(document["proof"].is_object(), "{case}: {out}");
                        completed += 1;
                    }
                }
            }
            if sealed.is_none() {
                assert!(completed > 20, "only {completed} were completed");
            }
            // What a member writes in a sealed room is completed as before.
            let sealed = unsigned(
                vti_rooms::wire::ROOMS_RECORDS_PUT_V3_TYPE,
                "did:key:zHost",
                json!({ "roomId": f.room.did, "key": KEY, "expectedVersion": 0,
                        "sealed": { "ciphertext": "AAAA", "nonce": "AAAAAAAAAAAAAAAA", "epoch": 1 } }),
            );
            let out = act(&f.state, &alice_client(), sealed).await;
            assert!(out["payload"]["document"]["proof"].is_object(), "{out}");
        }
    }

    /// The general signing doors sign no cleartext write for such a room either. What is known
    /// for another member alone counts only where the document names nobody it is from.
    #[tokio::test]
    async fn no_signing_door_signs_a_cleartext_write_for_a_room_known_to_be_sealed() {
        use vti_common::vault::{
            SecretKind, SiteTarget, StoredVaultEntry, VaultEntry, VaultSecret, VaultStatus,
            put_stored_vault_entry,
        };
        for how in sealed_or_not() {
            let everybodys = how.is_some_and(|h| SEALED_BY.contains(&h));
            let f = fixture(&["read", "write"]).await;
            if let Some(how) = how {
                known_sealed_by(&f, how, &f.bob.did).await;
            }
            let caller = crate::test_support::super_admin_claims();
            crate::test_support::give_key_to(&f.state, &f.alice.key_id, &caller.did).await;
            // The vault signs with no internal key, which the fixture's personas have.
            let created = body(
                super::super::keys::handle_create(
                    &f.state,
                    &caller,
                    request(
                        "https://trusttasks.org/spec/keys/create/0.1",
                        json!({ "keyType": "ed25519", "derivationPath": "", "label": "persona",
                                "contextId": "alice" }),
                    ),
                )
                .await,
            );
            let key = &created["payload"]["key"];
            let principal = format!("did:key:{}", key["publicKey"].as_str().unwrap());
            // Kept as stored: the name answered resolves in the creator's namespace.
            let handle = vta_keys::owner::handle_of(&f.state.keys_ks, &caller.did, None)
                .await
                .unwrap();
            let key_id = vta_keys::owner::resolve(
                &f.state.keys_ks,
                handle.as_deref(),
                key["keyId"].as_str().unwrap(),
            )
            .await
            .unwrap();
            let stamp = "2026-01-01T00:00:00Z".to_string();
            put_stored_vault_entry(
                &f.state.vault_ks,
                &StoredVaultEntry {
                    entry: VaultEntry {
                        id: "persona-1".into(),
                        context_id: "alice".into(),
                        targets: vec![SiteTarget::WebOrigin {
                            origin: "https://rp.example".into(),
                        }],
                        label: "Persona".into(),
                        secret_kind: SecretKind::DidSelfIssued,
                        tags: Vec::new(),
                        notes: None,
                        favicon: None,
                        selectors: Vec::new(),
                        custom_field_names: Vec::new(),
                        attachments: Vec::new(),
                        expires_at: None,
                        breached_at: None,
                        password_changed_at: None,
                        created_at: stamp.clone(),
                        created_by: None,
                        updated_at: stamp,
                        updated_by: None,
                        last_used_at: None,
                        version: 1,
                        principal_did: Some(principal.clone()),
                        status: VaultStatus::Active,
                        archived_at: None,
                        deleted_at: None,
                        grace_until: None,
                    },
                    secret: VaultSecret::DidSelfIssued {
                        did: principal.clone(),
                        signing_key_id: key_id,
                        secure_notes: None,
                    },
                },
            )
            .await
            .unwrap();
            for (put, payload) in cleartext_puts(&f.room.did) {
                let mut document = unsigned(put, "did:key:zHost", payload);
                document["issuer"] = json!(f.alice.did);
                let signed = body(
                    super::super::keys::handle_sign_document(
                        &f.state,
                        &caller,
                        request(
                            vta_sdk::trust_tasks::TASK_KEYS_SIGN_DOCUMENT_0_1,
                            json!({ "keyId": f.alice.key_id, "document": document,
                                    "proofPurpose": "authentication" }),
                        ),
                    )
                    .await,
                );
                document["issuer"] = json!(principal);
                let vault = body(
                    super::super::vault::handle_sign_trust_task(
                        &f.state,
                        &caller,
                        request(
                            vta_sdk::trust_tasks::TASK_VAULT_SIGN_TRUST_TASK_0_2,
                            json!({ "entryId": "persona-1", "unsignedEnvelope": document }),
                        ),
                    )
                    .await,
                );
                document.as_object_mut().unwrap().remove("issuer");
                let derived = body(
                    super::super::keys::handle_derive_and_sign_document(
                        &f.state,
                        &caller,
                        request(
                            vta_sdk::trust_tasks::TASK_KEYS_DERIVE_AND_SIGN_DOCUMENT_0_1,
                            json!({ "keyType": "ed25519", "derivationPath": "m/26'/9'/0'",
                                    "document": document }),
                        ),
                    )
                    .await,
                );
                for (door, out) in [("sign", signed), ("vault", vault), ("derive", derived)] {
                    let held = everybodys || (door == "derive" && how.is_some());
                    let proven = out.to_string().contains("proofValue");
                    assert_eq!(proven, !held, "{door} {put} {how:?}: {out}");
                    assert_eq!(
                        out.to_string().contains("is sealed"),
                        held,
                        "{door} {how:?}: {out}"
                    );
                }
            }
        }
    }

    /// The host reads the room id it is sent as it likes, so no signing door signs a cleartext
    /// write under another spelling of a sealed room's id, or another DID of its log.
    #[tokio::test]
    async fn another_spelling_of_a_sealed_rooms_id_is_signed_nowhere() {
        const REAL: &str = "did:webvh:QmRoomScid1234567890:rooms.example%3A8443:deal";
        let spellings = [
            REAL,
            "did:webvh:QmRoomScid1234567890:rooms.example%3a8443:deal",
            "did:webvh:QmRoomScid1234567890:ROOMS.example%3A8443:deal",
            "did:webvh:QmRoomScid1234567890:rooms%2Eexample%3A8443:deal",
            "did:webvh:QmRoomScid1234567890:rooms.example%3A8443:deal#x",
            " did:webvh:QmRoomScid1234567890:rooms.example%3A8443:deal",
            "did:webvh:QmRoomScid1234567890:elsewhere.example:deal",
            "did:scid:vh:1:QmRoomScid1234567890?src=rooms.example%3A8443/deal",
            "did:scid:vh:1:QmRoomScid1234567890",
        ];
        for how in sealed_or_not() {
            let mut f = fixture(&["read", "write"]).await;
            f.room.did = REAL.into();
            if let Some(how) = how {
                known_sealed_by(&f, how, &f.alice.did).await;
            }
            let caller = crate::test_support::super_admin_claims();
            crate::test_support::give_key_to(&f.state, &f.alice.key_id, &caller.did).await;
            for id in spellings {
                let mut document = unsigned(
                    vti_rooms::wire::ROOMS_RECORDS_PUT_V3_TYPE,
                    "did:key:zHost",
                    json!({ "roomId": id, "key": KEY, "expectedVersion": 0,
                            "cleartext": { "body": "b" } }),
                );
                let acted = act(&f.state, &alice_client(), document.clone()).await;
                assert!(!acted.to_string().contains("proofValue"), "{id:?}: {acted}");
                let derived = body(
                    super::super::keys::handle_derive_and_sign_document(
                        &f.state,
                        &caller,
                        request(
                            vta_sdk::trust_tasks::TASK_KEYS_DERIVE_AND_SIGN_DOCUMENT_0_1,
                            json!({ "keyType": "ed25519", "derivationPath": "m/26'/9'/0'",
                                    "document": document }),
                        ),
                    )
                    .await,
                );
                document["issuer"] = json!(f.alice.did);
                let signed = body(
                    super::super::keys::handle_sign_document(
                        &f.state,
                        &caller,
                        request(
                            vta_sdk::trust_tasks::TASK_KEYS_SIGN_DOCUMENT_0_1,
                            json!({ "keyId": f.alice.key_id, "document": document,
                                    "proofPurpose": "authentication" }),
                        ),
                    )
                    .await,
                );
                // An open room under its own id, and one of another log, is written as before.
                let plain = !id.contains(['#', '?', ' '])
                    && !id.contains("ROOMS")
                    && !id.contains("%3a")
                    && !id.contains("%2E");
                for (door, out) in [("derive", derived), ("sign", signed)] {
                    assert_eq!(
                        out.to_string().contains("proofValue"),
                        how.is_none() && plain,
                        "{door} {id:?} {how:?}: {out}"
                    );
                }
            }
        }
    }

    /// What a caller who does not hold the room's key said of it binds the persona they named
    /// and nobody else: alice writes to her open room as before.
    #[tokio::test]
    async fn a_tier_registered_without_the_rooms_key_binds_its_own_member_alone() {
        let f = fixture(&["read", "write"]).await;
        let groups = &f.state.room_groups_ks;
        let bob = Member::new(&f.room.did, &f.bob.did).unwrap();
        room_groups::remember_sealed_for(groups, &bob)
            .await
            .unwrap();
        for (who, sealed) in [
            // Asked for nobody in particular, any member's counts.
            (None, true),
            (Some(f.alice.did.as_str()), false),
            (Some(f.bob.did.as_str()), true),
        ] {
            let known = room_act::is_known_sealed(&f.state, &f.room.did, who).await;
            assert_eq!(known.unwrap(), sealed, "{who:?}");
        }
        let put = || {
            unsigned(
                vti_rooms::wire::ROOMS_RECORDS_PUT_V3_TYPE,
                "did:key:zHost",
                json!({ "roomId": f.room.did, "key": KEY, "expectedVersion": 0,
                        "cleartext": { "body": "b" } }),
            )
        };
        let acted = act(&f.state, &alice_client(), put()).await;
        assert!(acted.to_string().contains("proofValue"), "{acted}");
        // The door is told who signs before the document says so.
        let doc = put();
        let refused =
            room_act::refuse_cleartext_for_sealed_room(&f.state, &doc, Some(&f.bob.did)).await;
        assert!(refused.is_err());
        // Discarding bob's state takes nothing from alice's room, nor makes it sealed.
        room_groups::forget(groups, &bob).await.unwrap();
        let known = room_act::is_known_sealed(&f.state, &f.room.did, Some(&f.alice.did)).await;
        assert!(!known.unwrap());
    }

    /// A member the room invited can ask for a KeyPackage though the room is open, by mistake
    /// or to spite, and join from a Welcome of their own making. It counts for them, before
    /// the Welcome, after it and once it is all discarded, and changes nothing for alice.
    #[tokio::test]
    async fn one_members_key_package_or_welcome_seals_the_room_for_them_alone() {
        for how in SEALED_FOR_ONE_BY {
            let f = fixture(&["read", "write"]).await;
            let groups = &f.state.room_groups_ks;
            known_sealed_by(&f, how, &f.bob.did).await;
            for stage in ["then", "discarded"] {
                for (who, sealed) in [
                    (Some(f.bob.did.as_str()), true),
                    (Some(f.alice.did.as_str()), false),
                    (None, true),
                ] {
                    let known = room_act::is_known_sealed(&f.state, &f.room.did, who).await;
                    assert_eq!(known.unwrap(), sealed, "{how}, {stage}: {who:?}");
                }
                let put = unsigned(
                    vti_rooms::wire::ROOMS_RECORDS_PUT_V3_TYPE,
                    "did:key:zHost",
                    json!({ "roomId": f.room.did, "key": KEY, "expectedVersion": 0,
                            "cleartext": { "body": "b" } }),
                );
                let refused =
                    room_act::refuse_cleartext_for_sealed_room(&f.state, &put, Some(&f.bob.did));
                assert!(refused.await.is_err(), "{how}, {stage}");
                let acted = act(&f.state, &alice_client(), put).await;
                assert!(acted.to_string().contains("proofValue"), "{how}: {acted}");
                for who in [&f.alice.did, &f.bob.did] {
                    let member = Member::new(&f.room.did, who).unwrap();
                    room_groups::forget(groups, &member).await.unwrap();
                }
            }
        }
    }

    /// What is held for a member counts for them under every form of their DID, whichever of
    /// them it was kept under: its `did:scid`, with or without a source, and the `did:webvh`
    /// after a move. Another DID is another member, on the same host too. A persona that
    /// cannot be told counts as the member's.
    #[tokio::test]
    async fn what_is_held_for_a_member_counts_under_every_form_of_their_did() {
        const FORMS: [&str; 3] = [
            "did:webvh:QmBob:old.example:bob",
            "did:webvh:QmBob:new.example%3A8443",
            "did:scid:vh:1:QmBob",
        ];
        const ASKED_AS: [&str; 5] = [
            "did:webvh:QmBob:new.example%3A8443#key-1",
            "did:scid:vh:1:QmBob?src=new.example/bob",
            "did:scid:vh:1:QmBob?src=new.example/bob#key-1",
            "did:webvh:QmBob:NEW.example",
            "did:webvh:QmBob:new.example%3a8443",
        ];
        const OTHERS: [&str; 6] = [
            "did:webvh:QmCarol:old.example:bob",
            "did:scid:vh:1:QmCarol",
            "did:scid:vh:1:qmbob",
            "did:web:old.example:bob",
            "did:key:zQmBob",
            "did:scid:ke:1:QmBob",
        ];
        const UNCLEAR: [&str; 9] = [
            "",
            "bob",
            "did:key",
            "did:key:",
            "did:webvh:QmBob",
            "did:scid:vh:1:",
            "did:webvh:Qm%42ob:old.example",
            "DID:key:zBob",
            "did:key:zBob ",
        ];
        for how in SEALED_FOR_ONE_BY {
            for kept_as in FORMS {
                let f = fixture(&["read", "write"]).await;
                let room = &f.room.did;
                known_sealed_by(&f, how, kept_as).await;
                let put = json!({ "payload": { "roomId": room, "cleartext": { "body": "b" } } });
                for (asked, sealed) in FORMS
                    .iter()
                    .chain(&ASKED_AS)
                    .chain(&UNCLEAR)
                    .map(|p| (*p, true))
                    .chain(OTHERS.map(|p| (p, false)))
                    .chain([(f.alice.did.as_str(), false)])
                {
                    let case = format!("{how}, kept as {kept_as}, asked as {asked:?}");
                    let known = room_act::is_known_sealed(&f.state, room, Some(asked)).await;
                    assert_eq!(known.unwrap(), sealed, "{case}");
                    let mut signed_by = put.clone();
                    signed_by["issuer"] = json!(asked);
                    let out =
                        room_act::refuse_cleartext_for_sealed_room(&f.state, &signed_by, None);
                    assert_eq!(out.await.is_err(), sealed, "{case}");
                }
            }
        }
        // Kept for nobody that can be told: it counts for everybody.
        let f = fixture(&["read", "write"]).await;
        let unclear = Member::new(&f.room.did, "did:webvh:QmBob").unwrap();
        room_groups::remember_sealed_for(&f.state.room_groups_ks, &unclear)
            .await
            .unwrap();
        for asked in FORMS.iter().chain(&OTHERS) {
            let known = room_act::is_known_sealed(&f.state, &f.room.did, Some(asked)).await;
            assert!(known.unwrap(), "{asked}");
        }
        // The discard keeps it under the form it is asked for, and it counts under the rest.
        let f = fixture(&["read", "write"]).await;
        let groups = &f.state.room_groups_ks;
        known_sealed_by(&f, "group joined", FORMS[0]).await;
        for form in [FORMS[2], FORMS[0]] {
            let member = Member::new(&f.room.did, form).unwrap();
            room_groups::forget(groups, &member).await.unwrap();
        }
        for (asked, sealed) in [(FORMS[1], true), (OTHERS[0], false)] {
            let known = room_act::is_known_sealed(&f.state, &f.room.did, Some(asked)).await;
            assert_eq!(known.unwrap(), sealed, "{asked}");
        }
    }

    /// A listing that names what is in a record is an open room's: refused for a room whose
    /// group is held, rather than passed on as what a member wrote.
    #[tokio::test]
    async fn browse_refuses_named_contents_for_a_room_known_to_be_sealed() {
        for how in sealed_or_not() {
            let held = how.is_some();
            for named in ["title", "description", "kind"] {
                let mut f = fixture(&["read", "write"]).await;
                if let Some(how) = how {
                    known_sealed_by(&f, how, &f.alice.did).await;
                }
                let mut row = json!({ "key": KEY, "version": 1, "status": "active",
                                      "updatedAt": "2026-01-01T00:00:00Z" });
                row[named] = json!("terms");
                let list_version = if named == "kind" {
                    // `kind` is list/0.6's.
                    vta_sdk::trust_tasks::TASK_ROOMS_KEYS_BROWSE_0_4
                } else {
                    vta_sdk::trust_tasks::TASK_ROOMS_KEYS_BROWSE_0_3
                };
                let (host, host_doc, _seen) =
                    recording_host_serving(json!({ "listed": [row] })).await;
                f.state.did_resolver = Some(resolver_with(&host.did, host_doc).await);
                let doc = request(
                    list_version,
                    json!({ "roomId": f.room.did, "host": host.did }),
                );
                let caller = alice_client();
                let out = if named == "kind" {
                    super::super::room_group::handle_browse_v0_4(&f.state, &caller, doc).await
                } else {
                    super::super::room_group::handle_browse_v0_3(&f.state, &caller, doc).await
                };
                let out = body(out);
                let rows = &out["payload"]["records"];
                if held {
                    assert!(rows.is_null(), "{named}: {out}");
                    assert!(out.to_string().contains("sealed"), "{named}: {out}");
                } else {
                    assert_eq!(rows[0][named], "terms", "{named}: {out}");
                }
            }
        }
    }

    /// **Found live**: `read` answered a sealed record's `plaintext` as a JSON array of
    /// numbers, which a client decoding the spec's base64url string refused
    /// (`rooms/keys/read/0.1`: `plaintext` is the opened record, base64url).
    #[tokio::test]
    async fn read_answers_a_sealed_records_plaintext_as_base64url() {
        let mut f = fixture(&["read", "write"]).await;
        found_group(&f, &f.alice.did).await;
        let sealed = room_groups::seal_record(
            &f.state.room_groups_ks,
            &Member::new(&f.room.did, &f.alice.did).unwrap(),
            KEY,
            1,
            b"a note",
        )
        .await
        .unwrap();
        let (host, host_doc, _seen) =
            recording_host_serving(json!({ "sealed": serde_json::to_value(&sealed).unwrap() }))
                .await;
        let mut resolver = affinidi_did_resolver_cache_sdk::DIDCacheClient::new(
            affinidi_did_resolver_cache_sdk::config::DIDCacheConfigBuilder::default().build(),
        )
        .await
        .unwrap();
        resolver
            .add_did_document(&host.did, serde_json::from_value(host_doc).unwrap())
            .await;
        f.state.did_resolver = Some(resolver);

        let read = body(
            super::super::room_group::handle_read(
                &f.state,
                &alice_client(),
                request(
                    vta_sdk::trust_tasks::TASK_ROOMS_KEYS_READ_0_1,
                    json!({ "roomId": f.room.did, "key": KEY, "host": host.did }),
                ),
            )
            .await,
        );
        let plaintext = read["payload"]["plaintext"]
            .as_str()
            .unwrap_or_else(|| panic!("plaintext is not a string: {read}"));
        assert_eq!(
            base64::Engine::decode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, plaintext)
                .unwrap(),
            b"a note"
        );
    }

    // ─── transport: the binding whose authenticated sender can be the signer ───

    /// The recording host's document, also advertising DIDComm through a mediator —
    /// a VTC on messaging, which serves its Trust-Task HTTPS door as well. DIDComm is
    /// listed first, as the canonical service order puts it.
    fn advertising_didcomm_too(mut doc: Value) -> Value {
        let did = doc["id"].as_str().unwrap().to_string();
        doc["service"].as_array_mut().unwrap().insert(
            0,
            json!({
                "id": format!("{did}#didcomm"),
                "type": "DIDCommMessaging",
                "serviceEndpoint": [{ "uri": "did:example:mediator", "accept": ["didcomm/v2"] }],
            }),
        );
        doc
    }

    /// `keys backfill` as alice's client asks it, against `host`.
    async fn backfill_as_alice(f: &Fx, host: &str) -> Value {
        body(
            super::super::room_group::handle_backfill_v0_2(
                &f.state,
                &alice_client(),
                request(
                    vta_sdk::trust_tasks::TASK_ROOMS_KEYS_BACKFILL_0_2,
                    json!({ "roomId": f.room.did, "host": host }),
                ),
            )
            .await,
        )
    }

    async fn resolver_with(
        did: &str,
        doc: Value,
    ) -> affinidi_did_resolver_cache_sdk::DIDCacheClient {
        let mut resolver = affinidi_did_resolver_cache_sdk::DIDCacheClient::new(
            affinidi_did_resolver_cache_sdk::config::DIDCacheConfigBuilder::default().build(),
        )
        .await
        .unwrap();
        resolver
            .add_did_document(did, serde_json::from_value(doc).unwrap())
            .await;
        resolver
    }

    /// **Found live**: a REST-only VTA (`[messaging] kind = "skip"`) sending a member's
    /// room request to a VTC that advertises DIDComm and HTTPS picked DIDComm — the
    /// higher preference — and failed *"DIDComm messaging not initialized"*. A transport
    /// this VTA cannot start is not in its set, so the request goes over the HTTPS both
    /// sides can use, and the host answers it.
    #[tokio::test]
    async fn a_rest_only_vta_reaches_a_host_advertising_didcomm_over_https() {
        let mut f = fixture(&["read", "write"]).await;
        found_group(&f, &f.alice.did).await;
        let (host, host_doc, seen) = recording_host().await;
        f.state.did_resolver =
            Some(resolver_with(&host.did, advertising_didcomm_too(host_doc)).await);
        assert!(
            f.state.didcomm_bridge.vta_did().is_none(),
            "the fixture is the REST-only VTA: no mediator session"
        );

        let reply = backfill_as_alice(&f, &host.did).await;
        assert!(
            reply["type"].as_str().unwrap().ends_with("#response"),
            "the host must be reached and answer: {reply}"
        );
        assert_eq!(seen.lock().unwrap().len(), 1, "one request, over HTTPS");
    }

    /// **Found live**: a VTA on a mediator sent the persona-signed request over DIDComm,
    /// authenticated as **itself**, and the VTC refused it `identityMismatch` — the
    /// DIDComm and TSP bindings make the in-band `issuer` a cross-check against the
    /// transport's authenticated sender. It must go over HTTPS, where no bearer is sent
    /// and the persona's proof is the authentication, and be accepted.
    ///
    /// The bridge reports a live session as the VTA without a mediator, so a DIDComm
    /// selection would fail here *"not initialized"* rather than reach the host.
    #[cfg(feature = "didcomm")]
    #[tokio::test]
    async fn a_persona_signed_request_from_a_vta_on_a_mediator_goes_over_https() {
        let mut f = fixture(&["read", "write"]).await;
        found_group(&f, &f.alice.did).await;
        let (host, host_doc, seen) = recording_host().await;
        let resolver = resolver_with(&host.did, advertising_didcomm_too(host_doc)).await;
        f.state.did_resolver = Some(resolver.clone());
        let vta_did = f.state.config.read().await.vta_did.clone().unwrap();
        f.state.didcomm_bridge.pretend_live_as(&vta_did);

        // DIDComm is wired: this VTA's own documents would still take it.
        let own = crate::operations::internal_authority::claims_everywhere("internal:test");
        let out = crate::operations::outbound::Outbound::from_app_state(&f.state, &resolver, &own);
        assert!(
            out.initiable_protocols(Some(&vta_did))
                .contains(&vta_sdk::protocol::matching::Protocol::Didcomm),
            "the VTA's own documents keep DIDComm"
        );
        assert_eq!(
            out.initiable_protocols(Some(&f.alice.did)),
            vec![vta_sdk::protocol::matching::Protocol::Rest],
            "a persona's document rides only the binding whose sender can be the persona"
        );

        let reply = backfill_as_alice(&f, &host.did).await;
        assert!(
            reply["type"].as_str().unwrap().ends_with("#response"),
            "the persona-signed request must reach the host and be answered: {reply}"
        );
        let received = seen.lock().unwrap().clone();
        assert_eq!(received.len(), 1);
        assert_eq!(received[0]["issuer"], f.alice.did);
        assert!(
            !received[0].to_string().contains(&vta_did),
            "the VTA's DID must not reach the host"
        );
    }
}
