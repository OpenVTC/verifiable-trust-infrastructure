//! Completing a host-bound room request **as the member** — `rooms/keys/act/0.8` — and the
//! documents `rooms/keys/{read,browse,backfill}` send on the member's behalf. Also the
//! community's types ([`COMMUNITY_TYPES_0_8`]): a member's reply to a community's offer of
//! a room and its record of the member's admissions.
//!
//! # Why this exists
//!
//! A member of a room is the persona the room admitted ([`crate::operations::persona`]).
//! The member's own client — a `pnm` session, a wallet extension, a phone — holds none of
//! that persona's keys. Until this, the client asked for a presentation with
//! `rooms/keys/present`, which grants the leaf to the **caller**, and signed the request
//! with its own key: the host recorded the client's `did:key` as the actor and, on an
//! `attributed` room, as the author of every record. And the three tasks in which this VTA
//! itself spoke to the host presented to, and signed as, **this VTA's own DID** — an
//! identity no room admitted, and one shared by everyone the VTA serves.
//!
//! Both are the same mistake, and this module is the one place it is not made: the
//! document a host receives names the member as `issuer`, carries the member's own
//! authority narrowed to the one action it needs **and granted to the member**, and is
//! signed by a key of the member's DID for `authentication`. Nothing in it names the
//! client, and nothing names this VTA.
//!
//! # Not a signing oracle
//!
//! [`ACT_TABLE_0_8`] is the specification's closed table: only those types are completed, and
//! each is narrowed to the one action the table fixes for it. A caller cannot ask for a
//! presentation wider than its document's type needs, nor have anything but a room request
//! signed as the member. The key is reached only through the gated oracle
//! ([`crate::operations::room_issuance::VtaKeySigner`] → `keys::sign_payload`), which
//! re-checks the key's context, the caller's key scope and the context's signing policy.

use serde_json::Value;
use vti_common::error::AppError;

use crate::auth::AuthClaims;
use crate::operations::persona::{PersonaKey, PersonaStores, Relationship, persona_key_for};
use crate::operations::room_groups;
use crate::operations::room_issuance::VtaKeySigner;
use crate::operations::room_oracle::{self, Principal};
use crate::server::AppState;

use trust_tasks_rs::Payload as _;
use vti_specs::rooms as spec;

/// One row of `rooms/keys/act`'s table: a request type, and the action its inserted
/// presentation is narrowed to — `None` for the types that take no presentation.
pub type ActRow = (&'static str, Option<&'static str>);

/// `rooms/keys/act/0.8`'s table, exactly as the specification states it (*The table*):
/// the host-bound room requests, each with the action its inserted presentation is
/// narrowed to — `None` for the types that take no presentation. Type URIs come from the
/// generated payload types, never a literal.
///
/// `rooms/epoch/mint/0.1` is in the table, and refused for any room this VTA holds group
/// state for (`sealedRoomMint`, recipient item 9, checked in the handler): a mint carries
/// no group commit, so on a sealed room it would leave the room's epoch ahead of its MLS
/// epoch. A sealed room is renewed with `rooms/owner/group/renew`.
///
/// The table still names versions the registry has superseded (`records/put` 0.1 and 0.2,
/// `records/get/0.1`, `records/list` 0.1–0.4, `records/prune/0.1`, `info` 0.1 and 0.2,
/// `epoch/chain/0.1`, `blobs/get/0.1`), which no host in this workspace serves any more.
/// Recipient item 1 makes the table closed and the table is the specification's, so
/// they stay until a later `rooms/keys/act` drops them; refusing them here would be a
/// silent divergence.
#[allow(deprecated)] // rooms/keys/act/0.8's own table names the superseded versions.
pub const ACT_TABLE_0_8: &[ActRow] = &[
    (spec::records::put::v0_1::Payload::TYPE_URI, Some("write")),
    (spec::records::put::v0_2::Payload::TYPE_URI, Some("write")),
    (spec::records::put::v0_3::Payload::TYPE_URI, Some("write")),
    (spec::records::get::v0_1::Payload::TYPE_URI, Some("read")),
    (spec::records::get::v0_2::Payload::TYPE_URI, Some("read")),
    (spec::records::list::v0_1::Payload::TYPE_URI, Some("read")),
    (spec::records::list::v0_2::Payload::TYPE_URI, Some("read")),
    (spec::records::list::v0_3::Payload::TYPE_URI, Some("read")),
    (spec::records::list::v0_4::Payload::TYPE_URI, Some("read")),
    (spec::records::list::v0_5::Payload::TYPE_URI, Some("read")),
    (
        spec::records::curate::v0_1::Payload::TYPE_URI,
        Some("curate"),
    ),
    (
        spec::records::retention::set::v0_1::Payload::TYPE_URI,
        Some("admin"),
    ),
    (spec::records::prune::v0_1::Payload::TYPE_URI, Some("admin")),
    (spec::records::prune::v0_2::Payload::TYPE_URI, Some("admin")),
    (spec::info::v0_1::Payload::TYPE_URI, Some("read")),
    (spec::info::v0_2::Payload::TYPE_URI, Some("read")),
    (spec::info::v0_3::Payload::TYPE_URI, Some("read")),
    (spec::usage::v0_1::Payload::TYPE_URI, Some("admin")),
    (spec::epoch::chain::v0_1::Payload::TYPE_URI, Some("read")),
    (spec::epoch::chain::v0_2::Payload::TYPE_URI, Some("read")),
    (spec::epoch::commits::v0_1::Payload::TYPE_URI, Some("read")),
    (spec::epoch::mint::v0_1::Payload::TYPE_URI, Some("admin")),
    (spec::blobs::get::v0_1::Payload::TYPE_URI, Some("read")),
    (spec::blobs::get::v0_2::Payload::TYPE_URI, Some("read")),
    (spec::blobs::chunk::v0_1::Payload::TYPE_URI, None),
    (
        spec::blobs::upload::begin::v0_2::Payload::TYPE_URI,
        Some("write"),
    ),
    (spec::blobs::upload::commit::v0_2::Payload::TYPE_URI, None),
    (spec::blobs::upload::abort::v0_2::Payload::TYPE_URI, None),
];

/// The community types `rooms/keys/act/0.8` completes — the offer types
/// (`vtc/rooms/offers/list` 0.1–0.4, `vtc/rooms/offers/accept/0.1`) and
/// `vtc/rooms/memberships/list/0.1` — made to the community as the DID it addresses its
/// offers to, with no presentation, `issuer` required and resolved by recipient item 2b.
/// The community serves only `vtc/rooms/offers/list/0.4`; 0.1–0.3 stay here because the
/// table is the specification's (see [`ACT_TABLE_0_8`]).
pub const COMMUNITY_TYPES_0_8: &[&str] = &[
    OFFERS_LIST_0_1,
    OFFERS_LIST_0_2,
    OFFERS_LIST_0_3,
    OFFERS_LIST_0_4,
    OFFERS_ACCEPT_0_1,
    MEMBERSHIPS_LIST_0_1,
];

#[allow(deprecated)] // rooms/keys/act/0.8's table names it (see ACT_TABLE_0_8).
const OFFERS_LIST_0_1: &str =
    <vti_specs::vtc::rooms::offers::list::v0_1::Payload as trust_tasks_rs::Payload>::TYPE_URI;
#[allow(deprecated)] // rooms/keys/act/0.8's table names it (see ACT_TABLE_0_8).
const OFFERS_LIST_0_2: &str =
    <vti_specs::vtc::rooms::offers::list::v0_2::Payload as trust_tasks_rs::Payload>::TYPE_URI;
#[allow(deprecated)] // rooms/keys/act/0.8's table names it (see ACT_TABLE_0_8).
const OFFERS_LIST_0_3: &str =
    <vti_specs::vtc::rooms::offers::list::v0_3::Payload as trust_tasks_rs::Payload>::TYPE_URI;
const OFFERS_LIST_0_4: &str =
    <vti_specs::vtc::rooms::offers::list::v0_4::Payload as trust_tasks_rs::Payload>::TYPE_URI;

const OFFERS_ACCEPT_0_1: &str =
    <vti_specs::vtc::rooms::offers::accept::v0_1::Payload as trust_tasks_rs::Payload>::TYPE_URI;
#[allow(deprecated)] // rooms/keys/act 0.8–0.10's tables name it, and the VTC still serves it.
const MEMBERSHIPS_LIST_0_1: &str =
    <vti_specs::vtc::rooms::memberships::list::v0_1::Payload as trust_tasks_rs::Payload>::TYPE_URI;

/// Whether `type_uri` is one of [`COMMUNITY_TYPES_0_8`] — the community types of
/// `rooms/keys/act` 0.8 and 0.9.
pub fn is_community_type_0_8(type_uri: &str) -> bool {
    COMMUNITY_TYPES_0_8.contains(&bare_type(type_uri))
}

/// The community type `rooms/keys/act/0.10` adds: `vtc/rooms/memberships/list/0.2`, which
/// tells a member where each of the community's rooms stands (archived, scheduled for
/// removal) and adds the `suspended` admission state — on the offer types' terms, with no
/// presentation and `issuer` required (Recipient item 2b).
pub const COMMUNITY_TYPES_0_10_ADDS: &[&str] = &[MEMBERSHIPS_LIST_0_2];

const MEMBERSHIPS_LIST_0_2: &str =
    <vti_specs::vtc::rooms::memberships::list::v0_2::Payload as trust_tasks_rs::Payload>::TYPE_URI;

/// Whether `type_uri` is one of `rooms/keys/act/0.10`'s community types: 0.9's, and
/// [`COMMUNITY_TYPES_0_10_ADDS`].
pub fn is_community_type_0_10(type_uri: &str) -> bool {
    COMMUNITY_TYPES_0_10_ADDS.contains(&bare_type(type_uri)) || is_community_type_0_8(type_uri)
}

/// Whether `type_uri` is `vtc/rooms/offers/accept/0.1` — the one offer type that can carry
/// key material, and so the one `rooms/keys/act/0.3` recipient item 10 checks.
pub fn is_offer_accept(type_uri: &str) -> bool {
    bare_type(type_uri) == OFFERS_ACCEPT_0_1
}

/// The bare type URI a document names — `#request` is the same type.
pub fn bare_type(type_uri: &str) -> &str {
    type_uri.strip_suffix("#request").unwrap_or(type_uri)
}

/// The row of `rooms/keys/act/0.8`'s table ([`ACT_TABLE_0_8`]) for `type_uri`:
/// `Some(action)` where the type is actable (`action` is `None` for one that takes no
/// presentation), `None` where it is not.
pub fn actable_0_8(type_uri: &str) -> Option<Option<&'static str>> {
    row(ACT_TABLE_0_8, type_uri)
}

/// The rows `rooms/keys/act/0.9` adds to 0.8's table: `rooms/records/put/0.4` in the put
/// row, `write`, so a member writes an open room's file record (trust-tasks-tf #990).
#[allow(deprecated)] // rooms/keys/act/0.9 names put 0.4, superseded by 0.5
pub const ACT_TABLE_0_9_ADDS: &[ActRow] =
    &[(spec::records::put::v0_4::Payload::TYPE_URI, Some("write"))];

/// The row of `rooms/keys/act/0.9`'s table for `type_uri`: 0.8's, and
/// [`ACT_TABLE_0_9_ADDS`]. The community types are 0.8's unchanged.
pub fn actable_0_9(type_uri: &str) -> Option<Option<&'static str>> {
    row(ACT_TABLE_0_9_ADDS, type_uri).or_else(|| actable_0_8(type_uri))
}

/// The row of `rooms/keys/act/0.10`'s table for `type_uri`: 0.9's. 0.10 adds a community
/// type ([`is_community_type_0_10`]) and no host-bound one.
pub fn actable_0_10(type_uri: &str) -> Option<Option<&'static str>> {
    actable_0_9(type_uri)
}

/// The rows `rooms/keys/act/0.11` adds to 0.10's table (trust-tasks-tf #1027), each in the
/// row of the versions it already lists and on the same terms: `rooms/records/put/0.5`
/// (`write`), `rooms/records/list/0.6` and `rooms/records/get/0.3` (`read`). The recipient
/// signs what the producer built, unaltered; it does not read `kind`, `inReplyTo`,
/// `writtenAt` or `editedAt`, nor check the write against the room's `recordMembers`.
#[allow(deprecated)] // get/0.3 is still served beside get/0.4, which waits on credential purposes
pub const ACT_TABLE_0_11_ADDS: &[ActRow] = &[
    (spec::records::put::v0_5::Payload::TYPE_URI, Some("write")),
    (spec::records::list::v0_6::Payload::TYPE_URI, Some("read")),
    (spec::records::get::v0_3::Payload::TYPE_URI, Some("read")),
];

/// The row of `rooms/keys/act/0.11`'s table for `type_uri`: 0.10's, and
/// [`ACT_TABLE_0_11_ADDS`]. The community types are 0.10's unchanged.
pub fn actable_0_11(type_uri: &str) -> Option<Option<&'static str>> {
    row(ACT_TABLE_0_11_ADDS, type_uri).or_else(|| actable_0_10(type_uri))
}

/// The row `rooms/keys/act/0.12` adds to 0.11's table (trust-tasks-tf #1040):
/// `rooms/watch/0.1`, `read`, with a presentation, for a client that receives at an address
/// of its own. The recipient completes it as it completes a listing, and does not read,
/// check or change `address`, `sinceVersion` or `leaseSeconds` (Recipient item 6): the
/// address is the producer's, and Producer item 6, which says which DID it may be, binds
/// the producer alone.
#[allow(deprecated)] // act/0.12's table names rooms/watch/0.1, which is still served
pub const ACT_TABLE_0_12_ADDS: &[ActRow] = &[(spec::watch::v0_1::Payload::TYPE_URI, Some("read"))];

/// The row of `rooms/keys/act/0.12`'s table for `type_uri`: 0.11's, and
/// [`ACT_TABLE_0_12_ADDS`]. The community types are 0.10's unchanged.
pub fn actable_0_12(type_uri: &str) -> Option<Option<&'static str>> {
    row(ACT_TABLE_0_12_ADDS, type_uri).or_else(|| actable_0_11(type_uri))
}

fn row(table: &[ActRow], type_uri: &str) -> Option<Option<&'static str>> {
    let bare = bare_type(type_uri);
    table
        .iter()
        .find(|(t, _)| *t == bare)
        .map(|(_, action)| *action)
}

/// The key this VTA signs a room request with as `did`, for `authentication`.
///
/// The persona rule is [`persona_key_for`]'s; a persona whose document lists no key it
/// holds under `authentication` cannot send a room request as itself, and is refused
/// rather than signed for under a key a host will not accept for the purpose.
pub async fn authentication_key(
    state: &AppState,
    auth: &AuthClaims,
    did: &str,
) -> Result<PersonaKey, AppError> {
    held_authentication_key(state, auth, did)
        .await?
        .ok_or_else(|| AppError::Forbidden(no_authentication_key(did)))
}

/// [`authentication_key`] with its absence kept apart from a failed read: `None` when
/// `did`'s document lists no key this agent holds, and the caller may use, under
/// `authentication`. Only a change to that document ends the absence, so a caller that
/// would retry on a timer needs to tell the two apart.
pub async fn held_authentication_key(
    state: &AppState,
    auth: &AuthClaims,
    did: &str,
) -> Result<Option<PersonaKey>, AppError> {
    persona_key_for(
        PersonaStores::from_state(state),
        auth,
        did,
        Relationship::Authentication,
    )
    .await
}

/// Why [`authentication_key`] refuses `did`.
pub fn no_authentication_key(did: &str) -> String {
    format!(
        "this agent holds no key that `{did}` lists for `authentication` and that you may \
         use, so it cannot send a room request as that member"
    )
}

/// Whether this VTA knows `room_id` to be of a sealed tier, without its host
/// ([`room_groups::known_sealed`]); `persona` is the member it is asked for, if any.
pub(crate) async fn is_known_sealed(
    state: &AppState,
    room_id: &str,
    persona: Option<&str>,
) -> Result<bool, AppError> {
    room_groups::known_sealed(&state.room_groups_ks, room_id, persona).await
}

/// Refuse `document` where it carries content in the clear to a room this VTA knows
/// to be sealed ([`is_known_sealed`]). Its host may not have the content, nor the key of a
/// file a cleartext record names; a client writes it there only when it is wrong about the
/// room's tier, which it learns from the host. Every door that signs a document a caller
/// supplied asks this first. Read from the members alone, whatever version the type names.
///
/// The host decides what a room id it is sent means, so another spelling of the id is no way
/// round: one that is not [plain](is_plain_did) is refused, and so is any DID of a sealed
/// room's log ([`room_groups::known_sealed_log`]). `signer` is who it will be signed as,
/// where that is not yet its `issuer`.
pub(crate) async fn refuse_cleartext_for_sealed_room(
    state: &AppState,
    document: &Value,
    signer: Option<&str>,
) -> Result<(), AppError> {
    let Some(payload) = document.get("payload") else {
        return Ok(());
    };
    let Some(room_id) = payload.get("roomId").and_then(Value::as_str) else {
        return Ok(());
    };
    if payload.get("cleartext").is_none() {
        return Ok(());
    }
    if !is_plain_did(room_id) {
        return Err(AppError::Validation(format!(
            "`{room_id}` is not a room's DID as it is written: no `#`, `?`, `/` or space, the \
             host in lower case, and an escape only where one is needed, in upper case (`%3A`). \
             Nothing is written to it in the clear. If the room goes by its DID in that form, name \
             it so. If the room itself was registered as `{room_id}`, another form will not reach \
             it, and only its owner can put that right: register the room under its DID in plain \
             form and issue its members' credentials for that id. Reading it is not affected"
        )));
    }
    let issuer = signer.or_else(|| document.get("issuer").and_then(Value::as_str));
    if is_known_sealed(state, room_id, issuer).await?
        || room_groups::known_sealed_log(&state.room_groups_ks, room_id, issuer).await?
    {
        return Err(AppError::Validation(format!(
            "room `{room_id}` is sealed: this VTA holds its keys or asked to join its group, and \
             signs nothing that carries content to it in the clear. Seal the record with \
             rooms/keys/seal"
        )));
    }
    Ok(())
}

/// Whether `did` is a bare DID in the one spelling its method has: the characters of a DID
/// and nothing a DID URL adds, percent-escapes in upper case and only of what must be
/// escaped, and the host of a `did:web`, `did:webvh` or `did:webs` in lower case.
pub(crate) fn is_plain_did(did: &str) -> bool {
    let allowed =
        |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b':' | b'%');
    if !did.bytes().all(allowed) {
        return false;
    }
    let escapes = did.split('%').skip(1).all(|rest| {
        rest.get(..2).is_some_and(|hex| {
            !hex.bytes().any(|b| b.is_ascii_lowercase())
                && u8::from_str_radix(hex, 16)
                    .is_ok_and(|b| !(b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_')))
        })
    });
    let mut parts = did.split(':');
    let (Some("did"), Some(method)) = (parts.next(), parts.next()) else {
        return false;
    };
    let host = match method {
        "web" | "webs" => parts.next(),
        "webvh" => parts.nth(1),
        _ => None,
    }
    .unwrap_or_default();
    // An escape is upper case in the host too.
    let host = host.split('%').enumerate().all(|(i, part)| {
        let named = if i == 0 {
            part
        } else {
            part.get(2..).unwrap_or_default()
        };
        !named.bytes().any(|b| b.is_ascii_uppercase())
    });
    escapes && host && !method.bytes().any(|b| b.is_ascii_uppercase())
}

/// Sign `document` as `did` for `authentication`, through the gated oracle, and set its
/// `issuer` to `did` first — the proof covers every member, `recipient` included.
pub async fn sign_as(
    state: &AppState,
    auth: &AuthClaims,
    did: &str,
    mut document: Value,
) -> Result<Value, AppError> {
    // The document is the caller's: never one the signing classification keeps
    // to the vault or does not classify (VTI-KEY-089), whatever table of room
    // types the caller passed first.
    if let Some(refusal) =
        crate::operations::signing_classification::general_signer_refusal(&document)
    {
        return Err(AppError::Forbidden(refusal.message("rooms/keys/act")));
    }
    // Nor one that acts at this VTA as another DID, but for a caller with
    // authority over that DID's entry.
    crate::operations::standing_documents::require_authority_over_signer(
        &crate::operations::standing_documents::StandingGate::from_state(state).await,
        auth,
        did,
        &document,
        "rooms/keys/act",
        "rooms-keys-act",
    )
    .await?;
    refuse_cleartext_for_sealed_room(state, &document, Some(did)).await?;
    let key = authentication_key(state, auth, did).await?;
    crate::operations::standing_documents::require_own_method(did, &key.verification_method)?;
    let obj = document
        .as_object_mut()
        .ok_or_else(|| AppError::Validation("a room request is a JSON object".into()))?;
    obj.remove("proof");
    obj.insert("issuer".into(), Value::String(did.to_string()));

    let signer = VtaKeySigner::new(
        crate::operations::room_issuance::SigningContext::of(state, auth),
        key.key_id,
        key.verification_method,
    );
    let proof = affinidi_data_integrity::DataIntegrityProof::sign(
        &document,
        &signer,
        affinidi_data_integrity::SignOptions::new()
            .with_proof_purpose(Relationship::Authentication.as_str()),
    )
    .await
    .map_err(|e| {
        let mut cause = String::new();
        let mut src: Option<&(dyn std::error::Error + 'static)> = std::error::Error::source(&e);
        while let Some(inner) = src {
            cause = format!("{cause}: {inner}");
            src = inner.source();
        }
        AppError::Internal(format!("sign the room request as `{did}`: {e}{cause}"))
    })?;
    document["proof"] = serde_json::to_value(proof)
        .map_err(|e| AppError::Internal(format!("serialise the proof: {e}")))?;
    Ok(document)
}

/// Validate a room request's payload against its type's own schema — what a host will do,
/// done before this VTA signs anything as the member (`rooms/keys/act` recipient item
/// 8). A type the registry carries no schema for is refused: signing a document nobody
/// can check is not a default worth having.
pub fn check_schema(document: &Value) -> Result<(), AppError> {
    let type_uri = document
        .get("type")
        .and_then(Value::as_str)
        .ok_or_else(|| AppError::Validation("a room request names its `type`".into()))?;
    let bare = bare_type(type_uri);
    let schema = vti_specs::schema_index::schema_for(bare).ok_or_else(|| {
        AppError::Validation(format!(
            "`{bare}` has no schema to validate the request against"
        ))
    })?;
    let payload = document.get("payload").cloned().unwrap_or(Value::Null);
    vta_sdk::schema_cache::check(schema, &payload).map_err(|e| {
        AppError::Validation(format!(
            "the `{bare}` payload does not validate against its schema: {}",
            e.messages().join("; ")
        ))
    })
}

/// A room request completed as its member.
#[derive(Debug, Clone)]
pub struct Completed {
    /// The signed document, ready to send to its `recipient` unaltered.
    pub document: Value,
    /// When the inserted presentation's leaf lapses; `None` where none was inserted.
    pub expires_at: Option<String>,
}

/// Complete `document` as `principal`: insert the principal's own authority narrowed to
/// `action` and granted to the principal (where `action` is `Some`), set `issuer`, and sign
/// for `authentication`.
///
/// The caller has established that `principal` holds `action`; the credential library
/// refuses to widen regardless.
pub async fn complete_as(
    state: &AppState,
    auth: &AuthClaims,
    principal: &Principal,
    room_id: &str,
    mut document: Value,
    action: Option<&str>,
) -> Result<Completed, AppError> {
    let mut expires_at = None;
    if let Some(action) = action {
        // Granted to the member itself (`agent_did` = the principal): the presenter a host
        // authenticates is the member, which is what makes the host record the member.
        let minted =
            room_oracle::present_as(state, auth, principal, &principal.did, room_id, action)
                .await?;
        let payload = document
            .get_mut("payload")
            .and_then(Value::as_object_mut)
            .ok_or_else(|| AppError::Validation("a room request carries a payload".into()))?;
        payload.insert("presentation".into(), minted.presentation);
        expires_at = Some(minted.expires_at);
    }
    check_schema(&document)?;
    let document = sign_as(state, auth, &principal.did, document).await?;
    Ok(Completed {
        document,
        expires_at,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every row of the table names a type the registry carries a schema for — the check
    /// a completed document is validated against.
    #[test]
    fn every_actable_type_has_a_schema() {
        for t in ACT_TABLE_0_8
            .iter()
            .map(|(t, _)| *t)
            .chain(COMMUNITY_TYPES_0_8.iter().copied())
        {
            assert!(
                vti_specs::schema_index::schema_for(t).is_some(),
                "{t} has no schema"
            );
        }
    }

    /// The version of each host-bound request this workspace's hosts serve is in the table,
    /// with the action the specification fixes for it (0.9's table; 0.8's lacks
    /// `rooms/records/put/0.4`).
    #[test]
    #[allow(deprecated)] // records/put/0.3: the newest put 0.8's table names
    fn the_served_versions_are_actable_with_their_actions() {
        for (t, action) in [
            (spec::records::put::v0_3::Payload::TYPE_URI, Some("write")),
            (spec::records::put::v0_4::Payload::TYPE_URI, Some("write")),
            (spec::records::get::v0_2::Payload::TYPE_URI, Some("read")),
            (spec::records::list::v0_5::Payload::TYPE_URI, Some("read")),
            (
                spec::records::curate::v0_1::Payload::TYPE_URI,
                Some("curate"),
            ),
            (spec::records::prune::v0_2::Payload::TYPE_URI, Some("admin")),
            (
                spec::records::retention::set::v0_1::Payload::TYPE_URI,
                Some("admin"),
            ),
            (spec::info::v0_3::Payload::TYPE_URI, Some("read")),
            (spec::usage::v0_1::Payload::TYPE_URI, Some("admin")),
            (spec::epoch::chain::v0_2::Payload::TYPE_URI, Some("read")),
            (spec::epoch::commits::v0_1::Payload::TYPE_URI, Some("read")),
            (spec::epoch::mint::v0_1::Payload::TYPE_URI, Some("admin")),
            (spec::blobs::get::v0_2::Payload::TYPE_URI, Some("read")),
            (spec::blobs::chunk::v0_1::Payload::TYPE_URI, None),
            (
                spec::blobs::upload::begin::v0_2::Payload::TYPE_URI,
                Some("write"),
            ),
            (spec::blobs::upload::commit::v0_2::Payload::TYPE_URI, None),
            (spec::blobs::upload::abort::v0_2::Payload::TYPE_URI, None),
        ] {
            assert_eq!(actable_0_9(t), Some(action), "{t}");
        }
    }

    /// The community types are apart from the host-bound table; only one of them carries
    /// key material.
    #[test]
    fn the_community_types_are_apart_from_the_host_bound_table() {
        for t in COMMUNITY_TYPES_0_8 {
            assert!(is_community_type_0_8(t), "{t}");
            assert_eq!(actable_0_8(t), None, "{t}");
        }
        assert!(is_community_type_0_8(&format!("{OFFERS_LIST_0_4}#request")));
        assert!(is_offer_accept(&format!("{OFFERS_ACCEPT_0_1}#request")));
        assert_eq!(
            COMMUNITY_TYPES_0_8
                .iter()
                .filter(|t| is_offer_accept(t))
                .count(),
            1
        );
        let members_add = "https://trusttasks.org/spec/vtc/rooms/community/members/add/0.2";
        assert!(!is_community_type_0_8(members_add));
    }

    /// 0.9's table is 0.8's and `rooms/records/put/0.4` as `write`; 0.8's does not name it.
    #[test]
    #[allow(deprecated)] // the tables of 0.9 and 0.10 name put 0.4
    fn act_0_9_adds_put_0_4_to_0_8s_table() {
        let put_0_4 = spec::records::put::v0_4::Payload::TYPE_URI;
        assert_eq!(actable_0_8(put_0_4), None);
        assert_eq!(actable_0_9(put_0_4), Some(Some("write")));
        assert_eq!(
            actable_0_9(&format!("{put_0_4}#request")),
            Some(Some("write"))
        );
        for (t, action) in ACT_TABLE_0_8 {
            assert_eq!(actable_0_9(t), Some(*action), "{t}");
        }
        assert_eq!(
            actable_0_9(spec::epoch::prune::v0_2::Payload::TYPE_URI),
            None
        );
    }

    /// 0.10 adds `vtc/rooms/memberships/list/0.2` to the community types; 0.8 and 0.9 do
    /// not name it, and every type they complete 0.10 completes on the same terms.
    #[test]
    #[allow(deprecated)] // the tables of 0.9 and 0.10 name put 0.4
    fn act_0_10_adds_memberships_list_0_2() {
        assert!(!is_community_type_0_8(MEMBERSHIPS_LIST_0_2));
        assert!(is_community_type_0_10(MEMBERSHIPS_LIST_0_2));
        assert!(is_community_type_0_10(&format!(
            "{MEMBERSHIPS_LIST_0_2}#request"
        )));
        for t in COMMUNITY_TYPES_0_8 {
            assert!(is_community_type_0_10(t), "{t}");
        }
        for (t, action) in ACT_TABLE_0_8 {
            assert_eq!(actable_0_10(t), Some(*action), "{t}");
        }
        assert_eq!(
            actable_0_10(spec::records::put::v0_4::Payload::TYPE_URI),
            Some(Some("write"))
        );
        assert_eq!(actable_0_10(MEMBERSHIPS_LIST_0_2), None);
    }

    /// 0.11 adds put/0.5 (`write`), list/0.6 and get/0.3 (`read`); 0.10 names none of them,
    /// and every type 0.10 completes 0.11 completes on the same terms.
    #[test]
    #[allow(deprecated)] // get/0.3 is still served beside get/0.4, which waits on credential purposes
    fn act_0_11_adds_put_0_5_list_0_6_and_get_0_3() {
        let put = spec::records::put::v0_5::Payload::TYPE_URI;
        let list = spec::records::list::v0_6::Payload::TYPE_URI;
        let get = spec::records::get::v0_3::Payload::TYPE_URI;
        assert_eq!(actable_0_11(put), Some(Some("write")));
        assert_eq!(actable_0_11(&format!("{put}#request")), Some(Some("write")));
        assert_eq!(actable_0_11(list), Some(Some("read")));
        assert_eq!(actable_0_11(get), Some(Some("read")));
        for t in [put, list, get] {
            assert_eq!(actable_0_10(t), None, "0.10 does not name {t}");
        }
        for (t, action) in ACT_TABLE_0_8.iter().chain(ACT_TABLE_0_9_ADDS) {
            assert_eq!(actable_0_11(t), Some(*action), "{t}");
        }
        assert_eq!(actable_0_11(MEMBERSHIPS_LIST_0_2), None);
    }

    /// 0.12 adds `rooms/watch/0.1` (`read`); 0.11 does not name it, and every type 0.11
    /// completes 0.12 completes on the same terms.
    #[test]
    #[allow(deprecated)]
    fn act_0_12_adds_rooms_watch() {
        let watch = spec::watch::v0_1::Payload::TYPE_URI;
        assert_eq!(actable_0_11(watch), None, "0.11's table is closed to it");
        assert_eq!(actable_0_12(watch), Some(Some("read")));
        assert_eq!(
            actable_0_12(&format!("{watch}#request")),
            Some(Some("read"))
        );
        for (t, action) in ACT_TABLE_0_8
            .iter()
            .chain(ACT_TABLE_0_9_ADDS)
            .chain(ACT_TABLE_0_11_ADDS)
        {
            assert_eq!(actable_0_12(t), Some(*action), "{t}");
        }
        assert_eq!(actable_0_12(MEMBERSHIPS_LIST_0_2), None);
    }

    /// The deliberate absences: chunk uploads (bytes never pass through the key holder),
    /// and the operations that prune a room's keys or change its ownership.
    #[test]
    #[allow(deprecated)] // records/put/0.3: the newest put 0.8's table names
    fn the_absent_types_are_not_actable() {
        for t in [
            spec::blobs::upload::chunk::v0_2::Payload::TYPE_URI,
            spec::epoch::prune::v0_2::Payload::TYPE_URI,
            spec::owner::transfer::v0_1::Payload::TYPE_URI,
            spec::owner::claim::v0_1::Payload::TYPE_URI,
            spec::create::v0_2::Payload::TYPE_URI,
            "https://trusttasks.org/spec/keys/sign/0.1",
        ] {
            assert_eq!(actable_0_8(t), None, "{t}");
        }
        assert_eq!(
            actable_0_8(&format!(
                "{}#request",
                spec::records::put::v0_3::Payload::TYPE_URI
            )),
            Some(Some("write"))
        );
    }
}
