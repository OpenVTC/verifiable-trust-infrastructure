//! The room-oracle slice — `spec/rooms/keys/present/0.2` and `0.3`.
//!
//! An agent asks its principal's VTA to mint a presentation for one room operation. The
//! orchestration is [`crate::operations::room_oracle`]; this is the dispatch surface.
//!
//! Three gates, in order, and the order matters:
//!
//! 1. **Capability.** [`Capability::RoomPresent`], registered upstream as `roomPresent`.
//!    Deliberately not [`Capability::Sign`]: an agent that may ask for a scoped
//!    presentation granted to itself is not thereby an agent that may sign *anything at all*
//!    with its principal's key. Gating an oracle on the generic signing oracle would grant
//!    strictly more than the task needs, which is the opposite of what an oracle is for.
//! 2. **Persona**, inside [`room_oracle::principal`] — the credentials presented are those the
//!    room issued to a persona the caller may act as (a DID this VTA holds for the person, in
//!    a context the caller acts in), and the leaf is signed as that persona. That is the
//!    privilege boundary a context exists to draw, and it is enforced where the persona is
//!    resolved rather than re-derived here.
//! 3. **Attenuation**, inside the credential library — a caller cannot obtain more than the
//!    principal holds, because `attenuate` refuses to widen.
//!
//! # The presenter is the caller, always — and the member is not
//!
//! Two identities, kept apart. The **member** is the persona the room's credentials name;
//! nothing here makes the caller one. The **presenter** is the agent the leaf is granted to,
//! as the specification's *Presenter binding* requires: an attenuated delegate of the member,
//! for one action and four hours, never a member of the room.
//!
//! The minted leaf grants to the DID the *transport* authenticated, never to one named in
//! the payload. A caller cannot ask for a presentation made out to somebody else, which is
//! what stops this becoming a credential-minting service for third parties: the far side's
//! `authorize` refuses a chain whose leaf grants to anyone but the party that signed the
//! request, so a presentation minted for A is worthless to B even if B obtains it.

use serde_json::Value;
use trust_tasks_rs::TrustTask;
use vti_common::acl::Capability;

use crate::audit;
use crate::auth::AuthClaims;
use crate::operations::room_oracle;
use crate::server::AppState;

use super::helpers::{
    TRANSPORT_TRUST_TASK, TrustTaskOutcome, app_error_to_reject, parse_payload, reject_with_code,
    success_response,
};

/// Refuse unless the caller holds `cap` — by role, and by whatever their ACL
/// entry narrowed that to.
async fn require_cap(
    state: &AppState,
    auth: &AuthClaims,
    doc: &TrustTask<Value>,
    cap: Capability,
) -> Result<(), TrustTaskOutcome> {
    super::helpers::require_capability(state, auth, doc, cap, "minting a room presentation").await
}

/// The principal `rooms/keys/present` mints from, once the room is in the caller's scope
/// ([`room_oracle::principal`] checks the entry's room list first) and only if the room's
/// grant confers `action`. A principal that does not hold the action is refused with the
/// task's declared `rooms/keys/present:actionNotHeld`, as `rooms/keys/act` does, rather than
/// the credential library's failure to attenuate surfacing as `malformedRequest`. The check
/// runs after the scope gate, so it says nothing about a room the caller may not reach.
async fn held_principal(
    state: &AppState,
    auth: &AuthClaims,
    doc: &TrustTask<Value>,
    room_id: &str,
    action: &str,
    not_held: trust_tasks_rs::DeclaredErrorCode,
) -> Result<room_oracle::Principal, TrustTaskOutcome> {
    let principal = room_oracle::principal(state, auth, room_id)
        .await
        .map_err(|e| app_error_to_reject(doc, e))?;
    match principal.confers(action) {
        Ok(true) => Ok(principal),
        Ok(false) => Err(reject_with_code(
            doc,
            super::room_group::declared(not_held),
            format!("the principal's credentials for room `{room_id}` do not confer `{action}`"),
            Some(serde_json::json!({ "action": action })),
        )),
        Err(e) => Err(app_error_to_reject(doc, e)),
    }
}

/// `rooms/keys/present/0.2`, still served unchanged: 0.3 added optional members only, and a
/// caller that never asks for an earlier end loses nothing by staying on 0.2.
#[allow(deprecated)] // 0.2 is superseded by 0.3, and still served.
pub(super) async fn handle_present(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    if let Err(r) = require_cap(state, auth, &doc, Capability::RoomPresent).await {
        return r;
    }

    let req: vti_specs::rooms::keys::present::v0_2::Payload = match parse_payload(&doc) {
        Ok(r) => r,
        Err(resp) => return resp,
    };

    // The action as its wire string. The generated enum is the spec's own vocabulary, so a
    // value outside it never reaches here — one fewer thing to validate by hand.
    let action = serde_json::to_value(req.action)
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_default();

    let principal = match held_principal(
        state,
        auth,
        &doc,
        &req.room_id,
        &action,
        vti_specs::rooms::keys::present::v0_2::error_codes::ACTION_NOT_HELD,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return r,
    };
    let minted =
        match room_oracle::present_as(state, auth, &principal, &auth.did, &req.room_id, &action)
            .await
        {
            Ok(m) => m,
            Err(e) => return app_error_to_reject(&doc, e),
        };

    // Audited because it is consequential: a presentation was minted on the principal's
    // behalf, and "which agent obtained what standing in which room, and when" is the
    // sentence an incident review needs. The room is the resource; the agent is the actor.
    // The detail records the leaf's `validUntil` and the entry's limits that applied to it
    // (its end time for this room, its lifetime cap), so a review can tell a leaf the entry
    // shortened from one it did not.
    if let Err(e) = audit::record_with_detail(
        &state.audit_sink,
        "rooms.keys.present",
        &auth.did,
        Some(&req.room_id),
        "success",
        Some(TRANSPORT_TRUST_TASK),
        None,
        Some(&minted.audit_detail()),
    )
    .await
    {
        tracing::error!(error = %e, "failed to record a room-oracle audit entry");
    }

    success_response(&doc, minted)
}

/// `rooms/keys/present/0.3` — 0.2, plus two optional members that never enter the decision.
///
/// - `validUntil` **only narrows**: the leaf ends at the earliest of it, the entry's end time
///   for the room, the entry's cap and four hours ([`room_oracle::present_until`]). A later
///   value changes nothing; one at or before the instant of minting is `malformedRequest`,
///   and nothing is minted or recorded as a success.
/// - `grantId` is untrusted caller data with no authority. It is recorded in the
///   `rooms.keys.present` audit row as an opaque JSON string, after the presentation was
///   minted, and nowhere else: it reaches neither the gates nor the oracle, so two requests
///   differing only in it are decided identically, and it is never placed in the
///   presentation. The schema has already bounded it to 1–128 printable ASCII characters
///   with no whitespace, so it cannot break a log line or grow a record without limit.
///
/// Any `ext` namespace — a client's own description of the grant among them — is ignored.
pub(super) async fn handle_present_v0_3(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    if let Err(r) = require_cap(state, auth, &doc, Capability::RoomPresent).await {
        return r;
    }

    let req: vti_specs::rooms::keys::present::v0_3::Payload = match parse_payload(&doc) {
        Ok(r) => r,
        Err(resp) => return resp,
    };

    let action = serde_json::to_value(req.action)
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_default();
    let requested_until = req
        .valid_until
        .as_ref()
        .map(|t| chrono::DateTime::<chrono::Utc>::from(t.system_time()));

    let principal = match held_principal(
        state,
        auth,
        &doc,
        &req.room_id,
        &action,
        vti_specs::rooms::keys::present::v0_3::error_codes::ACTION_NOT_HELD,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return r,
    };
    let minted = match room_oracle::present_as_until(
        state,
        auth,
        &principal,
        &auth.did,
        &req.room_id,
        &action,
        requested_until.map(std::time::SystemTime::from),
    )
    .await
    {
        Ok(m) => m,
        Err(e) => return app_error_to_reject(&doc, e),
    };

    // As 0.2's row, plus the end the caller asked for and the grant it named (*Grant
    // identifier*: an oracle that keeps an audit record of the presentations it mints MUST
    // record `grantId` there, as an opaque string).
    let grant_id = req.grant_id.as_ref().map(|g| g.as_str());
    if let Err(e) = audit::record_with_detail(
        &state.audit_sink,
        "rooms.keys.present",
        &auth.did,
        Some(&req.room_id),
        "success",
        Some(TRANSPORT_TRUST_TASK),
        None,
        Some(&minted.audit_detail_for(requested_until.map(std::time::SystemTime::from), grant_id)),
    )
    .await
    {
        tracing::error!(error = %e, "failed to record a room-oracle audit entry");
    }

    success_response(&doc, minted)
}
