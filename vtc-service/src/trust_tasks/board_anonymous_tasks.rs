//! Posting to an anonymous event's board (`vtc/boards/anonymous/*` 0.1, VTI-EVT-251, 252):
//! a registrant of an event whose roster is `anonymous` proposes an idea, attaches a note, or
//! withdraws either, by a fresh attestation whose tag a registration `going` holds — the same
//! attestation anonymous registration takes (VTI-EVT-213, 214). Experimental: built with
//! `vetting-pcs`, served only under `[events] anonymous`.
//!
//! | task | who signs |
//! |---|---|
//! | `anonymous/{propose,note,withdraw}/0.1` | a key made for that document alone — never a key the community knows, never the portal's (VTI-EVT-214, 252) |
//!
//! A post is kept with its tag in place of a directory entry ([`anon::anonymous_key`]) and
//! nothing that names a member. The tag holds one registration to the board's limits
//! (VTI-BRD-010, 020) and lets only the same tag withdraw the post (VTI-BRD-012, 021); it is
//! never shown, nor which posts share one ([`boards::Authors::author`] shows such a post's
//! author as `{}` to everyone, the hosts included). Each post is audited by post, never by tag
//! or member (VTI-EVT-091).
//!
//! The attestation is checked before anything about the event's registrations is read, bound
//! to this document's type, `id` and signer, and recorded as carried; a refusal after that
//! point still spends it.

use serde_json::Value;
use std::time::SystemTime;
use trust_tasks_rs::TrustTask;
use vtc_audit::{AuditEvent, BoardChangedData};
use vti_specs::vtc::boards::anonymous::{
    note::v0_1 as anon_note, propose::v0_1 as anon_propose, withdraw::v0_1 as anon_withdraw,
};

use super::super::community_event_tasks::anonymous::{AttCodes, checked_attestation, door_signer};
use super::super::helpers::{
    TrustTaskOutcome, app_error_to_reject, extended_code, reject_with_code,
};
use super::super::routing::{Routes, on};
use super::super::{JoinAuthCtx, parse_spec_payload};
use crate::boards::{self, Board, Idea, Note, NoteState, StoredIdeaState, Who};
use crate::community_events::{self as ce, EventRecord, RegStatus, Roster, anonymity as anon};
use crate::server::AppState;

type Doc = TrustTask<Value>;

macro_rules! codes {
    ($($name:ident = $module:ident :: $code:ident;)*) => {
        $(pub(crate) const $name: &str = $module::error_codes::$code.code;)*
    };
}

codes! {
    BOARD_ANON_PROPOSE_ERR_NOT_FOUND = anon_propose::NOT_FOUND;
    BOARD_ANON_PROPOSE_ERR_NOT_ANONYMOUS = anon_propose::NOT_ANONYMOUS;
    BOARD_ANON_PROPOSE_ERR_ATTESTATION_INVALID = anon_propose::ATTESTATION_INVALID;
    BOARD_ANON_PROPOSE_ERR_ATTESTATION_REPLAYED = anon_propose::ATTESTATION_REPLAYED;
    BOARD_ANON_PROPOSE_ERR_NOT_GOING = anon_propose::NOT_GOING;
    BOARD_ANON_PROPOSE_ERR_PROPOSALS_CLOSED = anon_propose::PROPOSALS_CLOSED;
    BOARD_ANON_PROPOSE_ERR_LIMIT_REACHED = anon_propose::LIMIT_REACHED;
    BOARD_ANON_PROPOSE_ERR_TOPIC_UNKNOWN = anon_propose::TOPIC_UNKNOWN;
    BOARD_ANON_PROPOSE_ERR_FORMAT_UNKNOWN = anon_propose::FORMAT_UNKNOWN;
    BOARD_ANON_NOTE_ERR_NOT_FOUND = anon_note::NOT_FOUND;
    BOARD_ANON_NOTE_ERR_NOT_ANONYMOUS = anon_note::NOT_ANONYMOUS;
    BOARD_ANON_NOTE_ERR_ATTESTATION_INVALID = anon_note::ATTESTATION_INVALID;
    BOARD_ANON_NOTE_ERR_ATTESTATION_REPLAYED = anon_note::ATTESTATION_REPLAYED;
    BOARD_ANON_NOTE_ERR_NOT_GOING = anon_note::NOT_GOING;
    BOARD_ANON_NOTE_ERR_IDEA_NOT_FOUND = anon_note::IDEA_NOT_FOUND;
    BOARD_ANON_NOTE_ERR_BOARD_CLOSED = anon_note::BOARD_CLOSED;
    BOARD_ANON_NOTE_ERR_IDEA_WITHDRAWN = anon_note::IDEA_WITHDRAWN;
    BOARD_ANON_NOTE_ERR_RATE_LIMITED = anon_note::RATE_LIMITED;
    BOARD_ANON_WITHDRAW_ERR_NOT_FOUND = anon_withdraw::NOT_FOUND;
    BOARD_ANON_WITHDRAW_ERR_NOT_ANONYMOUS = anon_withdraw::NOT_ANONYMOUS;
    BOARD_ANON_WITHDRAW_ERR_ATTESTATION_INVALID = anon_withdraw::ATTESTATION_INVALID;
    BOARD_ANON_WITHDRAW_ERR_ATTESTATION_REPLAYED = anon_withdraw::ATTESTATION_REPLAYED;
    BOARD_ANON_WITHDRAW_ERR_IDEA_NOT_FOUND = anon_withdraw::IDEA_NOT_FOUND;
    BOARD_ANON_WITHDRAW_ERR_NOTE_NOT_FOUND = anon_withdraw::NOTE_NOT_FOUND;
    BOARD_ANON_WITHDRAW_ERR_NOT_AUTHOR = anon_withdraw::NOT_AUTHOR;
    BOARD_ANON_WITHDRAW_ERR_NOT_PROPOSED = anon_withdraw::NOT_PROPOSED;
    BOARD_ANON_WITHDRAW_ERR_ALREADY_WITHDRAWN = anon_withdraw::ALREADY_WITHDRAWN;
}

// These tasks declare no `classNotInAudience`: an attestation under a class the event's audience
// does not name does not verify for it.
const PROPOSE_ATT: AttCodes = AttCodes {
    invalid: BOARD_ANON_PROPOSE_ERR_ATTESTATION_INVALID,
    class_not_in_audience: BOARD_ANON_PROPOSE_ERR_ATTESTATION_INVALID,
    replayed: BOARD_ANON_PROPOSE_ERR_ATTESTATION_REPLAYED,
};
const NOTE_ATT: AttCodes = AttCodes {
    invalid: BOARD_ANON_NOTE_ERR_ATTESTATION_INVALID,
    class_not_in_audience: BOARD_ANON_NOTE_ERR_ATTESTATION_INVALID,
    replayed: BOARD_ANON_NOTE_ERR_ATTESTATION_REPLAYED,
};
const WITHDRAW_ATT: AttCodes = AttCodes {
    invalid: BOARD_ANON_WITHDRAW_ERR_ATTESTATION_INVALID,
    class_not_in_audience: BOARD_ANON_WITHDRAW_ERR_ATTESTATION_INVALID,
    replayed: BOARD_ANON_WITHDRAW_ERR_ATTESTATION_REPLAYED,
};

/// Register the anonymous board tasks.
pub(super) fn register(routes: Routes) -> Routes {
    let routes =
        on!(routes, anon_propose::Payload => |state, ctx, doc| handle_propose(state, ctx, doc));
    let routes = on!(routes, anon_note::Payload => |state, ctx, doc| handle_note(state, ctx, doc));
    on!(routes, anon_withdraw::Payload => |state, ctx, doc| handle_withdraw(state, ctx, doc))
}

fn declared(doc: &Doc, code: &str, message: impl Into<String>) -> TrustTaskOutcome {
    reject_with_code(doc, extended_code(code), message, None)
}

fn str_of<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    v.get(key).and_then(Value::as_str)
}

async fn running(state: &AppState) -> bool {
    let c = state.config.read().await;
    c.events.enabled && c.events.anonymous
}

/// The board `doc` names and the anonymous event that is its audience: `not_found` for a board
/// that does not exist or whose audience is not an event (or an event that is gone, or anonymous
/// registration not running here); `not_anonymous` for an event whose roster is not
/// `anonymous` (items 2).
async fn anonymous_board(
    state: &AppState,
    doc: &Doc,
    not_found: &str,
    not_anonymous: &str,
) -> Result<(Board, EventRecord), TrustTaskOutcome> {
    let gone = || {
        declared(
            doc,
            not_found,
            "No board whose audience is an event has this identifier.",
        )
    };
    if !running(state).await {
        return Err(gone());
    }
    let fail = |e: vti_common::error::AppError| app_error_to_reject(doc, &e);
    let board_id = str_of(&doc.payload, "boardId").unwrap_or_default();
    let Some(board) = boards::get_board(&state.boards_ks, board_id)
        .await
        .map_err(fail)?
    else {
        return Err(gone());
    };
    let Some(event_id) = board.audience.event_id() else {
        return Err(gone());
    };
    let Some(ev) = ce::get_event(&state.events_ks, event_id)
        .await
        .map_err(fail)?
    else {
        return Err(gone());
    };
    if ev.roster != Roster::Anonymous {
        return Err(declared(
            doc,
            not_anonymous,
            "This board's event is not anonymous: post with the board's ordinary tasks.",
        ));
    }
    Ok((board, ev))
}

/// Whether a registration that is `going` on `ev` holds `tag` (VTI-EVT-252) — for the event,
/// or for any occurrence of a series registered by occurrence.
async fn tag_going(
    state: &AppState,
    ev: &EventRecord,
    tag: &str,
) -> Result<bool, vti_common::error::AppError> {
    let key = anon::anonymous_key(tag);
    Ok(ce::registrations_of(&state.events_ks, &ev.event_id)
        .await?
        .iter()
        .any(|r| r.entry_id == key && r.status == RegStatus::Going))
}

/// The standing of a one-time signer: none — read only so a post is answered as any reader
/// with no standing sees it (no author).
async fn reader(state: &AppState, doc: &Doc, signer: &str) -> Result<Who, TrustTaskOutcome> {
    Who::read(state, signer)
        .await
        .map_err(|e| app_error_to_reject(doc, &e))
}

/// Audit a post by the post alone (VTI-EVT-091): never the tag, never a member.
async fn audit(
    state: &AppState,
    signer: &str,
    data: BoardChangedData,
) -> Result<(), vti_common::error::AppError> {
    let writer =
        state
            .audit_writer
            .as_ref()
            .ok_or_else(|| vti_common::error::AppError::ServiceError {
                status: axum::http::StatusCode::SERVICE_UNAVAILABLE,
                message: "audit writer not configured: board posts are refused rather than made \
                      unaudited"
                    .into(),
            })?;
    writer
        .write(signer, None, AuditEvent::BoardChanged(data))
        .await
        .map(drop)
}

fn post_change(board_id: &str, change: &str) -> BoardChangedData {
    BoardChangedData {
        board_id: board_id.to_string(),
        idea_id: None,
        note_id: None,
        change: change.to_string(),
        election_id: None,
        fields: Vec::new(),
        own_idea: false,
    }
}

/// `anonymous/propose/0.1` (items 1 – 7).
async fn handle_propose(state: &AppState, ctx: &JoinAuthCtx, doc: Doc) -> TrustTaskOutcome {
    // Item 1.
    let signer = match door_signer(state, ctx, &doc).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    if let Err(r) = parse_spec_payload::<anon_propose::Payload>(&doc) {
        return r;
    }
    // Item 2.
    let (board, ev) = match anonymous_board(
        state,
        &doc,
        BOARD_ANON_PROPOSE_ERR_NOT_FOUND,
        BOARD_ANON_PROPOSE_ERR_NOT_ANONYMOUS,
    )
    .await
    {
        Ok(x) => x,
        Err(r) => return r,
    };
    let _guard = boards::WRITE_LOCK.lock().await;
    // Item 3: before anything about the registrations is read.
    let att = match checked_attestation(state, &doc, &signer, &ev, None, &PROPOSE_ATT).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let tag = att.tag().to_string();
    // Item 4.
    match tag_going(state, &ev, &tag).await {
        Ok(true) => {}
        Ok(false) => {
            return declared(
                &doc,
                BOARD_ANON_PROPOSE_ERR_NOT_GOING,
                "No registration going on this board's event holds this tag.",
            );
        }
        Err(e) => return app_error_to_reject(&doc, &e),
    }
    // Item 5 (VTI-BRD-010), counted per tag.
    let p = &doc.payload;
    let now = SystemTime::now();
    if board.status != boards::BoardStatus::Open || !board.proposals.contains(now) {
        return declared(
            &doc,
            BOARD_ANON_PROPOSE_ERR_PROPOSALS_CLOSED,
            "This board is not taking proposals now.",
        );
    }
    let author = anon::anonymous_key(&tag);
    if let Some(max) = board.max_ideas_per_member {
        let held = match boards::ideas_of(&state.boards_ks, &board.board_id).await {
            Ok(i) => i
                .iter()
                .filter(|i| {
                    i.proposer == author
                        && !matches!(
                            i.state,
                            StoredIdeaState::Withdrawn | StoredIdeaState::Declined
                        )
                })
                .count(),
            Err(e) => return app_error_to_reject(&doc, &e),
        };
        if held >= max as usize {
            return declared(
                &doc,
                BOARD_ANON_PROPOSE_ERR_LIMIT_REACHED,
                format!("This registration already has this board's limit of {max} ideas."),
            );
        }
    }
    let topic = str_of(p, "topic");
    let format = str_of(p, "format");
    if !super::topic_ok(&board, topic) {
        return declared(
            &doc,
            BOARD_ANON_PROPOSE_ERR_TOPIC_UNKNOWN,
            "Choose one of this board's topics.",
        );
    }
    if !super::format_ok(&board, format) {
        return declared(
            &doc,
            BOARD_ANON_PROPOSE_ERR_FORMAT_UNKNOWN,
            "Choose one of this board's formats.",
        );
    }
    // Item 6: kept by its tag, and nothing that names a member.
    let idea = Idea {
        idea_id: boards::new_idea_id(),
        board_id: board.board_id.clone(),
        state: StoredIdeaState::Proposed,
        title: str_of(p, "title").map(str::to_string),
        description: str_of(p, "description").map(str::to_string),
        format: format.map(str::to_string),
        topic: topic.map(str::to_string),
        proposer: author,
        proposed_at: now,
        election_id: None,
        accepted_at: None,
        refusal: None,
        decision: None,
    };
    if let Err(e) = boards::put_idea(&state.boards_ks, &idea).await {
        return app_error_to_reject(&doc, &e);
    }
    drop(_guard);
    // Item 7.
    let mut row = post_change(&board.board_id, "anonymousIdeaProposed");
    row.idea_id = Some(idea.idea_id.clone());
    if let Err(e) = audit(state, &signer, row).await {
        return app_error_to_reject(&doc, &e);
    }
    let who = match reader(state, &doc, &signer).await {
        Ok(w) => w,
        Err(r) => return r,
    };
    super::idea_answer(state, &doc, &who, &idea).await
}

/// `anonymous/note/0.1` (items 1 – 7).
async fn handle_note(state: &AppState, ctx: &JoinAuthCtx, doc: Doc) -> TrustTaskOutcome {
    // Item 1.
    let signer = match door_signer(state, ctx, &doc).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    if let Err(r) = parse_spec_payload::<anon_note::Payload>(&doc) {
        return r;
    }
    // Item 2.
    let (board, ev) = match anonymous_board(
        state,
        &doc,
        BOARD_ANON_NOTE_ERR_NOT_FOUND,
        BOARD_ANON_NOTE_ERR_NOT_ANONYMOUS,
    )
    .await
    {
        Ok(x) => x,
        Err(r) => return r,
    };
    // Item 3.
    let att = match checked_attestation(state, &doc, &signer, &ev, None, &NOTE_ATT).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let tag = att.tag().to_string();
    // Item 4.
    match tag_going(state, &ev, &tag).await {
        Ok(true) => {}
        Ok(false) => {
            return declared(
                &doc,
                BOARD_ANON_NOTE_ERR_NOT_GOING,
                "No registration going on this board's event holds this tag.",
            );
        }
        Err(e) => return app_error_to_reject(&doc, &e),
    }
    // Item 5.
    let p = &doc.payload;
    let author = anon::anonymous_key(&tag);
    let idea_id = str_of(p, "ideaId").map(str::to_string);
    if let Some(id) = &idea_id {
        match boards::get_idea(&state.boards_ks, id).await {
            Ok(Some(i)) if i.board_id == board.board_id => {
                if i.state == StoredIdeaState::Withdrawn {
                    // Only its proposer learns that a withdrawn idea was there.
                    return if i.proposer == author {
                        declared(
                            &doc,
                            BOARD_ANON_NOTE_ERR_IDEA_WITHDRAWN,
                            "This idea was withdrawn.",
                        )
                    } else {
                        declared(
                            &doc,
                            BOARD_ANON_NOTE_ERR_IDEA_NOT_FOUND,
                            "No idea on this board has this identifier.",
                        )
                    };
                }
            }
            Ok(_) => {
                return declared(
                    &doc,
                    BOARD_ANON_NOTE_ERR_IDEA_NOT_FOUND,
                    "No idea on this board has this identifier.",
                );
            }
            Err(e) => return app_error_to_reject(&doc, &e),
        }
    }
    if board.status != boards::BoardStatus::Open {
        return declared(
            &doc,
            BOARD_ANON_NOTE_ERR_BOARD_CLOSED,
            "This board takes no new notes.",
        );
    }
    let now = SystemTime::now();
    if !super::note_allowed(&author, now) {
        return declared(
            &doc,
            BOARD_ANON_NOTE_ERR_RATE_LIMITED,
            "Many notes were added under this registration just now; try again in a minute.",
        );
    }
    // Item 6.
    let note = Note {
        note_id: boards::new_note_id(),
        board_id: board.board_id.clone(),
        idea_id,
        author,
        text: str_of(p, "text").map(str::to_string),
        created_at: now,
        state: NoteState::Visible,
        hidden_reason: None,
        hidden_by: None,
    };
    if let Err(e) = boards::put_note(&state.boards_ks, &note).await {
        return app_error_to_reject(&doc, &e);
    }
    let mut row = post_change(&board.board_id, "anonymousNoteAdded");
    row.note_id = Some(note.note_id.clone());
    if let Err(e) = audit(state, &signer, row).await {
        return app_error_to_reject(&doc, &e);
    }
    let who = match reader(state, &doc, &signer).await {
        Ok(w) => w,
        Err(r) => return r,
    };
    super::note_answer(state, &doc, &who, &note).await
}

/// `anonymous/withdraw/0.1` (items 1 – 7).
async fn handle_withdraw(state: &AppState, ctx: &JoinAuthCtx, doc: Doc) -> TrustTaskOutcome {
    // Item 1.
    let signer = match door_signer(state, ctx, &doc).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    if let Err(r) = parse_spec_payload::<anon_withdraw::Payload>(&doc) {
        return r;
    }
    // Item 4: exactly one of the two.
    let p = &doc.payload;
    let (idea_id, note_id) = (str_of(p, "ideaId"), str_of(p, "noteId"));
    if idea_id.is_some() == note_id.is_some() {
        return app_error_to_reject(
            &doc,
            &vti_common::error::AppError::Validation(
                "name exactly one of `ideaId` and `noteId`".into(),
            ),
        );
    }
    // Item 2.
    let (board, ev) = match anonymous_board(
        state,
        &doc,
        BOARD_ANON_WITHDRAW_ERR_NOT_FOUND,
        BOARD_ANON_WITHDRAW_ERR_NOT_ANONYMOUS,
    )
    .await
    {
        Ok(x) => x,
        Err(r) => return r,
    };
    let _guard = boards::WRITE_LOCK.lock().await;
    // Item 3.
    let att = match checked_attestation(state, &doc, &signer, &ev, None, &WITHDRAW_ATT).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    // Item 5: the same tag; the registration need not still be going.
    let author = anon::anonymous_key(att.tag());
    let who = match reader(state, &doc, &signer).await {
        Ok(w) => w,
        Err(r) => return r,
    };
    if let Some(id) = idea_id {
        let mut idea = match boards::get_idea(&state.boards_ks, id).await {
            Ok(Some(i)) if i.board_id == board.board_id && anon::is_anonymous_key(&i.proposer) => i,
            Ok(_) => {
                return declared(
                    &doc,
                    BOARD_ANON_WITHDRAW_ERR_IDEA_NOT_FOUND,
                    "No idea posted anonymously on this board has this identifier.",
                );
            }
            Err(e) => return app_error_to_reject(&doc, &e),
        };
        if idea.proposer != author {
            return declared(
                &doc,
                BOARD_ANON_WITHDRAW_ERR_NOT_AUTHOR,
                "This idea was not posted under this tag.",
            );
        }
        // Item 6 (VTI-BRD-012).
        let opening = match boards::is_opening(state, &idea).await {
            Ok(o) => o,
            Err(e) => return app_error_to_reject(&doc, &e),
        };
        if idea.state != StoredIdeaState::Proposed || idea.election_id.is_some() || opening {
            return declared(
                &doc,
                BOARD_ANON_WITHDRAW_ERR_NOT_PROPOSED,
                "This idea is no longer proposed.",
            );
        }
        idea.state = StoredIdeaState::Withdrawn;
        if let Err(e) = boards::put_idea(&state.boards_ks, &idea).await {
            return app_error_to_reject(&doc, &e);
        }
        drop(_guard);
        // Item 7.
        let mut row = post_change(&board.board_id, "anonymousIdeaWithdrawn");
        row.idea_id = Some(idea.idea_id.clone());
        if let Err(e) = audit(state, &signer, row).await {
            return app_error_to_reject(&doc, &e);
        }
        return super::idea_answer(state, &doc, &who, &idea).await;
    }
    let id = note_id.unwrap_or_default();
    let mut note = match boards::get_note(&state.boards_ks, id).await {
        Ok(Some(n)) if n.board_id == board.board_id && anon::is_anonymous_key(&n.author) => n,
        Ok(_) => {
            return declared(
                &doc,
                BOARD_ANON_WITHDRAW_ERR_NOTE_NOT_FOUND,
                "No note posted anonymously on this board has this identifier.",
            );
        }
        Err(e) => return app_error_to_reject(&doc, &e),
    };
    if note.author != author {
        return declared(
            &doc,
            BOARD_ANON_WITHDRAW_ERR_NOT_AUTHOR,
            "This note was not posted under this tag.",
        );
    }
    if note.state == NoteState::Withdrawn {
        return declared(
            &doc,
            BOARD_ANON_WITHDRAW_ERR_ALREADY_WITHDRAWN,
            "This note is already withdrawn.",
        );
    }
    note.state = NoteState::Withdrawn;
    if let Err(e) = boards::put_note(&state.boards_ks, &note).await {
        return app_error_to_reject(&doc, &e);
    }
    drop(_guard);
    let mut row = post_change(&board.board_id, "anonymousNoteWithdrawn");
    row.note_id = Some(note.note_id.clone());
    if let Err(e) = audit(state, &signer, row).await {
        return app_error_to_reject(&doc, &e);
    }
    super::note_answer(state, &doc, &who, &note).await
}
