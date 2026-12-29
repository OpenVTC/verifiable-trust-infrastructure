//! What retiring a data room asks, besides being its owner.
//!
//! Retiring ends an identity: its DID is deactivated and its keys are destroyed.
//! For a data room that is its owner's to ask for, with no authority over the
//! identifiers in the trust context (VTI-VTA-021). For any other DID this VTA
//! holds it is a change to that DID, and asks for what the direct way does
//! (`operations::key_authority`):
//!
//! | The DID | Asks for |
//! |---|---|
//! | a data room | nothing more |
//! | one not recognised as a data room | an administrator of its context with `key-mint` |
//! | one that a context acts as, a data room included | an administrator of that context with `key-mint` |
//! | this VTA's own | an administrator of the whole VTA whose entry is not narrowed |
//!
//! # What is recognised as a data room
//!
//! A DID whose first log entry has the document that the `room` template
//! renders ([`is_room_document`]). The first entry is signed and never changes,
//! so a room whose keys or services changed later is still one, and no later
//! change makes another DID one. Making a DID with a chosen document asks for
//! `key-mint` itself.
//!
//! # When it is asked
//!
//! On every request that has a step left to do, a repeat that resumes one
//! included. What the DID asked for then is kept in the retirement's record
//! (`Retirement::asked`), and the retry owner, which has no caller, carries on
//! only a retirement whose record covers what the DID asks for now
//! ([`uncovered`]). Another one waits for a repeat by somebody who holds it.

use serde::{Deserialize, Serialize};
#[cfg(feature = "webvh")]
use serde_json::Value;

use super::key_authority::{self, Change};
use super::room_retirement::Retirement;
use super::standing_documents::same_identity;
use crate::auth::AuthClaims;
use crate::error::AppError;
use crate::server::AppState;

/// What a retirement asks for, the least first.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) enum Asked {
    /// To be the room's owner.
    #[default]
    Owner,
    /// Besides, `key-mint` as an administrator of the DID's context.
    KeyMint,
    /// Besides, what a change to this VTA's own DID asks.
    OwnDid,
}

impl Asked {
    pub(crate) fn is_owner(&self) -> bool {
        *self == Self::Owner
    }
}

/// What retiring one DID asks for, and why.
struct Asks {
    asked: Asked,
    /// The contexts an administrator must reach.
    contexts: Vec<String>,
    /// What the refusal says is asked for.
    what: String,
}

async fn asks(state: &AppState, did: &str) -> Result<Asks, AppError> {
    let mut contexts: Vec<String> = crate::contexts::list_contexts_strict(&state.contexts_ks)
        .await?
        .into_iter()
        .filter(|c| c.did.as_deref().is_some_and(|d| same_identity(d, did)))
        .map(|c| c.id)
        .collect();
    if key_authority::is_of_this_vta(state, did).await? {
        return Ok(Asks {
            asked: Asked::OwnDid,
            contexts,
            what: format!("the retirement of {did}"),
        });
    }
    if !contexts.is_empty() {
        return Ok(Asks {
            asked: Asked::KeyMint,
            what: format!(
                "the retirement of {did}, which is the DID of context `{}`,",
                contexts.join("`, `")
            ),
            contexts,
        });
    }
    let (room, context) = held(state, did).await?;
    contexts.extend(context);
    Ok(match room {
        true => Asks {
            asked: Asked::Owner,
            contexts: Vec::new(),
            what: String::new(),
        },
        false => Asks {
            asked: Asked::KeyMint,
            what: format!(
                "the retirement of {did}, which this VTA does not recognise as a data room made \
                 with the `room` template and so treats as a change to a DID,"
            ),
            contexts,
        },
    })
}

/// Whether `did` is recognised as a data room, or is no longer held, and the
/// context it is kept in.
#[cfg(feature = "webvh")]
async fn held(state: &AppState, did: &str) -> Result<(bool, Option<String>), AppError> {
    // Deleted since its retirement began, which asked for the rights itself:
    // no document is left to change.
    let Some(record) = crate::webvh_store::get_did(&state.webvh_ks, did).await? else {
        return Ok((true, None));
    };
    let log = crate::webvh_store::get_did_log(&state.webvh_ks, did).await?;
    let room = log
        .as_deref()
        .and_then(|log| log.lines().find(|line| !line.trim().is_empty()))
        .and_then(|first| serde_json::from_str::<Value>(first).ok())
        .is_some_and(|first| first.get("state").is_some_and(is_room_document));
    Ok((room, Some(record.context_id)))
}

/// A build without `webvh` holds no log, and the handler refuses to deactivate.
#[cfg(not(feature = "webvh"))]
async fn held(_state: &AppState, _did: &str) -> Result<(bool, Option<String>), AppError> {
    Ok((false, None))
}

/// Whether `document` states what the `room` template renders: two methods,
/// `#key-1` for signatures and `#key-2` for key agreement, and one `#didcomm`
/// service, with or without the TSP one a DID may be made with. No other
/// built-in template renders that, nor does a DID made without a template.
#[cfg(feature = "webvh")]
fn is_room_document(document: &Value) -> bool {
    use super::protocol::document::{TSP_SERVICE_FRAGMENT, TSP_SERVICE_TYPE};
    const DIDCOMM: (&str, &str) = ("#didcomm", "DIDCommMessaging");
    const TSP: (&str, &str) = (TSP_SERVICE_FRAGMENT, TSP_SERVICE_TYPE);
    let Some(did) = document.get("id").and_then(Value::as_str) else {
        return false;
    };
    let fragment = |id: &Value| -> Option<String> {
        let id = id.as_str()?;
        Some(id.strip_prefix(did).unwrap_or(id).to_string())
    };
    let ids = |member: &str| -> Option<Vec<String>> {
        match document.get(member) {
            None => Some(Vec::new()),
            Some(list) => list
                .as_array()?
                .iter()
                .map(|e| fragment(e.get("id").unwrap_or(e)))
                .collect(),
        }
    };
    let lists = |member: &str, wanted: &[&str]| {
        ids(member).is_some_and(|mut found| {
            found.sort();
            found == wanted
        })
    };
    let services: Option<Vec<(String, &str)>> = document
        .get("service")
        .and_then(Value::as_array)
        .and_then(|list| {
            list.iter()
                .map(|s| Some((fragment(s.get("id")?)?, s.get("type")?.as_str()?)))
                .collect()
        });
    lists("verificationMethod", &["#key-1", "#key-2"])
        && lists("authentication", &["#key-1"])
        && lists("assertionMethod", &["#key-1"])
        && lists("keyAgreement", &["#key-2"])
        && lists("capabilityInvocation", &[])
        && lists("capabilityDelegation", &[])
        && services.is_some_and(|mut found| {
            found.sort();
            let found: Vec<(&str, &str)> = found.iter().map(|(id, t)| (id.as_str(), *t)).collect();
            found == [DIDCOMM] || found == [DIDCOMM, TSP]
        })
}

/// Refuse `auth` the retirement of `did` if it lacks what that asks for;
/// otherwise what it asked for, for the retirement's record.
pub(crate) async fn require(
    state: &AppState,
    auth: &AuthClaims,
    did: &str,
) -> Result<Asked, AppError> {
    let Asks {
        asked,
        contexts,
        what,
    } = asks(state, did).await?;
    let change = match asked {
        Asked::Owner => return Ok(asked),
        Asked::KeyMint => Change::Other,
        // Its keys are gone after it, so nothing less than for a key of the
        // caller's in the document.
        Asked::OwnDid => Change::TakesIn,
    };
    key_authority::require(auth, None, Some(did), change, &what).await?;
    auth.require_admin()?;
    for context in &contexts {
        auth.require_context(context)?;
    }
    Ok(asked)
}

/// Why `rec` is not carried on without a request, if it is not: its DID asks
/// for more now than whoever had it retired was found to hold.
pub(crate) async fn uncovered(
    state: &AppState,
    rec: &Retirement,
) -> Result<Option<String>, AppError> {
    let Asks { asked, what, .. } = asks(state, &rec.room_id).await?;
    Ok((asked > rec.asked).then(|| {
        format!(
            "{what} asks for more than its request was found to hold. An administrator who may \
             change this DID repeats the request to carry it on"
        )
    }))
}

#[cfg(all(test, feature = "webvh"))]
mod tests {
    use super::*;
    use serde_json::json;

    fn room() -> Value {
        vta_sdk::did_templates::load_embedded("room")
            .unwrap()
            .document
    }

    /// Of all built-in templates `room` alone renders what is recognised, and a TSP service
    /// beside its own changes nothing.
    #[test]
    fn the_room_template_alone_renders_a_data_room() {
        use vta_sdk::did_templates::{BUILTIN_NAMES, KEY_ROLE_BUILTIN_NAMES};
        let found: Vec<&str> = BUILTIN_NAMES
            .iter()
            .chain(KEY_ROLE_BUILTIN_NAMES)
            .copied()
            .filter(|name| {
                let template = vta_sdk::did_templates::load_embedded(name).unwrap();
                is_room_document(&template.document)
            })
            .collect();
        assert_eq!(found, ["room"]);
        let mut with_tsp = room();
        with_tsp["service"].as_array_mut().unwrap().insert(
            0,
            vta_sdk::did_templates::tsp_service("did:web:mediator.example.com").unwrap(),
        );
        assert!(is_room_document(&with_tsp), "{with_tsp}");
    }

    #[test]
    fn a_document_that_states_anything_else_is_no_data_room() {
        let service = |id: &str, kind: &str| json!({ "id": id, "type": kind });
        for (member, value) in [
            ("verificationMethod", json!([])),
            ("authentication", json!(["{DID}#key-2"])),
            ("assertionMethod", json!(["{DID}#key-1", "{DID}#key-2"])),
            ("assertionMethod", json!(["did:web:other.example#key-1"])),
            ("keyAgreement", json!([])),
            ("capabilityInvocation", json!(["{DID}#key-1"])),
            ("service", json!([])),
            (
                "service",
                json!([service("#vta-didcomm", "DIDCommMessaging")]),
            ),
            (
                "service",
                json!([
                    service("#didcomm", "DIDCommMessaging"),
                    service("#rest", "VTARest")
                ]),
            ),
            ("id", json!(null)),
        ] {
            let mut document = room();
            document[member] = value;
            assert!(!is_room_document(&document), "{member}: {document}");
        }
    }
}
