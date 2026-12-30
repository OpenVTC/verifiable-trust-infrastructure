//! A meeting's motion put to a real ballot box (`vtc/events/meeting/motions/open`, VTI-EVT-262,
//! 263): the election is registered with `vti_voting::service::BallotBox` in process, behind the
//! channel the community reaches ballot boxes through, so the motion is checked by the rules a
//! deployed voting service applies.

#![cfg(feature = "voting")]

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use axum::http::StatusCode;
use serde_json::{Value, json};
use vtc_service::elections::link::{BallotBoxChannel, BoxAnswer, LinkError};
use vtc_service::elections::{TrustedBallotBox, VotingConfig};
use vtc_service::test_support::TestVtc;
use vti_voting::service::{BallotBox, ElectionVersion};

use crate::common::signed::{admin, call, payload};
use crate::community_events_meetings::{check_in, going, meeting, member, start_ago};

use vti_specs::vtc::events::meeting as m;

const MOTION_ERR_ELECTION_REFUSED: &str =
    m::motions::open::v0_1::error_codes::ELECTION_REFUSED.code;

const BOX: &str = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";
const SPEC: &str = "https://trusttasks.org/spec/";

fn uri(task: &str) -> String {
    format!("{SPEC}vtc/events/{task}/0.1")
}

fn tt_error_code(doc: &Value) -> &str {
    doc.pointer("/payload/code")
        .and_then(Value::as_str)
        .unwrap_or_default()
}

/// The real ballot box, in process; it can be told to refuse.
struct InProcessBox {
    bb: Mutex<BallotBox>,
    refuse: AtomicBool,
}

#[async_trait::async_trait]
impl BallotBoxChannel for InProcessBox {
    async fn exchange(
        &self,
        _ballot_box: &str,
        type_uri: &str,
        payload: &Value,
    ) -> Result<BoxAnswer, LinkError> {
        let (slug, _) = type_uri
            .strip_prefix(SPEC)
            .and_then(|t| t.rsplit_once('/'))
            .expect("a voting task");
        if self.refuse.load(Ordering::SeqCst) {
            return Ok(BoxAnswer::Refused {
                code: format!("{slug}:refused"),
                message: "refused for the test".into(),
            });
        }
        let signer = payload["community"].as_str().unwrap_or_default();
        let mut bb = self.bb.lock().unwrap();
        let out = match slug {
            "voting/election/register" => {
                bb.register_at(ElectionVersion::V0_4, signer, payload, SystemTime::now())
            }
            "voting/election/show" => bb.show(
                vti_voting::service::Caller::Did(signer),
                payload,
                SystemTime::now(),
            ),
            other => panic!("the community sent {other}"),
        };
        Ok(match out {
            Ok(p) => BoxAnswer::Success {
                document: json!({ "type": format!("{type_uri}#response"), "payload": p }),
                payload: p,
            },
            Err(f) => BoxAnswer::Refused {
                code: format!("{slug}:{}", f.local),
                message: f.reason,
            },
        })
    }

    async fn sign(&self, _: &str, _: &str, _: &Value) -> Result<Value, LinkError> {
        unreachable!("no election here is under a crowd floor")
    }

    async fn send_signed(&self, _: &str, _: &Value) -> Result<BoxAnswer, LinkError> {
        unreachable!("no election here is under a crowd floor")
    }
}

async fn community(bx: Arc<InProcessBox>) -> TestVtc {
    let tv = TestVtc::builder()
        .with_signers(true)
        .with_audit(true)
        .with_elections(
            VotingConfig {
                trusted_ballot_boxes: vec![TrustedBallotBox {
                    did: BOX.into(),
                    operator: "Independent Ballots Ltd".into(),
                    same_operator: false,
                }],
                ..Default::default()
            },
            bx,
        )
        .build()
        .await;
    vtc_service::policy::default::install_defaults(
        &tv.state.policies_ks,
        &tv.state.active_policies_ks,
    )
    .await
    .unwrap();
    tv
}

fn template() -> Value {
    json!({
        "questions": [{ "key": "carried", "type": "choice", "text": "Carry the motion?",
            "options": [{ "key": "yes", "label": "Yes" }, { "key": "no", "label": "No" }],
            "minSelections": 1, "maxSelections": 1, "optional": false }],
        "secrecy": "open", "revote": "replace",
        "board": { "visibility": "public", "auditors": [] },
        "ballotBox": BOX,
        "allowEarlyClose": true, "resultsBeforeClose": false, "textReleaseThreshold": 10
    })
}

/// VTI-EVT-262, 263: a motion opened while quorum holds names a non-binding election whose roll
/// is the members present at opening — not one who checks in later — and whose voting closes by
/// the meeting's end; the motion is recorded naming it and carries none of its state. A ballot
/// box's refusal is the motion's `electionRefused`, and leaves no motion behind.
#[tokio::test]
async fn vti_evt_262_a_motion_is_a_non_binding_election_of_those_present() {
    let bx = Arc::new(InProcessBox {
        bb: Mutex::new(BallotBox::new(BOX)),
        refuse: AtomicBool::new(false),
    });
    let tv = community(bx.clone()).await;
    let host = admin(&tv).await;
    let alice = member(&tv).await;
    let bob = member(&tv).await;
    let id = meeting(&tv, &host, "meeting", true).await;
    let (status, doc) = call(
        &tv,
        &host,
        &uri("meeting/quorum/set"),
        json!({ "eventId": id, "quorumRule": { "of": "roster", "count": 1 } }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let a = going(&tv, &alice, &id).await;
    let b = going(&tv, &bob, &id).await;
    check_in(&tv, &host, &id, &a).await;
    start_ago(&tv, &id, 5).await;

    // The ballot box refuses: the motion's own code, and no motion recorded.
    bx.refuse.store(true, Ordering::SeqCst);
    let body = json!({ "eventId": id, "title": "Adopt the budget", "template": template() });
    let (_, doc) = call(&tv, &host, &uri("meeting/motions/open"), body.clone()).await;
    assert_eq!(tt_error_code(&doc), MOTION_ERR_ELECTION_REFUSED, "{doc}");
    assert!(
        doc.pointer("/payload/details/code").is_some(),
        "the ballot box's own code: {doc}"
    );
    let (_, doc) = call(&tv, &host, &uri("meeting/show"), json!({ "eventId": id })).await;
    assert_eq!(payload(&doc)["motions"], json!([]), "{doc}");

    bx.refuse.store(false, Ordering::SeqCst);
    let (status, doc) = call(&tv, &host, &uri("meeting/motions/open"), body).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let motion = payload(&doc)["motion"].clone();
    assert_eq!(motion["presentAtOpening"], 1, "{doc}");
    let election_id = motion["electionId"].as_str().unwrap().to_string();

    // Bob checks in after it opened: not on its roll (VTI-EVT-263).
    check_in(&tv, &host, &id, &b).await;
    let rec = vtc_service::elections::store::get(tv.state.elections.ks(), &election_id)
        .await
        .unwrap()
        .expect("the motion's election");
    assert_eq!(rec.manifest["binding"], false);
    assert_eq!(rec.manifest["roll"]["rule"], "listed");
    assert_eq!(rec.manifest["roll"]["listed"], json!([alice.did]));

    // The meeting shows the motion by its election, with nothing of the election's state.
    let (_, doc) = call(&tv, &alice, &uri("meeting/show"), json!({ "eventId": id })).await;
    let shown = &payload(&doc)["motions"][0];
    assert_eq!(shown["electionId"], json!(election_id), "{doc}");
    assert!(shown.get("status").is_none() && shown.get("result").is_none());
}

/// VTI-EVT-262: a motion is never opened at a meeting whose roster is `hidden` or
/// `anonymous` — its `listed` roll would show those present to every party it lists — and the
/// refusal leaves no motion and no election behind.
#[tokio::test]
async fn vti_evt_262_no_motion_on_a_roster_that_is_not_visible() {
    let bx = Arc::new(InProcessBox {
        bb: Mutex::new(BallotBox::new(BOX)),
        refuse: AtomicBool::new(false),
    });
    let tv = community(bx).await;
    let host = admin(&tv).await;
    let alice = member(&tv).await;
    let id = meeting(&tv, &host, "meeting", true).await;
    let (status, doc) = call(
        &tv,
        &host,
        &uri("meeting/quorum/set"),
        json!({ "eventId": id, "quorumRule": { "of": "roster", "count": 1 } }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let a = going(&tv, &alice, &id).await;
    check_in(&tv, &host, &id, &a).await;
    start_ago(&tv, &id, 5).await;
    for roster in [
        vtc_service::community_events::Roster::Hidden,
        vtc_service::community_events::Roster::Anonymous,
    ] {
        let ks = &tv.state.events_ks;
        let mut ev = vtc_service::community_events::get_event(ks, &id)
            .await
            .unwrap()
            .unwrap();
        ev.roster = roster;
        vtc_service::community_events::put_event(ks, &ev)
            .await
            .unwrap();
        let body = json!({ "eventId": id, "title": "Adopt the budget", "template": template() });
        let (_, doc) = call(&tv, &host, &uri("meeting/motions/open"), body).await;
        assert_eq!(tt_error_code(&doc), MOTION_ERR_ELECTION_REFUSED, "{doc}");
        assert_eq!(
            doc.pointer("/payload/details/code").and_then(Value::as_str),
            Some(vtc_service::community_events::attachments::ROSTER_NOT_LISTABLE),
            "{doc}"
        );
    }
    let (_, doc) = call(&tv, &host, &uri("meeting/show"), json!({ "eventId": id })).await;
    assert_eq!(payload(&doc)["motions"], json!([]), "{doc}");
}
