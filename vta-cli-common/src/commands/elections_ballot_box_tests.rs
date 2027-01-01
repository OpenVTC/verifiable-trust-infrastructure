//! When a voter's client may ask the ballot box, and about which election: whole runs of `vote` and
//! `verify`, the VTA a [`LoopbackSink`] and the community and the ballot box one server on loopback.

use std::sync::{Arc, Mutex};
use std::time::Instant;

use base64::Engine as _;
use vta_sdk::client::loopback::LoopbackSink;

use super::*;

const COMMUNITY: &str = "did:key:z6MkuEUybFgDhSyrmvPMUbezRNH8hHdv8PYpg6PsTcrLXswS";
/// Any well-formed digest.
const HASH: &str = "zQmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG";

/// `receiptInvalid`, with what the VTA adds about the receipt.
fn refusal(known: Option<Value>) -> VtaError {
    VtaError::Rejected {
        code: "vta/pcs/voter/receipt:receiptInvalid".into(),
        message: "the VTA's words".into(),
        details: known.map(|k| json!({ "org.openvtc.elections": k })),
    }
}

struct World {
    ballot_box: String,
    /// The state the community gives.
    state: &'static str,
    closes: &'static str,
    /// The community has deleted the board: it answers the tombstone alone.
    deleted: bool,
    /// The digest the VTA says the ticket was taken for.
    ticketed: Option<String>,
    /// How the VTA refuses every receipt it is given, if it does.
    refuses: Option<fn() -> VtaError>,
    /// The VTA lists its receipt as unchecked, and says whether the cast is on the board.
    unproven_on_board: Option<bool>,
    /// What else the VTA says of the election the ticket was taken for.
    ticket_says: Value,
    /// The manifest allows an early close, and the receipt is for this board entry.
    early_with_leaf: Option<u64>,
    /// Every task that reached the VTA, the community or the ballot box, and when.
    order: Vec<(Instant, String)>,
}

impl World {
    fn manifest(&self) -> Value {
        json!({
            "electionId": "agm", "community": COMMUNITY, "ballotBox": self.ballot_box,
            "title": "AGM", "secrecy": "open", "revote": "replace",
            "questions": [{ "key": "chair", "type": "choice", "optional": false,
                "minSelections": 1, "maxSelections": 1,
                "options": [{ "key": "a" }, { "key": "b" }] }],
            "roll": { "rule": "members" }, "board": { "visibility": "public", "auditors": [] },
            "registrationOpensAt": "2026-01-01T00:00:00Z",
            "votingOpensAt": "2026-01-01T00:00:00Z", "votingClosesAt": self.closes,
            "binding": false, "allowEarlyClose": self.early_with_leaf.is_some(), "resultsBeforeClose": false,
            "textReleaseThreshold": 10,
        })
    }

    fn digest(&self) -> String {
        election_disclosure::manifest_digest(&self.manifest()).unwrap()
    }

    fn checkpoints(&self) -> Value {
        let head = json!({ "electionId": "agm", "treeSize": 2, "rootHash": HASH,
                           "issuedAt": "2026-01-03T00:00:00Z" });
        json!([{ "head": head, "document": {
            "id": "urn:uuid:3f2b1c4e-0a1b-4c2d-8e3f-1234567890ab", "issuer": self.ballot_box,
            "type": "https://trusttasks.org/spec/voting/board/head/0.1#response",
            "issuedAt": "2026-01-03T00:00:00Z", "payload": { "head": head }, "proof": {},
        } }])
    }

    fn arrived(&mut self, type_uri: &str) -> String {
        let task = type_uri
            .trim_start_matches("https://trusttasks.org/spec/")
            .split('#')
            .next()
            .unwrap()
            .to_string();
        self.order.push((Instant::now(), task.clone()));
        task
    }

    fn vta(&mut self, type_uri: &str, p: &Value) -> Result<Value, VtaError> {
        let task = self.arrived(type_uri);
        let document = |slug: &str| {
            json!({ "id": "urn:uuid:3f2b1c4e-0a1b-4c2d-8e3f-1234567890ab",
                "issuer": "did:web:me.example", "recipient": COMMUNITY,
                "issuedAt": "2026-01-01T00:00:00Z",
                "type": format!("https://trusttasks.org/spec/{slug}"),
                "payload": p["payload"], "proof": {} })
        };
        Ok(match task.trim_start_matches("vta/pcs/") {
            t if t.starts_with("voter/read/") && p["read"] == "tombstone" => {
                json!({ "document": document("vtc/elections/tombstones/show/0.1") })
            }
            t if t.starts_with("voter/read/") => {
                json!({ "document": document("vtc/elections/show/0.6") })
            }
            t if t.starts_with("voter/register/") => {
                return Err(VtaError::Validation(
                    "vta/pcs/voter/register:ticketHeld".into(),
                ));
            }
            t if t.starts_with("voter/receipts/list/") => {
                let mut kept = json!({
                    "electionId": "agm", "ballotBox": self.ballot_box,
                    "receipts": [{ "id": "urn:uuid:r", "issuer": self.ballot_box,
                        "payload": { "electionId": "agm", "outcome": "counted",
                                     "leafIndex": self.early_with_leaf.unwrap_or(0),
                                     "entryHash": HASH, "receiptToken": "zToken" } }],
                });
                if let Some(digest) = &self.ticketed {
                    kept["ext"] = json!({ "org.openvtc.elections": { "manifestDigest": digest } });
                }
                for (member, value) in self.ticket_says.as_object().unwrap() {
                    kept["ext"]["org.openvtc.elections"][member] = value.clone();
                }
                if self.unproven_on_board.is_some() {
                    kept["ext"]["org.openvtc.elections"]["unchecked"] = kept["receipts"].take();
                    kept["receipts"] = json!([]);
                }
                kept
            }
            t if t.starts_with("vote/") => {
                json!({ "castDocument": document("voting/ballot/cast/0.1"), "tag": "zTag" })
            }
            t if t.starts_with("voter/receipt/") && self.refuses.is_some() => {
                return Err(self.refuses.unwrap()());
            }
            t if t.starts_with("voter/receipt/") && self.unproven_on_board.is_some() => {
                return Err(refusal(Some(
                    json!({ "stored": true, "onBoard": self.unproven_on_board }),
                )));
            }
            t if t.starts_with("voter/receipt/") => {
                json!({ "electionId": "agm", "status": "included", "leafIndex": 0 })
            }
            other => panic!("the VTA was asked {other}"),
        })
    }

    /// The answer of the community or the ballot box: its status, type and payload.
    fn served(&mut self, doc: &Value) -> (u16, String, Value) {
        let task = self.arrived(doc["type"].as_str().unwrap());
        let ok = |p: Value| {
            let kind = format!("https://trusttasks.org/spec/{task}#response");
            (200, kind, p)
        };
        match task.as_str() {
            t if t.starts_with("vtc/elections/show/") && self.deleted => (
                400,
                "https://trusttasks.org/spec/trust-task-error/0.1".into(),
                json!({ "code": "vtc/elections/show:electionUnknown", "message": "no" }),
            ),
            t if t.starts_with("vtc/elections/show/") => ok(json!({
                "manifest": self.manifest(), "manifestDigest": self.digest(), "state": self.state,
                "parameters": { "suite": "ps-ddh-bls12381", "votingKey": "zKey" },
                "disclosure": { "ballotBox": self.ballot_box, "ballotBoxOperator": "Ballots Ltd",
                    "sameOperator": false, "boardVisibility": "public", "auditors": [],
                    "revote": "replace", "coercionResistance": false },
                "checkpoints": self.checkpoints(),
            })),
            t if t.starts_with("vtc/elections/tombstones/show/") => ok(json!({
                "electionId": "agm", "manifestDigest": self.digest(),
                "ballotBox": self.ballot_box, "checkpoints": self.checkpoints(),
                "deletedAt": "2026-02-01T00:00:00Z",
            })),
            t if t.starts_with("voting/ballot/cast/") => ok(json!({
                "electionId": "agm", "outcome": "counted", "leafIndex": 0, "entryHash": HASH,
            })),
            t if t.starts_with("voting/board/inclusion/") => ok(json!({
                "leafIndex": 0, "treeSize": 2, "entryHash": HASH, "path": [HASH],
            })),
            other => panic!("the server was asked {other}"),
        }
    }
}

struct Vta(Arc<Mutex<World>>);

impl LoopbackSink for Vta {
    fn dispatch(&self, type_uri: &str, payload: &Value) -> Result<Value, VtaError> {
        self.0.lock().unwrap().vta(type_uri, payload)
    }
}

struct Bench {
    world: Arc<Mutex<World>>,
    client: VtaClient,
    url: String,
}

/// An election that closed on 2 January 2026, its ballot box a `did:peer` that names this server.
/// The VTA says that the ticket was taken for it.
async fn start(change: impl FnOnce(&mut World)) -> Bench {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let service = json!({ "t": "TrustTaskHTTPS", "s": url }).to_string();
    let mut world = World {
        ballot_box: format!(
            "did:peer:2.V{}.S{}",
            COMMUNITY.trim_start_matches("did:key:"),
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(service)
        ),
        state: "closed",
        closes: "2026-01-02T00:00:00Z",
        deleted: false,
        ticketed: None,
        refuses: None,
        unproven_on_board: None,
        ticket_says: json!({}),
        early_with_leaf: None,
        order: Vec::new(),
    };
    world.ticketed = Some(world.digest());
    change(&mut world);
    let world = Arc::new(Mutex::new(world));
    let served = Arc::clone(&world);
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = Vec::new();
            let request = loop {
                let mut chunk = [0u8; 4096];
                let n = sock.read(&mut chunk).await.unwrap();
                assert!(n > 0, "the request was cut short");
                buf.extend_from_slice(&chunk[..n]);
                let Some(head) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
                    continue;
                };
                let len: usize = String::from_utf8_lossy(&buf[..head])
                    .to_ascii_lowercase()
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length:")?.trim().parse().ok())
                    .unwrap();
                if buf.len() >= head + 4 + len {
                    break buf[head + 4..].to_vec();
                }
            };
            let doc: Value = serde_json::from_slice(&request).unwrap();
            let (status, kind, payload) = served.lock().unwrap().served(&doc);
            let reply = json!({
                "id": "urn:uuid:00000000-0000-4000-8000-000000000002", "type": kind,
                "issuer": COMMUNITY, "issuedAt": "2026-01-03T00:00:00Z", "payload": payload,
            })
            .to_string();
            let _ = sock
                .write_all(
                    format!(
                        "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\n\
                         Content-Length: {}\r\nConnection: close\r\n\r\n{reply}",
                        reply.len()
                    )
                    .as_bytes(),
                )
                .await;
            let _ = sock.shutdown().await;
        }
    });
    Bench {
        client: VtaClient::loopback(Arc::new(Vta(Arc::clone(&world)))),
        world,
        url,
    }
}

impl Bench {
    fn target(&self) -> VoteTarget<'_> {
        VoteTarget {
            vtc_url: &self.url,
            vtc_did: COMMUNITY,
            member: "did:web:me.example",
            context: "c",
        }
    }

    async fn vote(&self, no_delay: bool) -> Result<(), String> {
        let digest = self.world.lock().unwrap().digest();
        cmd_vote_confirming(
            &self.client,
            self.target(),
            "agm",
            &["chair=a".to_string()],
            None,
            false,
            no_delay,
            VoteConfirmation::from_flags(true, Some(&digest)),
        )
        .await
        .map_err(|e| e.to_string())
    }

    async fn verify(&self, no_delay: bool) -> Result<(), String> {
        cmd_verify_pausing(&self.client, self.target(), "agm", no_delay)
            .await
            .map_err(|e| e.to_string())
    }

    fn order(&self) -> Vec<(Instant, String)> {
        self.world.lock().unwrap().order.clone()
    }

    /// Whether anything was asked of the ballot box.
    fn box_asked(&self) -> bool {
        self.order().iter().any(|(_, t)| t.starts_with("voting/"))
    }
}

/// VTI-VOT-011, VTI-VOT-053: a check is of the election the ticket was taken for, whether the
/// community shows the election or the record it keeps of a deleted one.
#[tokio::test]
async fn vti_vot_053_a_check_is_held_to_the_election_voted_in() {
    for deleted in [false, true] {
        let b = start(|w| w.deleted = deleted).await;
        b.verify(true).await.unwrap();
        assert!(b.box_asked());

        let b = start(|w| {
            w.deleted = deleted;
            w.ticketed = Some(HASH.into());
        })
        .await;
        let e = b.verify(true).await.unwrap_err();
        assert!(e.contains("another manifest"), "{e}");
        assert!(!b.box_asked());

        // A VTA that does not say which: the check goes on.
        let b = start(|w| {
            w.deleted = deleted;
            w.ticketed = None;
        })
        .await;
        b.verify(true).await.unwrap();
        assert!(b.box_asked());
    }
    // Another manifest is reported as that, not by the closing time it gives.
    let b = start(|w| {
        w.state = "voting";
        w.closes = "2999-01-01T00:00:00Z";
    })
    .await;
    let e = b.verify(true).await.unwrap_err();
    assert!(e.contains("another manifest"), "{e}");
}

/// VTI-VOT-053: once the closing time is past, a check needs no word from the community that voting
/// has closed.
#[tokio::test]
async fn vti_vot_053_a_check_goes_on_from_the_closing_time() {
    let b = start(|w| w.state = "voting").await;
    b.verify(true).await.unwrap();
    assert!(b.box_asked());

    let b = start(|w| {
        w.state = "voting";
        w.closes = "2999-01-01T00:00:00Z";
        w.ticketed = Some(w.digest());
    })
    .await;
    let e = b.verify(true).await.unwrap_err();
    assert!(e.contains("not closed"), "{e}");
    assert!(!b.box_asked());
}

/// The pause comes between what is asked of the community and the VTA and what is asked of the ballot
/// box, for a cast and for a check.
#[tokio::test]
async fn the_ballot_box_is_asked_nothing_before_the_pause_is_over() {
    for verify in [false, true] {
        let b = start(|_| {}).await;
        if verify {
            b.verify(false).await.unwrap();
        } else {
            b.vote(false).await.unwrap();
        }
        let order = b.order();
        let at = order
            .iter()
            .position(|(_, t)| t.starts_with("voting/"))
            .expect("the ballot box was asked");
        assert!(order[..at].iter().any(|(_, t)| t.starts_with("vtc/")));
        assert!(!order[at..].iter().any(|(_, t)| t.starts_with("vtc/")));
        assert!(order[at].0 - order[at - 1].0 >= TEST_PAUSE);
    }
}

/// Its DID is looked up after the pause. One that does not resolve shows when that is tried.
#[tokio::test]
async fn the_ballot_boxs_did_is_not_looked_up_before_the_pause_is_over() {
    for (verify, last) in [
        (false, "vta/pcs/vote/"),
        (true, "vta/pcs/voter/receipts/list/"),
    ] {
        let b = start(|w| {
            w.ballot_box = "did:key:zNoSuchKey".into();
            w.ticketed = Some(w.digest());
        })
        .await;
        let e = if verify {
            b.verify(false).await
        } else {
            b.vote(false).await
        }
        .unwrap_err();
        let ended = Instant::now();
        assert!(e.contains("resolve the ballot box"), "{e}");
        let order = b.order();
        let (at, task) = order.last().unwrap();
        assert!(task.starts_with(last), "{task}");
        assert!(ended - *at >= TEST_PAUSE);
    }
}

/// Only a receipt the VTA stored and could not check yet is told as a vote that went well. One it
/// refused, or was not asked about, is not; and the cast goes out once in each case.
#[tokio::test]
async fn a_vote_went_well_only_if_the_vta_has_the_receipt() {
    let cases: [(fn() -> VtaError, Option<&str>); 4] = [
        (|| refusal(Some(json!({ "stored": true }))), None),
        (
            || refusal(Some(json!({ "stored": false }))),
            Some("may or may not have been counted"),
        ),
        (|| refusal(None), Some("may or may not have been counted")),
        (
            || VtaError::Validation("no answer".into()),
            Some("could not be asked to keep the receipt"),
        ),
    ];
    for (refuses, said) in cases {
        let b = start(|w| w.refuses = Some(refuses)).await;
        match (b.vote(true).await, said) {
            (Ok(()), None) => {}
            (Err(e), Some(said)) => assert!(e.contains(said), "{e}"),
            (other, said) => panic!("{other:?}, not {said:?}"),
        }
        let casts = |(_, t): &&(Instant, String)| t.starts_with("voting/ballot/cast/");
        assert_eq!(b.order().iter().filter(casts).count(), 1);
    }
}

/// A receipt the VTA could not verify is still looked for on the board, and once the VTA has read
/// the ballot box's document after close it is no longer called a matter of time.
#[tokio::test]
async fn an_unproven_receipt_is_looked_for_on_the_board() {
    for (on_board, counts) in [(true, "1 of those votes"), (false, "1 not.")] {
        for (read, said) in [
            ("2026-01-01T12:00:00Z", "Check again later"),
            ("2026-01-02T00:00:00Z", "Raise it with the community now"),
        ] {
            let b = start(|w| {
                w.unproven_on_board = Some(on_board);
                w.ticket_says = json!({ "votingClosesAt": w.closes, "documentReadAt": read });
            })
            .await;
            let e = b.verify(true).await.unwrap_err();
            assert!(b.box_asked());
            assert!(e.contains(counts) && e.contains(said), "{e}");
        }
    }
}

/// The record of a deleted election is held to the closing time the VTA knows: its last head may be
/// from before a cast, which says nothing against the ballot box.
#[tokio::test]
async fn a_deleted_elections_head_is_held_to_the_closing_time() {
    let check = async |allowed: Value, leaf| {
        let b = start(|w| {
            w.deleted = true;
            w.early_with_leaf = Some(leaf);
            w.ticketed = Some(w.digest());
            w.ticket_says =
                json!({ "votingClosesAt": "2026-01-04T00:00:00Z", "allowEarlyClose": allowed });
        })
        .await;
        (b.verify(true).await, b.box_asked())
    };
    assert_eq!(check(json!(true), 0).await, (Ok(()), true));
    let (said, asked) = check(json!(true), 2).await;
    let e = said.unwrap_err();
    assert!(e.contains("does not show that the ballot box left"), "{e}");
    assert!(!asked);
    let (said, asked) = check(json!(false), 0).await;
    assert_eq!(said.unwrap_err(), NO_CLOSING_HEAD);
    assert!(!asked);
}

/// After an early close the community's last head serves; one from before a cast blames nobody and
/// is not given to the VTA.
#[tokio::test]
async fn an_election_closed_early_can_be_checked() {
    let closed_early = |leaf| {
        start(move |w| {
            w.closes = "2999-01-01T00:00:00Z";
            w.early_with_leaf = Some(leaf);
            w.ticketed = Some(w.digest());
        })
    };
    closed_early(0).await.verify(true).await.unwrap();

    let b = closed_early(2).await;
    let e = b.verify(true).await.unwrap_err();
    assert!(e.contains("closed early") && !e.contains("missing"), "{e}");
    assert!(!b.box_asked());
}
