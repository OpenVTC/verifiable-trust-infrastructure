//! Whole flows of a voter's and a trustee's client, against one loopback server that is the VTA
//! (under `/vta`), the community and the ballot box.

use std::sync::{Arc, Mutex};

use serde_json::{Value, json};
use vta_sdk::{client::VtaClient, error::VtaError};
use vtc_client::election_rules::{entry_leaf, root_of};
use vti_rooms::merkle::to_multibase;

use super::*;
use crate::commands::elections::{
    Presenting, Told, cmd_show, cmd_ticket_confirming, cmd_verify, cmd_vote_confirming, ticket_for,
};
use crate::commands::elections_confirm::{Ask, VoteConfirmation};
use crate::commands::elections_trustee::{
    BallotBox, CommunityDoor, TrusteeTarget, cmd_status, cmd_step, pass,
};

const MEMBER: &str = "did:web:me.example";
const ID: &str = "agm";
/// What a message must never show. Each is long and has a character that no encoded key or
/// identifier has, so that a random DID in the message cannot contain it.
const TAG: &str = "z_tag_of_the_cast";
const COMMITMENT: &str = "z_commitment_to_the_cast";
const OTHER_BALLOT: &str = "another ballot";
const TOKEN: &str = "z_secret_token";
/// A digest that is no election's here.
const NO_DIGEST: &str = "zQmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG";

/// The community's key: it signs the ticket count.
fn community_key() -> &'static (String, String) {
    static KEY: std::sync::OnceLock<(String, String)> = std::sync::OnceLock::new();
    KEY.get_or_init(|| {
        let (did, key, _) = vta_sdk::did_key::generate_did_key().unwrap();
        (did, key)
    })
}

fn community() -> &'static str {
    &community_key().0
}

fn sha(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    to_multibase(&Sha256::digest(bytes).into())
}

// ─── the world ───────────────────────────────────────────────────────────

/// What the community, the ballot box and the VTA do in one test.
struct World {
    /// `None`: registered before 0.5.
    floor: Option<u64>,
    small_group: bool,
    /// The community does not say that a small group vote is not secret.
    secrecy_unsaid: bool,
    secrecy: &'static str,
    visibility: &'static str,
    text: bool,
    state: &'static str,
    closes: &'static str,
    early_close: bool,
    /// The board is deleted: the community keeps a tombstone alone.
    deleted: bool,
    /// The community shows another manifest after the first read.
    changes: bool,
    /// The VTA serves no version made for 0.5 elections.
    old_vta: bool,
    /// The community serves `vtc/elections/show` up to 0.7.
    old_vtc: bool,
    /// The ballot box serves none of 0.5's versions.
    old_box: bool,
    /// The VTA refuses this task (a slug and version) with this code.
    vta_refuses: Option<(&'static str, &'static str)>,
    ticket_held: bool,
    /// Every entry of the board, of which `published` are published.
    board: Vec<Value>,
    published: usize,
    /// When the ballot box signed its head.
    head_at: &'static str,
    /// The date the community writes beside that head, where it is another.
    head_said_at: Option<&'static str>,
    /// The root the ballot box signs in place of the board's own.
    signs_root: Option<String>,
    /// The ballot box cannot prove its board consistent.
    inconsistent: bool,
    /// What the VTA answers `voter/receipt` with, where it is not worked out from the reveal.
    status: Option<&'static str>,
    receipts: Vec<Value>,
    /// How many casts are lost before one is answered.
    lose_casts: usize,
    /// What the ballot box's `ElectionSummary` and trustee status say.
    tickets: Option<u64>,
    /// The signed count its trustee status carries.
    count: Option<Value>,
    ballots: u64,
    phase: &'static str,
    /// The crowd floor the ballot box states, where not the community's.
    box_floor: Option<u64>,
    /// The `revote` rule of the manifest, and of the ballot box's where it is not the same.
    revote: &'static str,
    box_revote: Option<&'static str>,
    /// The ballot box answers a cast with a receipt for another election.
    wrong_receipt: bool,
    url: String,
    ballot_box: String,
    box_key: String,
    /// Every task asked of the VTA, and every document that reached the server.
    asked: Vec<(String, Value)>,
    posted: Vec<Value>,
    /// What the VTA recorded when the ticket was taken; what is shown now, unless set.
    registered: Option<Value>,
    /// The VTA is from before it recorded that.
    keeps_nothing: bool,
    /// The VTA could not verify the receipt, and says whether the cast is on the board.
    unproven: Option<bool>,
    /// The task the ballot box does not serve: whether it hangs up, or else refuses.
    withholds: Option<(&'static str, bool)>,
    /// The ballot box refuses its board under a head of this size.
    unread: Option<usize>,
    /// The ballot box signs and gives a head of this size in place of its newest.
    stale: Option<usize>,
    /// What else the VTA says of the election the ticket was taken for.
    ticket_says: Value,
    /// The ballot box's record is not as it signed it.
    record_forged: bool,
    /// Every request, to the VTA and to the others, as it arrived.
    order: Vec<(std::time::Instant, String)>,
}

impl World {
    fn new(floor: Option<u64>) -> Self {
        World {
            floor,
            small_group: false,
            secrecy_unsaid: false,
            secrecy: "open",
            visibility: "public",
            text: false,
            state: "voting",
            closes: "2026-01-02T00:00:00Z",
            early_close: false,
            deleted: false,
            changes: false,
            old_vta: false,
            old_vtc: false,
            old_box: false,
            vta_refuses: None,
            ticket_held: true,
            board: Vec::new(),
            published: 0,
            head_at: "2026-01-03T00:00:00Z",
            head_said_at: None,
            signs_root: None,
            inconsistent: false,
            status: None,
            receipts: Vec::new(),
            lose_casts: 0,
            tickets: None,
            count: None,
            ballots: 0,
            phase: "enrolling",
            box_floor: None,
            revote: "replace",
            box_revote: None,
            wrong_receipt: false,
            url: String::new(),
            ballot_box: String::new(),
            box_key: String::new(),
            asked: Vec::new(),
            posted: Vec::new(),
            registered: None,
            keeps_nothing: false,
            unproven: None,
            withholds: None,
            unread: None,
            stale: None,
            ticket_says: json!({}),
            record_forged: false,
            order: Vec::new(),
        }
    }

    fn manifest(&self) -> Value {
        let mut m = json!({
            "electionId": ID, "community": community(), "ballotBox": self.ballot_box,
            "title": "AGM", "secrecy": self.secrecy, "revote": self.revote,
            "questions": [{ "key": "chair", "type": "choice", "optional": false,
                "minSelections": 1, "maxSelections": 1,
                "options": [{ "key": "a", "label": "Ann" }, { "key": "b" }] }],
            "roll": { "rule": "members" },
            "board": { "visibility": self.visibility, "auditors": [] },
            "registrationOpensAt": "2026-01-01T00:00:00Z",
            "votingOpensAt": "2026-01-01T00:00:00Z", "votingClosesAt": self.closes,
            "binding": false, "allowEarlyClose": self.early_close, "resultsBeforeClose": false,
            "textReleaseThreshold": 10,
        });
        if self.text {
            m["questions"]
                .as_array_mut()
                .unwrap()
                .push(json!({ "key": "why", "type": "text", "optional": true, "maxLength": 100 }));
        }
        if self.secrecy != "open" {
            m["trustees"] = json!({ "threshold": 2, "dids": [MEMBER, "did:web:other.example"] });
        }
        if self.small_group {
            m["smallGroup"] = json!(true);
        }
        m
    }

    fn digest(&self) -> String {
        self.digest_of(self.manifest())
    }

    /// The digest of `m` under the rules this election runs by.
    fn digest_of(&self, mut m: Value) -> String {
        if self.floor.is_some() {
            let o = m.as_object_mut().unwrap();
            o.remove("title");
            o.insert("titleDigest".into(), json!(sha(b"AGM")));
            let a = m["questions"][0]["options"][0].as_object_mut().unwrap();
            a.remove("label");
            a.insert("labelDigest".into(), json!(sha(b"Ann")));
        }
        // No number or string here needs more than sorted keys to be canonical.
        sha(serde_json::to_string(&sorted(&m)).unwrap().as_bytes())
    }

    fn head(&self, size: usize) -> Value {
        let leaves: Vec<_> = self.board[..size]
            .iter()
            .map(|e| entry_leaf(e).unwrap())
            .collect();
        let root = self
            .signs_root
            .clone()
            .unwrap_or_else(|| to_multibase(&root_of(&leaves)));
        json!({ "electionId": ID, "treeSize": size, "rootHash": root,
                "issuedAt": self.head_at })
    }

    fn head_document(&self, size: usize) -> Value {
        let version = if self.floor.is_some() { "0.2" } else { "0.1" };
        self.signed(json!({ "id": "urn:uuid:h", "issuer": self.ballot_box,
                "type": format!("https://trusttasks.org/spec/voting/board/head/{version}#response"),
                "issuedAt": "2026-01-03T00:00:00Z",
                "payload": { "head": self.head(size) } }))
    }

    /// `doc` signed by the ballot box, from this synchronous server.
    fn signed(&self, doc: Value) -> Value {
        use vta_sdk::trust_task_sign::{HolderKey, sign_in_place_with};
        let key =
            HolderKey::new(format!("{}#key-1", self.ballot_box), self.box_key.clone()).unwrap();
        std::thread::spawn(move || {
            let mut doc = serde_json::from_value(doc).unwrap();
            tokio::runtime::Builder::new_current_thread()
                .build()
                .unwrap()
                .block_on(sign_in_place_with(&mut doc, &key))
                .unwrap();
            serde_json::to_value(doc).unwrap()
        })
        .join()
        .unwrap()
    }

    fn shown(&self) -> Value {
        let mut shown = json!({
            "manifest": self.manifest(), "manifestDigest": self.digest(), "state": self.state,
            "parameters": { "suite": "ps-ddh-bls12381", "votingKey": "zKey" },
            "disclosure": { "ballotBox": self.ballot_box, "ballotBoxOperator": "Ballots Ltd",
                "sameOperator": false, "boardVisibility": self.visibility, "auditors": [],
                "revote": self.revote, "coercionResistance": false }, "ceremony": [{ "step": 1 }],
            "checkpoints": [],
        });
        if self.published > 0 {
            let mut said = self.head(self.published);
            if let Some(at) = self.head_said_at {
                said["issuedAt"] = json!(at);
            }
            shown["checkpoints"] =
                json!([{ "head": said, "document": self.head_document(self.published) }]);
        }
        shown
    }

    /// A receipt for the entry at `leaf`, under the head of `size` entries.
    fn receipt(&self, leaf: usize, size: usize) -> Value {
        let version = if self.floor.is_some() { "0.2" } else { "0.1" };
        json!({
            "id": "urn:uuid:r", "issuer": self.ballot_box,
            "type": format!("https://trusttasks.org/spec/voting/ballot/cast/{version}#response"),
            "payload": {
                "electionId": ID, "outcome": "counted", "leafIndex": leaf,
                "entryHash": to_multibase(&entry_leaf(&self.board[leaf]).unwrap()),
                "head": self.head(size), "receiptToken": TOKEN,
                "entry": self.board[leaf],
            },
        })
    }

    /// What the VTA finds of the cast, whether or not it can verify the receipt.
    fn status_of(&self, p: &Value) -> &'static str {
        let mine = json!({ "tag": TAG, "ballot": "mine" });
        self.status.unwrap_or(match p.get("reveal") {
            _ if self.unproven == Some(false) => "notIncluded",
            Some(r) if r["cast"] == mine => "revealed",
            Some(_) => "revealMismatch",
            None if p.get("checkpoint").is_some() => "included",
            None => "kept",
        })
    }

    fn vta(&mut self, task: &str, p: &Value) -> Result<Value, String> {
        let task = task
            .strip_prefix("https://trusttasks.org/spec/vta/pcs/")
            .unwrap();
        self.asked.push((task.to_string(), p.clone()));
        self.order
            .push((std::time::Instant::now(), task.to_string()));
        const NEWER: [&str; 11] = [
            "voter/read/0.9",
            "voter/register/0.6",
            "vote/0.6",
            "vote-encrypted/0.6",
            "voter/receipt/0.2",
            "trustee/read/0.5",
            "trustee/enrol/0.5",
            "trustee/deal/0.6",
            "trustee/keys/0.6",
            "trustee/justify/0.6",
            "trustee/decrypt/0.3",
        ];
        if self.old_vta && NEWER.contains(&task) {
            return Err("unsupportedVersion".into());
        }
        if let Some((t, code)) = self.vta_refuses
            && t == task
        {
            return Err(code.into());
        }
        let document = |slug: &str| {
            json!({ "id": "urn:uuid:3f2b1c4e-0a1b-4c2d-8e3f-1234567890ab", "issuer": MEMBER, "recipient": community(),
                "issuedAt": "2026-01-01T00:00:00Z",
                "type": format!("https://trusttasks.org/spec/{slug}"), "proof": {},
                "payload": p.get("payload").cloned().unwrap_or_else(|| json!({})) })
        };
        let signed = |slug: &str| json!({ "document": document(slug) });
        Ok(match task {
            "voter/read/0.9" => signed("vtc/elections/show/0.9"),
            "voter/read/0.6" | "voter/read/0.7" if p["read"] == "tombstone" => {
                signed("vtc/elections/tombstones/show/0.1")
            }
            "voter/read/0.6" => signed("vtc/elections/show/0.6"),
            "voter/register/0.5" | "voter/register/0.6" => {
                if self.ticket_held {
                    return Err("vta/pcs/voter/register:ticketHeld".into());
                }
                let digest = self.digest_of(p["manifest"].clone());
                let mut kept = json!({ "manifestDigest": digest });
                if let Some(floor) = p["ext"][ELECTIONS_EXT].get("crowdFloor") {
                    kept["crowdFloor"] = floor.clone();
                }
                self.registered = Some(kept);
                json!({ "electionId": ID, "manifestDigest": digest, "request": {},
                        "ticketDocument": document("vtc/elections/tickets/issue/0.3") })
            }
            "voter/accept/0.1" => {
                self.ticket_held = true;
                json!({ "electionId": ID, "ticketHeld": true })
            }
            "vote/0.4" => {
                json!({ "castDocument": document("voting/ballot/cast/0.1"), "tag": TAG })
            }
            "vote/0.6" => {
                json!({ "castDocument": document("voting/ballot/cast/0.2"), "tag": TAG })
            }
            "vote-encrypted/0.5" | "vote-encrypted/0.6" => {
                json!({ "castDocument": document("voting/ballot/cast-encrypted/0.1"), "tag": TAG })
            }
            "voter/receipts/list/0.1" => {
                if !self.ticket_held {
                    return Err("vta/pcs/voter/receipts/list:notFound".into());
                }
                let mut kept = json!({ "electionId": ID, "ballotBox": self.ballot_box,
                                       "receipts": self.receipts });
                if let Some(registered) = &self.registered {
                    kept["ext"] = json!({ ELECTIONS_EXT: registered });
                } else if !self.keeps_nothing {
                    let mut now = json!({ "manifestDigest": self.digest() });
                    if let Some(floor) = self.floor {
                        now["crowdFloor"] = json!(floor);
                    }
                    kept["ext"] = json!({ ELECTIONS_EXT: now });
                }
                for (member, value) in self.ticket_says.as_object().unwrap() {
                    kept["ext"][ELECTIONS_EXT][member] = value.clone();
                }
                if self.unproven.is_some() {
                    kept["ext"][ELECTIONS_EXT]["unchecked"] = kept["receipts"].take();
                    kept["receipts"] = json!([]);
                }
                kept
            }
            "voter/receipt/0.1" | "voter/receipt/0.2" if self.unproven.is_some() => {
                return Err("vta/pcs/voter/receipt:receiptInvalid".into());
            }
            "voter/receipt/0.1" | "voter/receipt/0.2" => {
                json!({ "electionId": ID, "status": self.status_of(p),
                        "leafIndex": p["receipt"]["payload"]["leafIndex"] })
            }
            "trustee/read/0.5" if p["read"] == "status" => signed("voting/trustees/status/0.2"),
            "trustee/read/0.5" => signed("voting/election/show/0.5"),
            "trustee/read/0.4" if p["read"] == "status" => signed("voting/trustees/status/0.1"),
            "trustee/read/0.4" => signed("voting/election/show/0.4"),
            t if t.starts_with("trustee/keys") => {
                json!({ "complaints": [], "keyHeld": true, "document": document("voting/trustees/confirm/0.1") })
            }
            t if t.starts_with("trustee/enrol") => signed("voting/trustees/enrol/0.1"),
            t if t.starts_with("trustee/") => signed("voting/trustees/step/0.1"),
            other => panic!("the VTA was asked {other}"),
        })
    }

    /// The community's and the ballot box's answer; `None` to hang up.
    fn serve(&mut self, doc: Value) -> Option<(u16, Value)> {
        let task = doc["type"].as_str().unwrap();
        let task = task.strip_prefix("https://trusttasks.org/spec/").unwrap();
        let task = task.strip_suffix("#request").unwrap_or(task).to_string();
        let p = doc["payload"].clone();
        let id = doc["id"].clone();
        self.posted.push(doc);
        self.order.push((std::time::Instant::now(), task.clone()));
        let ok = |p: Value| {
            Some((
                200,
                json!({ "id": "urn:uuid:a", "issuer": self.ballot_box, "payload": p,
                "type": format!("https://trusttasks.org/spec/{task}#response") }),
            ))
        };
        let refuse = |code: &str| {
            Some((
                400,
                json!({ "id": "urn:uuid:a", "payload": { "code": code, "message": "no" },
                "type": "https://trusttasks.org/spec/trust-task-error/0.1" }),
            ))
        };
        const NEWER: [&str; 2] = ["voting/trustees/status/0.2", "voting/election/show/0.5"];
        if self.old_box && NEWER.contains(&task.as_str()) {
            return refuse("unsupportedVersion");
        }
        if let Some((withheld, hangs_up)) = self.withholds
            && task.contains(withheld)
        {
            return if hangs_up {
                None
            } else {
                refuse("unavailable")
            };
        }
        let at = |k: &str| p[k].as_u64().unwrap() as usize;
        match task.as_str() {
            t if self.deleted && t.starts_with("vtc/elections/show") => {
                refuse("vtc/elections/show:electionUnknown")
            }
            "vtc/elections/tombstones/show/0.1" => ok(json!({
                "electionId": ID, "manifestDigest": self.digest(), "ballotBox": self.ballot_box,
                "checkpoints": self.shown()["checkpoints"], "deletedAt": "2026-02-01T00:00:00Z",
            })),
            "vtc/elections/show/0.9" if self.old_vtc => refuse("unsupportedVersion"),
            "vtc/elections/show/0.9" => {
                let mut shown = self.shown();
                if let Some(floor) = self.floor {
                    shown["crowdFloor"] = json!(floor);
                }
                if self.small_group && !self.secrecy_unsaid {
                    shown["disclosure"]["ballotSecrecy"] = json!(false);
                }
                if std::mem::replace(&mut self.changes, false) {
                    // What a later read would be answered with.
                    self.revote = "none";
                }
                ok(shown)
            }
            // Item 12: no election of the newer rules at an older version. A community from
            // before 0.9 knows no such rule.
            "vtc/elections/show/0.6" if self.floor.is_some() && !self.old_vtc => {
                refuse("unsupportedVersion")
            }
            "vtc/elections/show/0.6" => ok(self.shown()),
            "vtc/elections/tickets/issue/0.3" => {
                ok(json!({ "electionId": ID, "label": "voter/agm",
                "preCredential": "zPre" }))
            }
            "voting/ballot/cast/0.1"
            | "voting/ballot/cast/0.2"
            | "voting/ballot/cast-encrypted/0.1" => {
                if self.lose_casts > 0 {
                    self.lose_casts -= 1;
                    return None;
                }
                let kind = if task.contains("encrypted") {
                    "encryptedCast"
                } else {
                    "committedCast"
                };
                let entry = json!({ "kind": kind, "tag": TAG, "commitment": COMMITMENT });
                self.board.push(entry);
                let leaf = self.board.len() - 1;
                let mut receipt = self.receipt(leaf, leaf + 1);
                if self.wrong_receipt {
                    receipt["payload"]["electionId"] = json!("another");
                }
                Some((200, receipt))
            }
            "voting/board/head/0.2" => {
                let size = self.stale.unwrap_or(self.published);
                Some((200, self.head_document(size)))
            }
            "voting/board/consistency/0.2" => {
                assert!(
                    at("secondSize") <= self.published,
                    "an unpublished size was asked for"
                );
                let path = if self.inconsistent {
                    vec![to_multibase(&[7; 32])]
                } else {
                    consistency(&self.board, at("firstSize"), at("secondSize"))
                };
                ok(
                    json!({ "firstSize": p["firstSize"], "secondSize": p["secondSize"], "path": path }),
                )
            }
            "voting/board/inclusion/0.1" => {
                let (leaf, size) = (at("leafIndex"), at("treeSize"));
                let leaves: Vec<_> = self.board[..size]
                    .iter()
                    .map(|e| entry_leaf(e).unwrap())
                    .collect();
                let path: Vec<_> = inclusion_proof(&leaves, leaf)
                    .unwrap()
                    .iter()
                    .map(|s| to_multibase(&s.sibling))
                    .collect();
                ok(json!({ "leafIndex": leaf, "treeSize": size,
                           "entryHash": to_multibase(&leaves[leaf]), "path": path }))
            }
            "voting/board/read/0.3" if self.unread == Some(at("treeSize")) => refuse("unavailable"),
            "voting/board/read/0.3" => {
                // Two at a time, so that a reader has to follow the pages.
                let (from, size) = (at("from"), at("treeSize"));
                let end = size.min(from + 2);
                let entries: Vec<_> = (from..end)
                    .map(|i| json!({ "index": i, "entry": self.board[i] }))
                    .collect();
                ok(json!({ "treeSize": size, "entries": entries }))
            }
            "voting/election/show/0.5" | "voting/election/show/0.4" => {
                let revote = self.revote;
                self.revote = self.box_revote.unwrap_or(revote);
                let (digest, manifest) = (self.digest(), self.manifest());
                self.revote = revote;
                let mut e = json!({ "electionId": ID, "community": community(),
                    "manifestDigest": digest, "state": self.state,
                    "ballotsAdmitted": self.ballots, "head": {} });
                if let Some(f) = self.box_floor.or(self.floor) {
                    e["crowdFloor"] = json!(f);
                }
                if let Some(n) = self.tickets {
                    e["ticketsIssued"] = json!(n);
                }
                let mut record = json!({ "id": "urn:uuid:s", "threadId": id,
                    "issuer": self.ballot_box, "issuedAt": "2026-01-03T00:00:00Z",
                    "type": format!("https://trusttasks.org/spec/{task}#response"),
                    "payload": { "election": e, "manifest": manifest } });
                record = self.signed(record);
                if self.record_forged {
                    record["payload"]["election"]["ballotsAdmitted"] = json!(99);
                }
                Some((200, record))
            }
            "voting/trustees/status/0.2" | "voting/trustees/status/0.1" => {
                let mut s = json!({ "phase": self.phase, "threshold": 1, "transportKeys": [],
                    "dealings": [], "complaints": [], "confirmed": [], "decrypted": [],
                    "targets": [{ "leafIndex": 0, "ciphertext": { "a": "zA", "b": "zB" } }], "steps": [{ "step": 1 }] });
                if self.phase == "decrypting" {
                    s["authorization"] = json!({ "auth": 1 });
                }
                if let Some(count) = &self.count {
                    s["ticketCount"] = count.clone();
                }
                ok(s)
            }
            _ => ok(json!({ "phase": "decrypting" })),
        }
    }
}

fn sorted(v: &Value) -> Value {
    match v {
        Value::Object(o) => {
            let mut keys: Vec<_> = o.keys().collect();
            keys.sort();
            Value::Object(
                keys.into_iter()
                    .map(|k| (k.clone(), sorted(&o[k])))
                    .collect(),
            )
        }
        Value::Array(a) => a.iter().map(sorted).collect(),
        other => other.clone(),
    }
}

/// RFC 9162 §2.1.4.1.
fn consistency(board: &[Value], first: usize, second: usize) -> Vec<String> {
    fn sub(m: usize, d: &[[u8; 32]], b: bool, out: &mut Vec<String>) {
        if m == d.len() {
            if !b {
                out.push(to_multibase(&root_of(d)));
            }
            return;
        }
        let k = 1 << (usize::BITS - 1 - (d.len() - 1).leading_zeros());
        if m <= k {
            sub(m, &d[..k], b, out);
            out.push(to_multibase(&root_of(&d[k..])));
        } else {
            sub(m - k, &d[k..], false, out);
            out.push(to_multibase(&root_of(&d[..k])));
        }
    }
    let leaves: Vec<_> = board.iter().map(|e| entry_leaf(e).unwrap()).collect();
    let mut out = Vec::new();
    sub(first, &leaves[..second], true, &mut out);
    out
}

const COUNT: &str = "https://trusttasks.org/spec/voting/election/ticket-count/0.1#request";

/// A ticket count of `n`, signed by `key`.
async fn count_by(key: &(String, String), n: u64) -> Value {
    let payload = json!({ "community": community(), "electionId": ID, "ticketsIssued": n });
    let mut doc =
        vta_sdk::trust_task_sign::build_unsigned(COUNT, payload, &key.0, "did:web:box.example")
            .unwrap();
    vta_sdk::trust_task_sign::sign_in_place(&mut doc, &key.0, &key.1)
        .await
        .unwrap();
    serde_json::to_value(doc).unwrap()
}

async fn count(n: u64) -> Value {
    count_by(community_key(), n).await
}

struct Bench {
    world: Arc<Mutex<World>>,
    client: VtaClient,
    url: String,
}

/// The VTA's answer document to `doc`.
fn vta_answer(world: &mut World, doc: &Value) -> (u16, Value) {
    let task = doc["type"].as_str().unwrap();
    let task = task.strip_suffix("#request").unwrap_or(task);
    let answer = |kind: String, payload: Value| json!({ "id": "urn:uuid:v", "threadId": doc["id"], "type": kind, "payload": payload });
    let mut known = json!({ "stored": world.unproven.is_some() });
    if world.unproven.is_some()
        && world.vta_refuses.is_none()
        && doc["payload"].get("checkpoint").is_some()
    {
        let status = world.status_of(&doc["payload"]);
        known["onBoard"] = json!(["included", "revealed"].contains(&status));
        known["status"] = json!(status);
    }
    match world.vta(task, &doc["payload"]) {
        Ok(p) => (200, answer(format!("{task}#response"), p)),
        Err(code) => (
            400,
            answer(
                "https://trusttasks.org/spec/trust-task-error/0.1".into(),
                json!({ "code": code, "message": "refused", "details": {
                    "typeUri": task,
                    ELECTIONS_EXT: known,
                } }),
            ),
        ),
    }
}

/// `answer` as the community's own to the request `asked`: only a signed one is believed.
async fn by_community(mut answer: Value, asked: Value) -> Value {
    let (did, key) = community_key();
    answer["issuer"] = json!(did);
    answer["threadId"] = asked;
    let mut doc = serde_json::from_value(answer).unwrap();
    vta_sdk::trust_task_sign::sign_in_place(&mut doc, did, key)
        .await
        .unwrap();
    serde_json::to_value(doc).unwrap()
}

/// Serve `world` on loopback, its ballot box a `did:peer` naming that address.
async fn start(mut world: World) -> Bench {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let service = json!({ "t": "TrustTaskHTTPS", "s": url }).to_string();
    let (box_did, box_key, _) = vta_sdk::did_key::generate_did_key().unwrap();
    world.box_key = box_key;
    world.ballot_box = format!(
        "did:peer:2.V{}.S{}",
        box_did.trim_start_matches("did:key:"),
        base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, service)
    );
    world.url = url.clone();
    if let Some(n) = world.tickets
        && world.count.is_none()
    {
        world.count = Some(count(n).await);
    }
    let world = Arc::new(Mutex::new(world));
    let served = Arc::clone(&world);
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = Vec::new();
            let (to_vta, body) = loop {
                let mut chunk = [0u8; 4096];
                let n = sock.read(&mut chunk).await.unwrap();
                assert!(n > 0, "the request was cut short");
                buf.extend_from_slice(&chunk[..n]);
                let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
                    continue;
                };
                let head = String::from_utf8_lossy(&buf[..end]).to_ascii_lowercase();
                let len: usize = head
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length:"))
                    .and_then(|v| v.trim().parse().ok())
                    .unwrap();
                if buf.len() >= end + 4 + len {
                    break (head.starts_with("post /vta/"), buf[end + 4..].to_vec());
                }
            };
            let doc: Value = serde_json::from_slice(&body).unwrap();
            let answer = if to_vta {
                Some(vta_answer(&mut served.lock().unwrap(), &doc))
            } else {
                let asked = (doc["id"].clone(), doc["type"].clone());
                let answer = served.lock().unwrap().serve(doc);
                match answer {
                    Some((status, answer))
                        if asked.1.as_str().is_some_and(|t| t.contains("/spec/vtc/")) =>
                    {
                        Some((status, by_community(answer, asked.0).await))
                    }
                    other => other,
                }
            };
            if let Some((status, answer)) = answer {
                let answer = answer.to_string();
                let _ = sock
                    .write_all(
                        format!(
                            "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\n\
                             Content-Length: {}\r\nConnection: close\r\n\r\n{answer}",
                            answer.len()
                        )
                        .as_bytes(),
                    )
                    .await;
                let _ = sock.shutdown().await;
            }
        }
    });
    let key = vta_sdk::did_key::generate_did_key().unwrap();
    Bench {
        client: VtaClient::new(&format!("{url}/vta"))
            .with_identity(vta_sdk::client::ClientIdentity {
                client_did: key.0,
                private_key_multibase: key.1,
                vta_did: "did:web:vta.example".into(),
                verification_method: None,
                ml_dsa_65: None,
            })
            .trusting_unsigned_replies(),
        world,
        url,
    }
}

impl Report {
    fn seen(&self) -> Vec<(u64, Found)> {
        self.found.iter().map(|c| (c.leaf, c.found)).collect()
    }
}

impl Bench {
    fn target(&self) -> VoteTarget<'_> {
        VoteTarget {
            vtc_url: &self.url,
            vtc_did: community(),
            member: MEMBER,
            context: "c",
        }
    }

    async fn ticket(&self, by: SmallGroupConfirmation<'_>) -> Result<(), String> {
        cmd_ticket_confirming(&self.client, self.target(), ID, Presenting::default(), by)
            .await
            .map_err(|e| e.to_string())
    }

    async fn vote(&self) -> Result<(), String> {
        self.vote_confirming(named(self)).await
    }

    async fn vote_confirming(&self, confirm: VoteConfirmation<'_>) -> Result<(), String> {
        let answers = ["chair=a".to_string()];
        let by = SmallGroupConfirmation::never();
        cmd_vote_confirming(
            &self.client,
            self.target(),
            ID,
            &answers,
            None,
            false,
            true,
            by,
            confirm,
        )
        .await
        .map_err(|e| e.to_string())
    }

    async fn verify(&self) -> Result<(), String> {
        cmd_verify(&self.client, self.target(), ID, true)
            .await
            .map_err(|e| e.to_string())
    }

    fn fault_of(&self, r: &Report) -> Option<String> {
        let ballot_box = self.world.lock().unwrap().ballot_box.clone();
        let door = Door {
            url: self.url.clone(),
            ballot_box: &ballot_box,
            community: community(),
            election_id: ID,
        };
        r.fault(&door, community())
    }

    /// [`examine`], for what it found.
    async fn found(&self) -> Report {
        let shown = self.world.lock().unwrap().shown();
        self.found_in(&shown).await
    }

    /// [`Self::found`], for what the community shows.
    async fn found_in(&self, shown: &Value) -> Report {
        let (receipts, ballot_box) = {
            let w = self.world.lock().unwrap();
            (w.receipts.clone(), w.ballot_box.clone())
        };
        let rules = {
            let w = self.world.lock().unwrap();
            ElectionRules::V0_5 {
                crowd_floor: w.floor.unwrap(),
                small_group: w.small_group,
            }
        };
        let door = Door {
            url: self.url.clone(),
            ballot_box: &ballot_box,
            community: community(),
            election_id: ID,
        };
        let ticketed = match self.world.lock().unwrap().unproven {
            Some(_) => json!({ "unchecked": receipts }),
            None => Value::Null,
        };
        let shown = Shown {
            answer: shown,
            deleted: false,
            compared: true,
            ticketed: &ticketed,
            rules,
        };
        examine(&self.client, &self.target(), &door, shown, &receipts)
            .await
            .unwrap()
    }

    async fn step(&self, door: Option<CommunityDoor<'_>>) -> Result<(), String> {
        let ballot_box = self.world.lock().unwrap().ballot_box.clone();
        let t = TrusteeTarget {
            community: community(),
            ballot_box: &ballot_box,
            trustee: MEMBER,
            context: "c",
            community_door: door,
        };
        cmd_step(&self.client, t, ID, false)
            .await
            .map_err(|e| e.to_string())
    }

    fn door(&self) -> Option<CommunityDoor<'_>> {
        Some(CommunityDoor {
            vtc_url: &self.url,
            member: MEMBER,
        })
    }

    /// The tasks asked of the VTA so far, in order.
    fn asked(&self) -> Vec<String> {
        let w = self.world.lock().unwrap();
        w.asked.iter().map(|(t, _)| t.clone()).collect()
    }

    /// The payload of the last `task` asked of the VTA.
    fn sent(&self, task: &str) -> Value {
        let w = self.world.lock().unwrap();
        let found = w.asked.iter().rev().find(|(t, _)| t == task);
        found
            .unwrap_or_else(|| panic!("{task} was never asked"))
            .1
            .clone()
    }

    /// Documents of the task `slug` that reached the server.
    fn posted(&self, slug: &str) -> Vec<Value> {
        let w = self.world.lock().unwrap();
        w.posted
            .iter()
            .filter(|d| d["type"].as_str().unwrap().contains(slug))
            .cloned()
            .collect()
    }
}

/// The digest of the election as it now is, named as a script names it.
fn named(b: &Bench) -> VoteConfirmation<'static> {
    let digest = b.world.lock().unwrap().digest();
    VoteConfirmation::new(false, Some(Box::leak(digest.into_boxed_str())), None)
}

const NEW: [&str; 4] = [
    "voter/read/0.9",
    "voter/register/0.6",
    "vote/0.6",
    "voter/receipt/0.2",
];
const OLD: [&str; 4] = [
    "voter/read/0.6",
    "voter/register/0.5",
    "vote/0.4",
    "voter/receipt/0.1",
];

// ─── voting ──────────────────────────────────────────────────────────────

#[tokio::test]
async fn an_open_0_5_election_uses_the_new_versions_alone() {
    let mut w = World::new(Some(10));
    w.ticket_held = false;
    let b = start(w).await;
    b.ticket(SmallGroupConfirmation::never()).await.unwrap();
    let digest = b.world.lock().unwrap().digest();
    let reg = b.sent("voter/register/0.6");
    assert_eq!(reg["manifestDigest"], json!(digest));
    assert!(reg.get("smallGroupConfirmed").is_none());

    b.vote().await.unwrap();
    assert_eq!(
        b.sent("vote/0.6")["ballot"]["manifestDigest"],
        json!(digest)
    );
    let kept = b.sent("voter/receipt/0.2");
    assert_eq!(kept["entry"]["kind"], "committedCast");
    // The cast went from this client to the ballot box, as the VTA signed it.
    assert_eq!(b.posted("ballot/cast/0.2").len(), 1);
    for old in OLD {
        assert!(
            !b.asked().iter().any(|t| t == old),
            "{old}: {:?}",
            b.asked()
        );
    }
}

/// VTI-VOT-011: a vote goes on only in the election that was read, with somebody's yes or its
/// digest; otherwise no ticket is asked for and nothing reaches the ballot box.
#[tokio::test]
async fn vti_vot_011_a_vote_nobody_confirmed_takes_no_ticket_and_sends_nothing() {
    let answering = |typed: &'static str| {
        let ask: Ask<'static> = Box::new(move |_| Ok(typed.to_string()));
        VoteConfirmation::new(false, None, Some(ask))
    };
    for floor in [Some(10), None] {
        let mut w = World::new(floor);
        w.ticket_held = false;
        w.box_revote = Some(w.revote);
        let b = start(w).await;
        let before = named(&b);
        for (by, why) in [
            (answering("no"), "not confirmed"),
            (answering(""), "not confirmed"),
            (VoteConfirmation::new(true, None, None), "--manifest-digest"),
            (
                VoteConfirmation::new(true, Some("zThen"), None),
                "not what you named",
            ),
        ] {
            let e = b.vote_confirming(by).await.unwrap_err();
            assert!(e.contains(why), "{e}");
        }
        assert!(b.posted("tickets/issue").is_empty() && b.posted("voting/").is_empty());
        assert!(!b.asked().iter().any(|t| t.starts_with("voter/register")));
        // Changed since it was read: the digest a script names is no longer its digest.
        let was = b.world.lock().unwrap().revote;
        b.world.lock().unwrap().revote = if was == "replace" {
            "refuse"
        } else {
            "replace"
        };
        let e = b.vote_confirming(before).await.unwrap_err();
        assert!(e.contains("not what you named"), "{e}");
        b.world.lock().unwrap().revote = was;
        b.vote_confirming(answering("yes")).await.unwrap();
    }
}

/// The election is read once: what the voter was shown is what the ticket and the cast are for,
/// whatever the community would answer next.
#[tokio::test]
async fn what_the_voter_was_shown_is_what_is_registered_and_cast() {
    for floor in [Some(10), None] {
        let mut w = World::new(floor);
        w.ticket_held = false;
        w.changes = true;
        w.box_revote = Some(w.revote);
        let b = start(w).await;
        let shown = b.world.lock().unwrap().manifest();
        let answers = ["chair=a".to_string()];
        let by = SmallGroupConfirmation::never();
        cmd_vote_confirming(
            &b.client,
            b.target(),
            ID,
            &answers,
            None,
            true,
            true,
            by,
            named(&b),
        )
        .await
        .unwrap();
        assert_eq!(b.posted("vtc/elections/show").len(), 1);
        let (register, vote) = match floor {
            Some(_) => ("voter/register/0.6", "vote/0.6"),
            None => ("voter/register/0.5", "vote/0.4"),
        };
        for task in [register, vote] {
            assert_eq!(b.sent(task)["manifest"], shown, "{task}");
        }
    }
}

/// A vote is cast in, and checked against, the election its ticket was taken for: its digest and
/// its floor are kept by the VTA, and another of either is refused.
#[tokio::test]
async fn vti_vot_011_a_vote_is_held_to_the_election_its_ticket_was_taken_for() {
    let mut w = World::new(Some(10));
    w.ticket_held = false;
    let b = start(w).await;
    b.vote().await.unwrap();
    assert_eq!(
        b.sent("voter/register/0.6")["ext"],
        json!({ ELECTIONS_EXT: { "crowdFloor": 10 } })
    );

    for what in ["another manifest", "another crowd floor"] {
        let b = closed(Some(10), None).await;
        {
            let mut w = b.world.lock().unwrap();
            w.registered = Some(match what {
                "another manifest" => json!({ "manifestDigest": "zOther", "crowdFloor": 10 }),
                _ => json!({ "manifestDigest": w.digest(), "crowdFloor": 25 }),
            });
        }
        let shown = cmd_show(&b.client, b.target(), ID).await;
        let shown = shown.map_err(|e| e.to_string());
        for e in [b.verify().await, b.vote().await, shown] {
            let e = e.unwrap_err();
            assert!(e.contains(what), "{e}");
        }
        assert!(b.posted("voting/ballot/cast").is_empty());
    }
    // The record of a deleted election is of the one voted in, or the ballot box is asked nothing.
    for (ticketed, same) in [(None, true), (Some(NO_DIGEST), false)] {
        let b = closed(Some(10), None).await;
        {
            let mut w = b.world.lock().unwrap();
            w.deleted = true;
            w.registered = ticketed.map(|d| json!({ "manifestDigest": d, "crowdFloor": 10 }));
        }
        let told = b.verify().await;
        assert_eq!(told.is_ok(), same, "{told:?}");
        assert_eq!(!b.posted("voting/").is_empty(), same);
        if let Err(e) = told {
            assert!(e.contains("another manifest"), "{e}");
        }
    }
    // An earlier election is one still, whatever is shown now.
    let kept = json!({ "ext": { ELECTIONS_EXT: { "manifestDigest": "zD", "crowdFloor": 10 } } });
    let shown = json!({ "manifest": {}, "manifestDigest": "zD" });
    assert!(same_as_ticketed(&kept, &shown, ElectionRules::Earlier).is_err());
}

/// For a cast and for a check, the ballot box is asked after a pause that follows the community's last
/// read; its own record is read first, and the cast is the last thing posted.
#[tokio::test]
async fn vti_vot_054_the_ballot_box_is_asked_nothing_before_the_pause_is_over() {
    let of = |b: &Bench| {
        let w = b.world.lock().unwrap();
        w.order.clone()
    };
    let paused = |order: &[(std::time::Instant, String)], first: &str| {
        let at = order.iter().position(|(_, t)| t.starts_with("voting/"));
        let at = at.expect("the ballot box was asked");
        assert_eq!(order[at].1, first);
        assert!(order[..at].iter().any(|(_, t)| t.starts_with("vtc/")));
        assert!(!order[at..].iter().any(|(_, t)| t.starts_with("vtc/")));
        assert!(order[at].0 - order[at - 1].0 >= std::time::Duration::from_millis(390));
    };
    let b = start(World::new(Some(10))).await;
    let answers = ["chair=a".to_string()];
    let by = SmallGroupConfirmation::never();
    cmd_vote_confirming(
        &b.client,
        b.target(),
        ID,
        &answers,
        None,
        false,
        false,
        by,
        named(&b),
    )
    .await
    .unwrap();
    let order = of(&b);
    paused(&order, "voting/election/show/0.5");
    let names: Vec<&str> = order.iter().map(|(_, t)| t.as_str()).collect();
    assert_eq!(
        names,
        [
            "voter/read/0.9",
            "vtc/elections/show/0.9",
            "voter/receipts/list/0.1",
            "voter/register/0.6",
            "voter/receipts/list/0.1",
            "vote/0.6",
            "voting/election/show/0.5",
            "voting/ballot/cast/0.2",
            "voter/receipt/0.2",
        ]
    );

    let mine = json!({ "tag": TAG, "ballot": "mine" });
    let mut earlier = World::new(None);
    earlier.state = "closed";
    earlier.board = vec![json!({ "kind": "cast" }), json!({ "kind": "closed" })];
    earlier.published = 2;
    let earlier = start(earlier).await;
    {
        let mut w = earlier.world.lock().unwrap();
        w.receipts = vec![w.receipt(0, 1)];
    }
    for (b, first) in [
        (
            closed(Some(10), Some(mine)).await,
            "voting/election/show/0.5",
        ),
        (earlier, "voting/board/inclusion/0.1"),
    ] {
        b.world.lock().unwrap().order.clear();
        cmd_verify(&b.client, b.target(), ID, false).await.unwrap();
        paused(&of(&b), first);
    }
}

/// The ballot box's DID is looked up after the pause too: its host sees that request. A DID that does
/// not resolve shows when that is tried.
#[tokio::test]
async fn vti_vot_054_the_ballot_boxs_did_is_not_looked_up_before_the_pause_is_over() {
    for (verify, last) in [(false, "vote/0.6"), (true, "voter/receipts/list/0.1")] {
        let b = if verify {
            closed(Some(10), None).await
        } else {
            start(World::new(Some(10))).await
        };
        b.world.lock().unwrap().ballot_box = "did:key:zNoSuchKey".into();
        let e = if verify {
            cmd_verify(&b.client, b.target(), ID, false).await
        } else {
            let by = SmallGroupConfirmation::never();
            let answers = ["chair=a".to_string()];
            let sure = named(&b);
            cmd_vote_confirming(
                &b.client,
                b.target(),
                ID,
                &answers,
                None,
                false,
                false,
                by,
                sure,
            )
            .await
        };
        let ended = std::time::Instant::now();
        let e = e.unwrap_err().to_string();
        assert!(e.contains("resolve the ballot box"), "{e}");
        let order = b.world.lock().unwrap().order.clone();
        let (at, task) = order.last().unwrap();
        assert_eq!(task, last);
        assert!(ended - *at >= std::time::Duration::from_millis(390));
    }
}

/// VTI-VOT-066: a vote goes out, and is checked, only where the ballot box's own signed record of
/// the election is what the community says.
#[tokio::test]
async fn vti_vot_066_a_vote_is_held_to_the_ballot_boxs_own_record() {
    type Change = fn(&mut World);
    let cases: [(Change, &str); 3] = [
        (|w| w.box_floor = Some(25), "its crowd floor"),
        (|w| w.box_revote = Some("refuse"), "what this election is"),
        (|w| w.record_forged = true, "signature"),
    ];
    for (change, why) in cases {
        let b = start(World::new(Some(10))).await;
        change(&mut b.world.lock().unwrap());
        let e = b.vote().await.unwrap_err();
        assert!(e.contains("was not sent") && e.contains(why), "{e}");
        assert!(b.posted("voting/ballot/cast").is_empty());
        let b = closed(Some(10), Some(json!({ "tag": TAG, "ballot": "mine" }))).await;
        change(&mut b.world.lock().unwrap());
        assert!(b.verify().await.unwrap_err().contains(why));
        // What the board shows is still told; nothing asked for it names this voter's entry.
        assert!(b.posted("board/inclusion").is_empty() && b.posted("consistency").is_empty());
    }
    // A private board is closed to a voter: nothing is asked of it.
    let mut w = World::new(Some(10));
    w.visibility = "private";
    w.box_floor = Some(25);
    let b = start(w).await;
    b.vote().await.unwrap();
    assert!(b.posted("voting/election/show").is_empty());
}

/// A VTA that did not keep what was shown cannot say that nothing changed, and nor does the check.
#[tokio::test]
async fn a_check_with_nothing_to_compare_says_so() {
    let kept = json!({ "receipts": [] });
    let shown = json!({ "manifest": {}, "manifestDigest": "zD" });
    let rules = ElectionRules::V0_5 {
        crowd_floor: 10,
        small_group: false,
    };
    assert_eq!(same_as_ticketed(&kept, &shown, rules), Ok(false));
    let kept = json!({ "ext": { ELECTIONS_EXT: { "manifestDigest": "zD" } } });
    assert_eq!(same_as_ticketed(&kept, &shown, rules), Ok(false));
    // A tombstone's digest is compared; it has no manifest and no floor to compare.
    let tomb = json!({ "manifestDigest": "zOther" });
    assert!(same_as_ticketed(&kept, &tomb, ElectionRules::Earlier).is_err());

    let mine = json!({ "tag": TAG, "ballot": "mine" });
    let b = closed(Some(10), Some(mine)).await;
    b.world.lock().unwrap().keeps_nothing = true;
    b.verify().await.unwrap();
    let mut r = b.found().await;
    r.compared = false;
    assert!(r.lines(false).join("\n").contains("NOT CHECKED"));
    assert_eq!(r.json(ID, false)["notChecked"], json!(["electionAsShown"]));
}

#[tokio::test]
async fn an_encrypted_0_5_election_is_cast_at_0_6() {
    let mut w = World::new(Some(10));
    w.secrecy = "sealed";
    let b = start(w).await;
    b.vote().await.unwrap();
    assert_eq!(
        b.sent("vote-encrypted/0.6")["ceremony"],
        json!([{ "step": 1 }])
    );
    assert!(!b.asked().iter().any(|t| t == "vote-encrypted/0.5"));
}

/// An earlier election is handled with the versions used before, whichever of the VTA and the
/// community has been updated.
#[tokio::test]
async fn an_earlier_election_uses_the_earlier_versions_with_any_vta_and_vtc() {
    for (old_vta, old_vtc) in [(false, false), (true, false), (false, true), (true, true)] {
        let mut w = World::new(None);
        (w.old_vta, w.old_vtc) = (old_vta, old_vtc);
        w.ticket_held = false;
        let b = start(w).await;
        b.ticket(SmallGroupConfirmation::never()).await.unwrap();
        assert!(b.sent("voter/register/0.5").get("manifestDigest").is_none());
        b.vote().await.unwrap();
        assert_eq!(b.posted("ballot/cast/0.1").len(), 1);
        assert!(b.sent("voter/receipt/0.1").get("entry").is_none());
        for new in &NEW[1..] {
            assert!(!b.asked().iter().any(|t| t == new), "{new}");
        }
    }
}

/// Only a read refused `unsupportedVersion` is read again.
#[tokio::test]
async fn another_refusal_of_the_read_is_not_asked_again() {
    let mut w = World::new(Some(10));
    w.vta_refuses = Some(("voter/read/0.9", "permissionDenied"));
    let b = start(w).await;
    b.vote().await.unwrap_err();
    assert_eq!(b.asked(), ["voter/read/0.9"]);
}

/// A 0.5 election that reaches the client through an older read is refused, not run under the
/// earlier rules.
#[tokio::test]
async fn a_0_5_election_shown_at_an_older_version_is_refused() {
    for (old_vta, old_vtc) in [(true, false), (false, true)] {
        let mut w = World::new(Some(10));
        (w.old_vta, w.old_vtc) = (old_vta, old_vtc);
        w.ticket_held = false;
        let b = start(w).await;
        let text = b.ticket(SmallGroupConfirmation::never()).await.unwrap_err();
        let says = if old_vta {
            "Update your VTA"
        } else {
            "crowd floor"
        };
        assert!(text.contains(says), "{text}");
        assert!(!b.asked().iter().any(|t| t.contains("register")));
    }
}

/// Every refusal of a 0.5 task is reported, a version not served included, and nothing is asked
/// again at an older version.
#[tokio::test]
async fn a_refused_0_5_task_is_never_sent_at_an_older_version() {
    for (task, code) in [
        ("voter/register/0.6", "unsupportedVersion"),
        (
            "voter/register/0.6",
            "vta/pcs/voter/register:manifestMismatch",
        ),
        ("vote/0.6", "unsupportedVersion"),
        ("vote/0.6", "vta/pcs/vote:notOpen"),
        ("voter/receipt/0.2", "unsupportedVersion"),
        ("voter/receipt/0.2", "vta/pcs/voter/receipt:receiptInvalid"),
    ] {
        let mut w = World::new(Some(10));
        w.vta_refuses = Some((task, code));
        let b = start(w).await;
        let text = b.vote().await.unwrap_err();
        if code == "unsupportedVersion" && !task.contains("receipt") {
            assert!(text.contains("update your VTA"), "{text}");
        }
        for old in OLD {
            assert!(!b.asked().iter().any(|t| t == old), "{task} {code}: {old}");
        }
        for secret in [TOKEN, TAG, COMMITMENT] {
            assert!(!text.contains(secret), "{secret} is in: {text}");
        }
    }
}

/// A receipt that cannot be relied on is never told as a counted vote.
#[tokio::test]
async fn a_receipt_for_another_election_is_reported() {
    let mut w = World::new(Some(10));
    w.wrong_receipt = true;
    let b = start(w).await;
    let text = b.vote().await.unwrap_err();
    assert!(text.contains("it is for another election"), "{text}");
    assert!(text.contains("tell the community"), "{text}");
    assert!(text.contains("do not vote again"), "{text}");
}

/// Only a receipt the VTA has checked is told as a vote the ballot box took. One it stored unchecked
/// is an answer without proof; one it did not keep is given to the voter, who is not told to vote
/// again.
#[test]
fn what_is_said_of_a_vote_is_what_the_vta_knows_of_its_receipt() {
    let mut w = World::new(Some(10));
    w.ballot_box = "did:web:box.example".into();
    w.board = vec![json!({ "kind": "committedCast", "tag": TAG })];
    let receipt = w.receipt(0, 1);
    let told = |kept| Told::of(&receipt, "did:web:box.example", &w.manifest(), kept);
    let refused = |details| {
        Err(VtaError::Rejected {
            code: "vta/pcs/voter/receipt:receiptInvalid".into(),
            message: "the VTA's words".into(),
            details,
        })
    };
    let stored = |s: bool| refused(Some(json!({ ELECTIONS_EXT: { "stored": s } })));

    let t = told(Ok(json!({ "status": "kept" })));
    let said = t.lines.join("\n");
    assert!(t.failed.is_none() && said.contains("voted"), "{said}");
    assert_eq!(t.json["voted"], true);
    assert_eq!(t.json["kept"]["status"], "kept");

    let t = told(stored(true));
    let said = t.lines.join("\n");
    assert!(t.failed.is_none());
    for part in [
        "was sent",
        "The ballot box answered: counted (board entry 0)",
        "has not checked its receipt: the VTA's words",
    ] {
        assert!(said.contains(part), "{part} is not in: {said}");
    }
    for promise in ["voted", "has your vote"] {
        assert!(!said.contains(promise), "{said}");
    }
    assert_eq!(t.json["receiptNotChecked"], "the VTA's words");
    for secret in [TAG, TOKEN] {
        assert!(!said.contains(secret) && !t.json.to_string().contains(secret));
    }

    for (kept, member, says) in [
        (stored(false), "receiptRefused", "may or may not have been"),
        (refused(None), "receiptRefused", "may or may not have been"),
        (
            Err(VtaError::Validation("no answer".into())),
            "receiptNotKept",
            "could not be asked to keep the receipt",
        ),
    ] {
        let t = told(kept);
        let e = t.failed.unwrap();
        assert!(e.contains(says) && e.contains("Do not vote again"), "{e}");
        assert!(!e.contains(TAG) && !e.contains(TOKEN), "{e}");
        assert!(t.json[member].is_string() && t.json.get("voted").is_none());
        assert_eq!(t.json["receipt"], receipt);
        assert!(t.lines[0].contains("Save it"), "{:?}", t.lines);
        let printed: Value = serde_json::from_str(&t.lines[1]).unwrap();
        assert_eq!(printed, receipt);
        assert_eq!(t.lines.len(), 2);
    }
}

/// The same through the command: the cast goes out once, whatever becomes of its receipt.
#[tokio::test]
async fn a_vote_went_well_only_if_the_vta_has_the_receipt() {
    for (unproven, refuses, well) in [
        (None, None, true),
        (Some(true), None, true),
        (None, Some("vta/pcs/voter/receipt:receiptInvalid"), false),
        (None, Some("permissionDenied"), false),
    ] {
        let mut w = World::new(Some(10));
        w.unproven = unproven;
        w.vta_refuses = refuses.map(|code| ("voter/receipt/0.2", code));
        let b = start(w).await;
        let told = b.vote().await;
        assert_eq!(told.is_ok(), well, "{told:?}");
        if let Err(e) = told {
            assert!(e.contains("Do not vote again"), "{e}");
        }
        assert_eq!(b.posted("voting/ballot/cast").len(), 1);
    }
}

/// A lost answer is recovered with the same document; the VTA is not asked for another cast.
#[tokio::test(start_paused = false)]
async fn a_lost_answer_resends_the_cast_the_vta_built_once() {
    let mut w = World::new(Some(10));
    w.lose_casts = 1;
    let b = start(w).await;
    b.vote().await.unwrap();
    let sent = b.posted("ballot/cast/0.2");
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[0], sent[1]);
    assert_eq!(b.asked().iter().filter(|t| *t == "vote/0.6").count(), 1);
}

#[test]
fn a_receipt_that_does_not_cover_the_cast_is_a_fault() {
    let mut w = World::new(Some(10));
    w.ballot_box = "did:web:box.example".into();
    w.board = vec![json!({ "kind": "committedCast", "tag": TAG })];
    let good = w.receipt(0, 1);
    let fault = |r: &Value| receipt_fault(r, "did:web:box.example", ID, true);
    assert_eq!(fault(&good), None);
    for (at, to) in [
        ("/issuer", json!("did:web:other.example")),
        ("/payload/electionId", json!("other")),
        ("/payload/head/electionId", json!("other")),
        ("/payload/leafIndex", json!(1)),
        ("/payload/entry", json!(null)),
    ] {
        let mut bad = good.clone();
        *bad.pointer_mut(at).unwrap() = to;
        assert!(fault(&bad).is_some(), "{at}");
    }
}

// ─── the small group vote ────────────────────────────────────────────────

fn small() -> World {
    let mut w = World::new(Some(2));
    w.small_group = true;
    w.ticket_held = false;
    w
}

#[tokio::test]
async fn vti_vot_067_a_small_group_vote_is_confirmed_for_that_election_alone() {
    for by in [
        SmallGroupConfirmation {
            flag: Some(ID),
            ask: None,
        },
        SmallGroupConfirmation::answering("agm\n"),
    ] {
        let b = start(small()).await;
        b.ticket(by).await.unwrap();
        assert_eq!(b.sent("voter/register/0.6")["smallGroupConfirmed"], true);
        // Confirmed when the ticket was taken: voting with it asks nothing more.
        b.vote().await.unwrap();
    }
}

#[tokio::test]
async fn vti_vot_067_unconfirmed_nothing_is_asked_for() {
    for by in [
        SmallGroupConfirmation::never(),
        SmallGroupConfirmation {
            flag: Some("another"),
            ask: None,
        },
        SmallGroupConfirmation::answering("y"),
        SmallGroupConfirmation::answering("yes"),
        SmallGroupConfirmation::answering(""),
    ] {
        let b = start(small()).await;
        let text = b.ticket(by).await.unwrap_err();
        assert!(text.contains("no ticket was taken"), "{text}");
        assert!(!b.asked().iter().any(|t| t.contains("register")));
    }
    // With no terminal, the way to confirm it is named.
    let b = start(small()).await;
    let text = b.ticket(SmallGroupConfirmation::never()).await.unwrap_err();
    assert!(text.contains("--confirm-small-group-vote agm"), "{text}");
    // Several tickets in one run never include one.
    assert!(ticket_for(&b.client, &b.target(), ID).await.is_err());
    assert!(!b.asked().iter().any(|t| t.contains("register")));
}

/// `vtc/elections/show/0.9`: an answer that does not say a small group vote is not secret is
/// malformed, and no ticket is requested on it, confirmed or not.
#[tokio::test]
async fn vti_vot_067_a_small_group_vote_the_community_does_not_say_is_not_secret_is_refused() {
    let mut w = small();
    w.secrecy_unsaid = true;
    let b = start(w).await;
    let text = b
        .ticket(SmallGroupConfirmation::answering(ID))
        .await
        .unwrap_err();
    assert!(text.contains("cannot be right"), "{text}");
    assert_eq!(b.asked(), ["voter/read/0.9"]);
}

#[test]
fn vti_vot_067_the_warning_is_blunt_and_never_calls_the_vote_secret() {
    let mut w = small();
    let plain = small_group_warning(&w.manifest()).join("\n");
    assert!(plain.contains("THIS VOTE IS NOT SECRET"), "{plain}");
    assert!(
        plain.contains("others may work out how each voted"),
        "{plain}"
    );
    assert!(plain.contains("only two people vote"), "{plain}");
    assert!(!plain.contains("written answer"), "{plain}");
    w.text = true;
    let text = small_group_warning(&w.manifest()).join("\n");
    assert!(text.contains("may show who wrote it"), "{text}");
    for word in ["private", "anonymous", "confidential"] {
        assert!(!text.to_lowercase().contains(word), "{text}");
    }
    assert_eq!(text.to_lowercase().matches("secret").count(), 1);
}

// ─── what is disclosed ───────────────────────────────────────────────────

#[test]
fn vti_vot_090_the_floor_the_threshold_and_the_hourly_board_are_told_before_a_ticket() {
    let mut w = World::new(Some(12));
    let rules = |f, small_group| ElectionRules::V0_5 {
        crowd_floor: f,
        small_group,
    };
    let told = disclosure_lines(&w.manifest(), rules(12, false)).join("\n");
    assert!(told.contains("at least 12 tickets"), "{told}");
    assert!(told.contains("ever disclosed"), "{told}");
    assert!(told.contains("once an hour"), "{told}");
    assert!(!told.contains("written"), "{told}");
    w.text = true;
    let told = disclosure_lines(&w.manifest(), rules(12, false)).join("\n");
    assert!(
        told.contains("unless at least 10 ballots are cast"),
        "{told}"
    );
    let told = disclosure_lines(&w.manifest(), rules(2, true));
    assert!(told[0].contains("at least 2 tickets"), "{told:?}");
    assert!(disclosure_lines(&w.manifest(), ElectionRules::Earlier).is_empty());
}

#[test]
fn vti_vot_066_a_withheld_result_says_why_and_whether_it_is_for_good() {
    let mut w = World::new(Some(10));
    w.text = true;
    let m = w.manifest();
    let of = |issued, ballots| Outcome::of(&m, 10, issued, ballots);
    assert_eq!(of(Some(10), 10), Outcome::Disclosed);
    assert_eq!(of(None, 50), Outcome::AwaitingCount);
    let floor = of(Some(9), 9);
    assert!(floor.withheld_for_good());
    let why = floor.why().unwrap();
    assert!(
        why.starts_with("WITHHELD FOR GOOD: 9 tickets were issued"),
        "{why}"
    );
    let text = of(Some(10), 9);
    assert!(text.withheld_for_good());
    assert!(
        text.why()
            .unwrap()
            .contains("9 ballots were cast, fewer than the 10")
    );
    assert!(!of(None, 0).withheld_for_good());
    assert!(of(None, 0).why().unwrap().starts_with("NO RESULT YET"));
    // Without a text question the threshold is nobody's.
    w.text = false;
    assert_eq!(
        Outcome::of(&w.manifest(), 10, Some(10), 1),
        Outcome::Disclosed
    );
}

// ─── checking a vote ─────────────────────────────────────────────────────

fn committed(tag: &str) -> Value {
    json!({ "kind": "committedCast", "tag": tag, "commitment": COMMITMENT })
}

fn revealed(leaf: u64, cast: Value) -> Value {
    json!({ "kind": "revealedCast", "leafIndex": leaf, "cast": cast, "nonce": "zN" })
}

fn my_cast() -> Value {
    json!({ "tag": TAG, "ballot": "mine" })
}

/// A closed election whose board revealed `mine` for this voter's cast at entry 1.
async fn closed(tickets: Option<u64>, reveal: Option<Value>) -> Bench {
    let mut w = World::new(Some(10));
    w.state = "tallied";
    w.board = vec![
        json!({ "kind": "opened", "occurredAt": "2026-01-01T00:00:00Z" }),
        committed(TAG),
        committed("zOther"),
        json!({ "kind": "closed", "occurredAt": "2026-01-02T00:00:00Z" }),
    ];
    if let Some(n) = tickets {
        w.board
            .push(json!({ "kind": "ticketCount", "request": count(n).await }));
    }
    if let Some(cast) = reveal {
        w.board.push(revealed(1, cast));
        w.board.push(revealed(2, json!({ "tag": "zOther" })));
    }
    w.published = w.board.len();
    let b = start(w).await;
    let mut w = b.world.lock().unwrap();
    w.receipts = vec![w.receipt(1, 2)];
    drop(w);
    b
}

#[tokio::test]
async fn vti_vot_061_a_reveal_is_checked_against_the_cast() {
    let b = closed(Some(10), Some(my_cast())).await;
    let r = b.found().await;
    assert_eq!(r.seen(), [(1, Found::Revealed)]);
    assert_eq!(r.outcome, Some(Outcome::Disclosed));
    b.verify().await.unwrap();
    let asked = b.sent("voter/receipt/0.2");
    assert_eq!(asked["reveal"]["leafIndex"], 1);
    assert_eq!(asked["revealInclusion"]["leafIndex"], 5);
    assert_eq!(asked["revealInclusion"]["treeSize"], 7);
    assert_eq!(asked["entry"], committed(TAG));
    // The reveal's path is this board's: the ballot box was asked about the cast's leaf alone.
    let path: Vec<[u8; 32]> = asked["revealInclusion"]["path"]
        .as_array()
        .unwrap()
        .iter()
        .map(|h| from_multibase(h.as_str().unwrap()).unwrap())
        .collect();
    assert_eq!(path.len(), 3);
    for i in b.posted("board/inclusion") {
        assert_eq!(i["payload"]["leafIndex"], 1);
        assert!(i.get("issuer").is_none());
    }
}

#[tokio::test]
async fn vti_vot_053_a_different_reveal_fails_plainly() {
    let b = closed(
        Some(10),
        Some(json!({ "tag": TAG, "ballot": OTHER_BALLOT })),
    )
    .await;
    let r = b.found().await;
    assert_eq!(r.seen(), [(1, Found::RevealMismatch)]);
    let told = r.lines(false).join("\n");
    assert!(told.contains("REVEAL MISMATCH"), "{told}");
    assert!(told.contains("NOT COUNTED AS YOU CAST IT"), "{told}");
    let text = b.verify().await.unwrap_err();
    assert!(text.contains("did not keep its word"), "{text}");
    for secret in [TOKEN, TAG, OTHER_BALLOT] {
        assert!(!text.contains(secret), "{secret} is in: {text}");
        assert!(!told.contains(secret), "{secret} is in: {told}");
    }
}

#[tokio::test]
async fn vti_vot_053_a_cast_missing_from_the_board_is_asked_twice_and_fails() {
    let b = closed(Some(10), Some(my_cast())).await;
    b.world.lock().unwrap().status = Some("notIncluded");
    let r = b.found().await;
    assert_eq!(r.seen(), [(1, Found::NotIncluded)]);
    assert!(r.lines(false)[0].contains("NOT INCLUDED"));
    let asked = b.asked();
    let asked = asked.iter().filter(|t| *t == "voter/receipt/0.2");
    assert_eq!(asked.count(), 2);
    b.verify().await.unwrap_err();
}

/// The board says every cast may be revealed, and this voter's was not.
#[tokio::test]
async fn a_cast_left_unrevealed_fails() {
    let b = closed(Some(10), None).await;
    assert_eq!(b.found().await.seen(), [(1, Found::NotRevealed)]);
    b.verify().await.unwrap_err();
}

/// Held back by the rules is not a fault of the ballot box: the cast is on the board, and the
/// command succeeds and says why there is no result.
#[tokio::test]
async fn vti_vot_066_a_withheld_election_is_no_fault() {
    for (tickets, outcome) in [
        (None, Outcome::AwaitingCount),
        (
            Some(9),
            Outcome::BelowCrowdFloor {
                issued: 9,
                floor: 10,
            },
        ),
    ] {
        let b = closed(tickets, None).await;
        let r = b.found().await;
        assert_eq!(r.seen(), [(1, Found::Included)]);
        assert_eq!(r.outcome, Some(outcome));
        let told = r.lines(false).join("\n");
        assert!(told.contains(&outcome.why().unwrap()));
        // The VTA says no more of a commitment than that the voter voted.
        let says = if outcome.withheld_for_good() {
            "nobody can check"
        } else {
            "not yet what"
        };
        assert!(told.contains(says), "{told}");
        b.verify().await.unwrap();
    }
}

/// The ballot box may not decide on its own that an election is withheld, for a voter or a
/// trustee.
#[tokio::test]
async fn vti_vot_066_a_count_the_community_did_not_sign_is_refused() {
    let (did, key, _) = vta_sdk::did_key::generate_did_key().unwrap();
    let forged = count_by(&(did.clone(), key.clone()), 3).await;
    let mut posing: trust_tasks_rs::TrustTask<Value> =
        serde_json::from_value(count(3).await).unwrap();
    posing.proof = None;
    vta_sdk::trust_task_sign::sign_in_place(&mut posing, &did, &key)
        .await
        .unwrap();
    let posing = serde_json::to_value(posing).unwrap();
    assert_eq!(posing["issuer"], community());
    let mut relabelled = count(10).await;
    relabelled["payload"]["ticketsIssued"] = json!(3);
    for bad in [forged, posing, relabelled] {
        let b = closed(Some(10), None).await;
        {
            let mut w = b.world.lock().unwrap();
            let at = w.board.len() - 1;
            w.board[at] = json!({ "kind": "ticketCount", "request": bad });
        }
        let text = b.verify().await.unwrap_err();
        assert!(text.contains("ticket count"), "{text}");

        let mut w = sealed("decrypting");
        w.state = "closed";
        w.tickets = Some(3);
        w.count = Some(bad);
        let b = start(w).await;
        let text = b.step(None).await.unwrap_err();
        assert!(text.contains("ticket count"), "{text}");
    }
}

/// A page of entries is evidence only under the head that was signed.
#[tokio::test]
async fn entries_that_are_not_the_signed_boards_are_refused() {
    let b = closed(Some(10), Some(my_cast())).await;
    {
        let mut w = b.world.lock().unwrap();
        // The ballot box signs one board and hands out another.
        let signed = w.head(w.published)["rootHash"]
            .as_str()
            .unwrap()
            .to_string();
        let last = w.board.len() - 1;
        w.board[last] = revealed(2, json!({ "tag": "zForged" }));
        w.receipts[0]["payload"]["head"] = w.head(w.published);
        w.signs_root = Some(signed.clone());
        w.receipts[0]["payload"]["head"]["rootHash"] = json!(signed);
    }
    let text = b.verify().await.unwrap_err();
    assert!(text.contains("BOARD MISMATCH"), "{text}");
}

/// VTI-VOT-054: a receipt's head is a commitment until the board it is of is published, and is
/// then held against the published one.
#[tokio::test]
async fn vti_vot_054_an_unpublished_receipt_is_checked_once_its_batch_is_out() {
    let mut w = World::new(Some(10));
    w.closes = "2999-01-02T00:00:00Z";
    w.board = vec![
        json!({ "kind": "opened" }),
        committed("zA"),
        committed(TAG),
        committed("zB"),
        committed("zD"),
    ];
    w.published = 2;
    let b = start(w).await;
    {
        let mut w = b.world.lock().unwrap();
        w.receipts = vec![w.receipt(2, 3)];
    }
    let r = b.found().await;
    assert_eq!(r.seen(), [(2, Found::Pending)]);
    assert!(r.lines(false)[0].contains("next full hour"));
    b.verify().await.unwrap();
    // One whose receipt is not checked yet either is told so, and nothing has failed.
    b.world.lock().unwrap().unproven = Some(true);
    let told = b.found().await.lines(false).join("\n");
    assert!(told.contains("RECEIPT NOT CHECKED"), "{told}");
    b.verify().await.unwrap();
    b.world.lock().unwrap().unproven = None;
    assert!(
        b.posted("consistency")
            .iter()
            .all(|d| d["payload"]["firstSize"] != 3)
    );

    b.world.lock().unwrap().published = 5;
    assert_eq!(b.found().await.seen(), [(2, Found::Included)]);
    let asked = b.posted("board/consistency/0.2");
    assert_eq!(asked.last().unwrap()["payload"]["firstSize"], 3);
    b.verify().await.unwrap();

    b.world.lock().unwrap().inconsistent = true;
    let r = b.found().await;
    assert_eq!(r.seen(), [(2, Found::BoardChanged)]);
    assert!(r.lines(false).join("\n").contains("BOARD CHANGED"));
    b.verify().await.unwrap_err();
}

/// The ballot box shows voters one board and showed the community another.
/// The community's clock says voting has closed, and the ballot box still serves its last batch:
/// a cast that is not in it is not missing. Once the ballot box has closed, it is.
#[tokio::test]
async fn a_ballot_box_yet_to_close_is_not_accused() {
    let mut w = World::new(Some(10));
    w.state = "closed";
    w.head_at = "2026-01-01T23:59:58Z";
    w.board = vec![json!({ "kind": "opened" }), committed("zA"), committed(TAG)];
    w.published = 2;
    w.status = Some("notIncluded");
    let b = start(w).await;
    {
        let mut w = b.world.lock().unwrap();
        w.receipts = vec![w.receipt(2, 3)];
    }
    let r = b.found().await;
    assert_eq!(r.seen(), [(2, Found::Pending)]);
    assert!(
        r.lines(false)
            .join("\n")
            .contains("from before voting closed")
    );
    b.verify().await.unwrap();

    // Closed early, by its own entry, or by the time of its head.
    {
        let mut w = b.world.lock().unwrap();
        w.board[1] = json!({ "kind": "closedEarly" });
        w.receipts = vec![w.receipt(2, 2)];
    }
    let r = b.found().await;
    assert_eq!(r.seen(), [(2, Found::NotIncluded)]);
    assert!(!r.before_close);
    {
        let mut w = b.world.lock().unwrap();
        w.board[1] = committed("zA");
        w.head_at = "2026-01-02T00:00:00Z";
        w.receipts = vec![w.receipt(2, 2)];
    }
    assert_eq!(b.found().await.seen(), [(2, Found::NotIncluded)]);
}

#[tokio::test]
async fn a_board_the_community_did_not_keep_fails() {
    let b = closed(Some(10), Some(my_cast())).await;
    let (shown, ballot_box) = {
        let mut w = b.world.lock().unwrap();
        w.signs_root = Some(to_multibase(&[3; 32]));
        let shown = w.shown();
        w.signs_root = None;
        (shown, w.ballot_box.clone())
    };
    let door = Door {
        url: b.url.clone(),
        ballot_box: &ballot_box,
        community: community(),
        election_id: ID,
    };
    let receipts = b.world.lock().unwrap().receipts.clone();
    let shown = Shown {
        answer: &shown,
        deleted: false,
        compared: true,
        ticketed: &Value::Null,
        rules: ElectionRules::V0_5 {
            crowd_floor: 10,
            small_group: false,
        },
    };
    let text = verify(&b.client, &b.target(), &door, shown, &receipts)
        .await
        .unwrap_err()
        .to_string();
    assert!(
        text.contains("not the one it showed the community"),
        "{text}"
    );
}

/// Nothing is held against the ballot box on a head it did not sign.
#[tokio::test]
async fn a_head_the_ballot_box_did_not_sign_is_no_evidence_against_it() {
    let b = closed(Some(10), Some(my_cast())).await;
    let (mut shown, ballot_box, receipts) = {
        let w = b.world.lock().unwrap();
        (w.shown(), w.ballot_box.clone(), w.receipts.clone())
    };
    shown["checkpoints"][0]["document"]["payload"]["head"]["rootHash"] =
        json!(to_multibase(&[3; 32]));
    let door = Door {
        url: b.url.clone(),
        ballot_box: &ballot_box,
        community: community(),
        election_id: ID,
    };
    let shown = Shown {
        answer: &shown,
        deleted: false,
        compared: true,
        ticketed: &Value::Null,
        rules: ElectionRules::V0_5 {
            crowd_floor: 10,
            small_group: false,
        },
    };
    let text = verify(&b.client, &b.target(), &door, shown, &receipts)
        .await
        .unwrap_err()
        .to_string();
    assert!(text.contains("head from the community"), "{text}");
    assert!(!text.contains("did not keep its word"), "{text}");
}

#[tokio::test]
async fn a_head_another_party_signed_is_refused() {
    let b = closed(Some(10), Some(my_cast())).await;
    let mut doc: trust_tasks_rs::TrustTask<Value> = {
        let w = b.world.lock().unwrap();
        serde_json::from_value(w.head_document(w.published)).unwrap()
    };
    doc.proof = None;
    let (did, key) = community_key();
    doc.issuer = Some(did.clone());
    vta_sdk::trust_task_sign::sign_in_place(&mut doc, did, key)
        .await
        .unwrap();
    let doc = serde_json::to_value(doc).unwrap();
    let ballot_box = b.world.lock().unwrap().ballot_box.clone();
    let door = Door {
        url: b.url.clone(),
        ballot_box: &ballot_box,
        community: community(),
        election_id: ID,
    };
    let refused = signed_head(&doc, "the community", &door).await;
    let text = refused.unwrap_err().to_string();
    assert!(text.contains("the ballot box did not sign"), "{text}");
}

/// The casts of an encrypted election are never revealed: only their inclusion is checked.
#[tokio::test]
async fn an_encrypted_election_is_checked_for_inclusion_alone() {
    let b = closed(Some(10), None).await;
    {
        let mut w = b.world.lock().unwrap();
        w.secrecy = "sealed";
        for i in [1, 2] {
            w.board[i] = json!({ "kind": "encryptedCast", "cast": { "tag": format!("zT{i}") } });
        }
        w.receipts = vec![w.receipt(1, 2)];
    }
    let r = b.found().await;
    assert_eq!(r.seen(), [(1, Found::Included)]);
    assert_eq!(r.outcome, Some(Outcome::Disclosed));
    b.verify().await.unwrap();
}

/// A voter cannot read a private board: the community's head is what the cast is checked
/// against, and the reveal is said to be out of reach rather than checked.
#[tokio::test]
async fn a_private_board_is_checked_against_the_communitys_head() {
    let b = closed(Some(10), Some(my_cast())).await;
    b.world.lock().unwrap().visibility = "private";
    let r = b.found().await;
    assert_eq!(r.seen(), [(1, Found::Included)]);
    assert!(r.reveal_unread);
    b.verify().await.unwrap();
    for closed_to_voters in ["board/read", "board/head", "consistency", "election/show"] {
        assert!(b.posted(&format!("voting/{closed_to_voters}")).is_empty());
    }
}

/// A deleted election has no manifest to check a reveal or the board's history by, and the voter
/// is told so in place of being told that the vote checked.
#[tokio::test]
async fn a_deleted_election_is_never_said_to_have_checked() {
    let b = closed(
        Some(10),
        Some(json!({ "tag": TAG, "ballot": OTHER_BALLOT })),
    )
    .await;
    b.world.lock().unwrap().deleted = true;
    b.verify().await.unwrap();
    assert!(b.sent("voter/receipt/0.2").get("reveal").is_none());
    let (tomb, receipts, ballot_box) = {
        let w = b.world.lock().unwrap();
        let tomb = json!({ "checkpoints": w.shown()["checkpoints"] });
        (tomb, w.receipts.clone(), w.ballot_box.clone())
    };
    let door = Door {
        url: b.url.clone(),
        ballot_box: &ballot_box,
        community: community(),
        election_id: ID,
    };
    let shown = Shown {
        answer: &tomb,
        deleted: true,
        compared: false,
        ticketed: &Value::Null,
        rules: ElectionRules::Earlier,
    };
    let r = examine(&b.client, &b.target(), &door, shown, &receipts)
        .await
        .unwrap();
    let told = r.lines(false).join("\n");
    assert!(told.contains("only partly checked"), "{told}");
    assert!(told.contains("NOT CHECKED"), "{told}");
    assert!(told.contains("revealed the ballot you cast"), "{told}");
    assert!(told.contains("its board changed"), "{told}");
    let said = r.json(ID, false);
    assert_eq!(said["receipts"][0]["status"], "onKeptBoardOnly");
    assert_eq!(said["notChecked"], json!(["reveal", "boardHistory"]));
    assert!(said["boardConsistent"].is_null());
}

/// A receipt the VTA stored and could not check yet is no failed vote, whichever rules the
/// election has; and it is looked for on the board like any other.
#[tokio::test]
async fn an_unproven_receipt_is_looked_for_on_the_board() {
    let mut w = World::new(Some(10));
    w.unproven = Some(true);
    start(w).await.vote().await.unwrap();

    for on_board in [true, false] {
        for (read, said) in [
            ("2026-01-01T12:00:00Z", "Check again later"),
            ("2026-01-02T00:00:00Z", "Raise it with the community now"),
        ] {
            let b = closed(Some(10), Some(my_cast())).await;
            {
                let mut w = b.world.lock().unwrap();
                w.unproven = Some(on_board);
                w.ticket_says = json!({ "votingClosesAt": w.closes, "documentReadAt": read });
            }
            let e = b.verify().await.unwrap_err();
            // One not found is asked about once more, as with a receipt that is verified.
            let asked = if on_board { 1 } else { 2 };
            let sent = b.asked();
            let sent = sent.iter().filter(|t| *t == "voter/receipt/0.2");
            assert_eq!(sent.count(), asked);
            let absent = if on_board { "and 0 of" } else { "and 1 of" };
            assert!(e.contains(absent) && e.contains(said), "{e}");
            assert!(!e.contains("did not keep its word"), "{e}");
        }
    }
}

/// What a voter is told, for each state of the receipt, of the ballot and of the result, and for
/// each answer the ballot box may withhold or falsify. A ballot box can sign a receipt with a key it
/// does not publish or name another board in it; what the board shows is told first all the same.
#[tokio::test]
async fn what_is_told_hangs_on_the_board_alone() {
    const BALLOTS: [(&str, &str); 6] = [
        ("revealed", "revealed"),
        ("not revealed", "NOT REVEALED"),
        ("revealed as another", "REVEAL MISMATCH"),
        ("not on the board", "NOT INCLUDED"),
        ("on another board", "BOARD CHANGED"),
        ("on another board, not revealed", "NOT REVEALED"),
    ];
    const UNDISCLOSED: [(&str, &str); 3] = [
        ("not revealed", "included"),
        ("not on the board", "NOT INCLUDED"),
        ("on another board", "BOARD CHANGED"),
    ];
    let mut cells = Vec::new();
    for unproven in [false, true] {
        // Nothing withheld, and what is never asked once the board was read.
        for task in ["", "consistency", "inclusion"] {
            for hangs_up in [false, true] {
                for (ballot, first) in BALLOTS {
                    cells.push(("disclosed", ballot, first, task, hangs_up, unproven));
                }
                for result in ["no count", "too few tickets", "too few ballots"] {
                    for (ballot, first) in UNDISCLOSED {
                        cells.push((result, ballot, first, task, hangs_up, unproven));
                    }
                }
            }
        }
        // Its record, its newest head, or another in place of either: the board shows what it does.
        for task in ["election/show", "board/head", "stale head", "other floor"] {
            for hangs_up in [false, true] {
                for (ballot, first) in BALLOTS {
                    cells.push(("disclosed", ballot, first, task, hangs_up, unproven));
                }
            }
        }
        // No board: what the head proves, and that the reveal is not known.
        for (ballot, first) in [
            ("not revealed", "included"),
            ("not on the board", "NOT INCLUDED"),
        ] {
            for hangs_up in [false, true] {
                cells.push(("disclosed", ballot, first, "board/read", hangs_up, unproven));
            }
        }
        for (ballot, first) in [
            ("revealed", "NOT CHECKED"),
            ("not revealed", "NOT REVEALED"),
            ("not on the board, by its VTA alone", "NOT REVEALED"),
        ] {
            cells.push(("disclosed", ballot, first, "the VTA", false, unproven));
        }
        cells.push((
            "no count",
            "not on the board, by its VTA alone",
            "NOT CHECKED",
            "the VTA",
            false,
            unproven,
        ));
    }
    for (result, ballot, first, task, hangs_up, unproven) in cells {
        let cell = format!("{result}, {ballot}, no {task} ({hangs_up}), unproven: {unproven}");
        let reveal = match ballot {
            _ if result != "disclosed" => None,
            "revealed as another" => Some(json!({ "tag": TAG, "ballot": OTHER_BALLOT })),
            "revealed" | "not on the board" | "on another board" => Some(my_cast()),
            _ => None,
        };
        let tickets = match result {
            "no count" => None,
            "too few tickets" => Some(9),
            _ => Some(10),
        };
        let b = closed(tickets, reveal).await;
        {
            let mut w = b.world.lock().unwrap();
            w.text = result == "too few ballots";
            w.unproven = unproven.then_some(true);
            match task {
                "" => {}
                "stale head" => w.stale = Some(2),
                "other floor" => w.box_floor = Some(25),
                "the VTA" => {
                    let code = "vta/pcs/voter/receipt:evidenceInvalid";
                    w.vta_refuses = Some(("voter/receipt/0.2", code));
                }
                task => w.withholds = Some((task, hangs_up)),
            }
            if ballot == "not on the board" {
                w.status = Some("notIncluded");
            }
            if ballot.contains("another board") {
                w.receipts[0]["payload"]["head"]["rootHash"] = json!(to_multibase(&[7; 32]));
            }
        }
        let r = b.found().await;
        let lines = r.lines(false);
        assert!(lines[0].contains(first), "{cell}: {lines:?}");
        let all = lines.join("\n");
        assert_eq!(all.contains("RECEIPT NOT CHECKED"), unproven, "{cell}");
        assert_eq!(
            all.contains("BOARD CHANGED"),
            ballot.contains("another board") || task == "stale head",
            "{cell}"
        );
        let withheld = all.contains("WITHHELD");
        assert_eq!(withheld, result.starts_with("too few"), "{cell}");
        assert_eq!(all.contains("NO RESULT YET"), result == "no count");
        if first != "included" {
            assert!(!all.contains("included"), "{cell}: {all}");
        }
        for named in ["board/inclusion", "consistency"] {
            let asked = !b.posted(named).is_empty();
            assert!(!asked || task == "board/read", "{cell}: {named}");
        }

        let fault = b.fault_of(&r);
        assert_eq!(b.verify().await.is_err(), fault.is_some(), "{cell}");
        let good = ["revealed", "included"].contains(&first);
        let harmless = ["", "consistency", "inclusion"].contains(&task);
        assert_eq!(
            fault.is_none(),
            good && !unproven && harmless,
            "{cell}: {fault:?}"
        );
        let fault = fault.unwrap_or_default();
        let told_first = fault.split("\n\n").next().unwrap();
        if first == "NOT REVEALED" {
            assert!(told_first.contains("has not revealed"), "{cell}: {fault}");
            assert!(fault.contains("Raise it with the community"), "{fault}");
        }
        if first == "REVEAL MISMATCH" && unproven {
            assert!(told_first.contains("differently"), "{cell}: {fault}");
            assert!(fault.contains("Raise it with the community"), "{fault}");
        }
        if unproven {
            assert!(!fault.contains("receipts as evidence"), "{cell}: {fault}");
            assert!(fault.contains("could not verify 1 of"), "{cell}: {fault}");
        }
        assert_eq!(
            fault.contains("not everything could be checked"),
            !harmless && task != "stale head",
            "{cell}: {fault}"
        );
        assert_eq!(
            r.json(ID, false)["receipts"][0]["receiptChecked"],
            !unproven
        );
        for secret in [TOKEN, TAG, OTHER_BALLOT] {
            assert!(!all.contains(secret) && !fault.contains(secret), "{cell}");
        }
    }
}

/// What the community shows if it kept the head of `size` entries, while the ballot box gives its
/// newest head and refuses the board under it.
fn kept_only(b: &Bench, size: usize) -> Value {
    let mut w = b.world.lock().unwrap();
    let newest = std::mem::replace(&mut w.published, size);
    let shown = w.shown();
    w.published = newest;
    w.unread = Some(newest);
    shown
}

/// An older board is never told as if it were the newest: what it proves is told, and what hangs on
/// the newest can't be.
#[tokio::test]
async fn an_older_board_is_not_told_as_the_newest() {
    for unproven in [None, Some(true)] {
        // Kept as voting closed; the count, and no reveal, are on the newest.
        let b = closed(Some(10), None).await;
        b.world.lock().unwrap().unproven = unproven;
        let kept = kept_only(&b, 4);
        let r = b.found_in(&kept).await;
        assert_eq!(r.seen(), [(1, Found::Included)]);
        assert_eq!(r.outcome, None);
        let lines = r.lines(true);
        assert!(lines[0].contains("showed only an older board"), "{lines:?}");
        for part in ["4 entries", "kept by the community", "5 entries"] {
            assert!(lines[0].contains(part), "{lines:?}");
        }
        let told = lines.join("\n");
        assert!(told.contains("whether a result is due"), "{told}");
        for untrue in ["NO RESULT YET", "check again once", "not published yet"] {
            assert!(!told.contains(untrue), "{told}");
        }
        let said = r.json(ID, false);
        assert_eq!(said["boardRead"]["treeSize"], 4);
        assert_eq!(said["boardRead"]["from"], "community");
        assert_eq!(said["newestBoard"]["treeSize"], 5);
        assert_eq!(said["newestBoard"]["from"], "ballotBox");
        assert!(b.fault_of(&r).unwrap().contains("not known"));

        // With the count on the older board, the missing reveal is there to see.
        {
            let mut w = b.world.lock().unwrap();
            w.board.push(json!({ "kind": "note" }));
            w.published = w.board.len();
        }
        let kept = kept_only(&b, 5);
        let r = b.found_in(&kept).await;
        assert_eq!(r.seen(), [(1, Found::NotRevealed)]);
        assert!(r.lines(false)[0].contains("showed only an older board"));
    }
}

/// A cast that the older board ends before is held to the newest head, whose board is refused.
#[tokio::test]
async fn a_cast_past_the_older_board_is_held_to_the_newest_head() {
    let without_close = async || {
        let b = closed(Some(10), None).await;
        b.world.lock().unwrap().board[3] = json!({ "kind": "note" });
        b
    };
    // The newest head covers it.
    let b = without_close().await;
    let kept = kept_only(&b, 1);
    let r = b.found_in(&kept).await;
    assert_eq!(r.seen(), [(1, Found::Included)]);
    assert!(r.lines(false)[0].contains("showed only an older board"));

    // It does not, and is from after the close: the cast is missing.
    let b = without_close().await;
    {
        let mut w = b.world.lock().unwrap();
        w.receipts[0]["payload"]["leafIndex"] = json!(9);
        w.receipts[0]["payload"]["head"]["treeSize"] = json!(10);
        w.status = Some("notIncluded");
    }
    let kept = kept_only(&b, 1);
    let r = b.found_in(&kept).await;
    assert_eq!(r.seen(), [(9, Found::NotIncluded)]);
    assert!(!r.lines(false).join("\n").contains("not published yet"));

    // From before the close, it may still come.
    b.world.lock().unwrap().head_at = "2026-01-01T23:59:58Z";
    let kept = kept_only(&b, 1);
    assert_eq!(b.found_in(&kept).await.seen(), [(9, Found::Pending)]);

    // Without the ballot box's own head, that can't be told either.
    b.world.lock().unwrap().withholds = Some(("board/head", false));
    let kept = kept_only(&b, 1);
    let r = b.found_in(&kept).await;
    assert_eq!(r.seen(), [(9, Found::NotKnown)]);
    let told = r.lines(false).join("\n");
    for untrue in ["NO RESULT YET", "not published yet"] {
        assert!(!told.contains(untrue), "{told}");
    }
    assert!(b.fault_of(&r).is_some());
}

/// Where the ballot box's record has another crowd floor, it may be right to keep the ballots back.
#[tokio::test]
async fn a_ballot_box_the_community_disagrees_with_is_not_charged() {
    let b = closed(Some(10), None).await;
    b.world.lock().unwrap().box_floor = Some(25);
    let r = b.found().await;
    assert_eq!(r.seen(), [(1, Found::NotRevealed)]);
    let said = b.fault_of(&r).unwrap();
    for part in [
        "has not revealed 1 of your",
        "which of them is wrong",
        "Raise it with",
    ] {
        assert!(said.contains(part), "{said}");
    }
    for charge in ["keep its word", "as evidence"] {
        assert!(!said.contains(charge), "{said}");
    }
}

/// A ballot box that answered a changed vote with the earlier one, and dropped the new, is never told
/// as a vote on the board: not where it refuses the proof, nor where the VTA does not answer.
#[tokio::test]
async fn a_dropped_new_vote_is_never_called_included() {
    for (tickets, vta_answers) in [(None, true), (Some(10), true), (None, false)] {
        for unproven in [false, true] {
            let b = closed(tickets, None).await;
            {
                let mut w = b.world.lock().unwrap();
                w.receipts[0]["payload"]["outcome"] = json!("alreadyCounted");
                w.withholds = Some(("board/inclusion", false));
                w.unproven = unproven.then_some(true);
                // The VTA alone knows that the entry is that of the earlier vote.
                w.status = Some("notIncluded");
                if !vta_answers {
                    w.vta_refuses = Some(("voter/receipt/0.2", "unavailable"));
                }
            }
            let r = b.found().await;
            let lines = r.lines(false);
            let first = if vta_answers {
                "NOT INCLUDED"
            } else {
                "NOT CHECKED"
            };
            assert!(lines[0].contains(first), "{lines:?}");
            assert!(!lines.join("\n").contains("your vote is on the board"));
            b.verify().await.unwrap_err();
        }
    }
}

/// A count on the board that is not the community's hides neither the one that is nor the reveal that
/// is due by it.
#[tokio::test]
async fn a_false_count_does_not_hide_a_missing_reveal() {
    let b = closed(None, None).await;
    let forged = {
        let (did, key, _) = vta_sdk::did_key::generate_did_key().unwrap();
        count_by(&(did, key), 3).await
    };
    let own = count(10).await;
    {
        let mut w = b.world.lock().unwrap();
        for request in [forged, own] {
            w.board
                .push(json!({ "kind": "ticketCount", "request": request }));
        }
        w.published = w.board.len();
    }
    let r = b.found().await;
    assert_eq!(r.seen(), [(1, Found::NotRevealed)]);
    assert!(b.fault_of(&r).unwrap().contains("ticket count"));
}

/// A ballot that was not revealed is told before the casts that check, and before the head that the
/// ballot box does not give.
#[tokio::test]
async fn a_ballot_that_was_not_revealed_is_told_first() {
    let b = closed(Some(10), None).await;
    {
        let mut w = b.world.lock().unwrap();
        w.board.push(revealed(1, my_cast()));
        w.published = w.board.len();
        w.withholds = Some(("board/head", true));
        w.receipts = vec![w.receipt(1, 2), w.receipt(2, 3)];
    }
    let r = b.found().await;
    assert!(r.lines(false)[0].contains("NOT REVEALED"));
    let said = b.fault_of(&r).unwrap();
    assert!(
        said.contains("has not revealed 1 of your ballots"),
        "{said}"
    );
    assert!(said.contains("not everything could be checked"), "{said}");
}

/// A ballot box that publishes a count and dates its head before the close still owes the reveal.
#[tokio::test]
async fn a_head_dated_before_the_close_does_not_excuse_a_missing_reveal() {
    let b = closed(Some(10), None).await;
    {
        let mut w = b.world.lock().unwrap();
        w.head_at = "2026-01-01T23:59:58Z";
        w.board[3] = json!({ "kind": "note" });
        w.receipts[0]["payload"]["head"]["treeSize"] = json!(900);
    }
    assert_eq!(b.found().await.seen(), [(1, Found::NotRevealed)]);
}

/// The same checks of an election from before the crowd floor, through the same command.
#[tokio::test]
async fn an_earlier_election_is_checked_by_its_closing_time() {
    // Closed early: the last head serves, and one from before a cast blames nobody.
    let earlier = async |change: &dyn Fn(&mut World)| {
        let mut w = World::new(None);
        w.state = "closed";
        w.board = vec![json!({ "kind": "cast" }), json!({ "kind": "cast", "n": 2 })];
        w.published = 1;
        let b = start(w).await;
        {
            let mut w = b.world.lock().unwrap();
            w.receipts = vec![w.receipt(0, 1)];
            change(&mut w);
        }
        let told = b.verify().await;
        (told, !b.posted("voting/").is_empty())
    };
    let early = |w: &mut World| {
        w.closes = "2999-01-02T00:00:00Z";
        w.early_close = true;
    };
    assert_eq!(earlier(&early).await, (Ok(()), true));
    let (told, asked) = earlier(&|w| {
        early(w);
        w.receipts = vec![w.receipt(1, 2)];
    })
    .await;
    let e = told.unwrap_err();
    assert!(e.contains("closed early") && !e.contains("missing"), "{e}");
    assert!(!asked);

    // Deleted: held to the closing time the VTA knows.
    let deleted = |w: &mut World, allowed: bool| {
        w.deleted = true;
        w.ticket_says =
            json!({ "votingClosesAt": "2026-01-04T00:00:00Z", "allowEarlyClose": allowed });
    };
    assert_eq!(earlier(&|w| deleted(w, true)).await, (Ok(()), true));
    let (told, asked) = earlier(&|w| {
        deleted(w, true);
        w.receipts = vec![w.receipt(1, 2)];
    })
    .await;
    let e = told.unwrap_err();
    assert!(e.contains("does not show that the ballot box left"), "{e}");
    assert!(!asked);
    let (told, asked) = earlier(&|w| deleted(w, false)).await;
    let e = told.unwrap_err();
    assert!(e.contains("has not kept the head from the close"), "{e}");
    assert!(!asked);

    // Past its closing time an election needs no word from the community that it closed.
    assert_eq!(earlier(&|w| w.state = "voting").await, (Ok(()), true));
    let still_open = |w: &mut World| {
        w.state = "voting";
        w.closes = "2999-01-01T00:00:00Z";
    };
    let (told, asked) = earlier(&still_open).await;
    let e = told.unwrap_err();
    assert!(e.contains("not closed") && !asked, "{e}");
    // Another manifest is reported as that, not by the closing time it gives.
    let (told, asked) = earlier(&|w| {
        still_open(w);
        w.registered = Some(json!({ "manifestDigest": NO_DIGEST }));
    })
    .await;
    let e = told.unwrap_err();
    assert!(e.contains("another manifest") && !asked, "{e}");

    // A receipt the VTA could not verify is looked for on the board, and said to stay so once the
    // ballot box's document was read after the close.
    for (on_board, counts) in [(true, "1 of those votes"), (false, "1 not.")] {
        for (read, said) in [
            ("2026-01-01T12:00:00Z", "Check again later"),
            ("2026-01-02T00:00:00Z", "Raise it with the community now"),
        ] {
            let (told, asked) = earlier(&|w| {
                w.unproven = Some(on_board);
                w.ticket_says = json!({ "votingClosesAt": w.closes, "documentReadAt": read });
            })
            .await;
            let e = told.unwrap_err();
            assert!(asked && e.contains(counts) && e.contains(said), "{e}");
        }
    }
}

/// Where the VTA says when the election closed, the last head of a deleted one is held to that, by
/// the date the ballot box signed and not the one the community writes beside it.
#[tokio::test]
async fn a_deleted_elections_head_from_after_the_close_shows_a_missing_vote() {
    for (closes, said_at, missing) in [
        ("2026-01-02T00:00:00Z", "2026-01-01T00:00:00Z", true),
        ("2026-01-04T00:00:00Z", "2026-01-05T00:00:00Z", false),
    ] {
        let b = closed(Some(10), None).await;
        {
            let mut w = b.world.lock().unwrap();
            w.deleted = true;
            w.published = 1;
            w.status = Some("notIncluded");
            w.head_said_at = Some(said_at);
            w.ticket_says = json!({ "votingClosesAt": closes });
        }
        let e = b.verify().await.unwrap_err();
        assert_eq!(e.contains("did not keep its word"), missing, "{e}");
    }
}

/// The record of a deleted election does not say when voting closed: a head from before a cast does
/// not show that the ballot box left it out.
#[tokio::test]
async fn an_old_head_of_a_deleted_election_makes_no_vote_missing() {
    let b = closed(Some(10), None).await;
    {
        let mut w = b.world.lock().unwrap();
        w.deleted = true;
        w.published = 1;
    }
    let e = b.verify().await.unwrap_err();
    assert!(e.contains("does not show that the ballot box left"), "{e}");
    assert!(e.contains("2026-01-03T00:00:00Z"), "{e}");
    assert!(!e.contains("did not keep its word"), "{e}");
}

/// Voting is over once `votingClosesAt` has passed or the board says so, whatever the community
/// still says: a wrong reveal is found.
#[tokio::test]
async fn a_reveal_is_checked_even_where_the_community_still_says_voting_is_open() {
    let theirs = json!({ "tag": TAG, "ballot": OTHER_BALLOT });
    for early in [false, true] {
        let b = closed(Some(10), Some(theirs.clone())).await;
        {
            let mut w = b.world.lock().unwrap();
            w.state = "voting";
            if early {
                w.closes = "2999-01-02T00:00:00Z";
                w.early_close = true;
            }
        }
        assert_eq!(b.found().await.seen(), [(1, Found::RevealMismatch)]);
        b.verify().await.unwrap_err();
    }
}

#[tokio::test]
async fn an_earlier_election_is_verified_as_before() {
    let mut w = World::new(None);
    w.state = "closed";
    w.board = vec![json!({ "kind": "cast" }), json!({ "kind": "closed" })];
    w.published = 2;
    let b = start(w).await;
    {
        let mut w = b.world.lock().unwrap();
        w.receipts = vec![w.receipt(0, 1)];
    }
    b.verify().await.unwrap();
    assert!(b.sent("voter/receipt/0.1").get("entry").is_none());
    assert!(!b.asked().iter().any(|t| t == "voter/receipt/0.2"));
    b.world.lock().unwrap().status = Some("notIncluded");
    b.verify().await.unwrap_err();
}

#[tokio::test]
async fn show_asks_the_ballot_box_why_a_closed_election_has_no_result() {
    let mut w = World::new(Some(10));
    w.state = "closed";
    w.tickets = Some(4);
    let b = start(w).await;
    cmd_show(&b.client, b.target(), ID).await.unwrap();
    assert_eq!(b.posted("voting/election/show/0.5").len(), 1);
}

// ─── the trustee ─────────────────────────────────────────────────────────

fn sealed(phase: &'static str) -> World {
    let mut w = World::new(Some(10));
    w.secrecy = "sealed";
    w.phase = phase;
    w
}

#[tokio::test]
async fn a_trustee_enrols_with_the_digest_and_floor_the_community_confirms() {
    let b = start(sealed("enrolling")).await;
    b.step(b.door()).await.unwrap();
    let digest = b.world.lock().unwrap().digest();
    let sent = b.sent("trustee/enrol/0.5");
    assert_eq!(sent["manifestDigest"], json!(digest));
    assert_eq!(sent["crowdFloor"], 10);
    assert!(!b.asked().iter().any(|t| t == "trustee/read/0.4"));
}

/// VTI-VOT-066: a floor the community does not state is not enrolled under.
#[tokio::test]
async fn a_trustee_refuses_a_ballot_box_that_differs_from_the_community() {
    let mut w = sealed("enrolling");
    w.box_floor = Some(50);
    let b = start(w).await;
    let text = b.step(b.door()).await.unwrap_err();
    assert!(text.contains("DISAGREE"), "{text}");
    assert!(text.contains("crowd floor of 50"), "{text}");
    assert!(!b.asked().iter().any(|t| t.contains("enrol")));

    // The same floor, for another manifest.
    let mut w = sealed("enrolling");
    w.box_revote = Some("refuse");
    let b = start(w).await;
    let text = b.step(b.door()).await.unwrap_err();
    assert!(text.contains("another manifest digest"), "{text}");
    assert!(!b.asked().iter().any(|t| t.contains("enrol")));

    // The check was asked for: a community that cannot be read stops it too.
    let mut w = sealed("enrolling");
    w.vta_refuses = Some(("voter/read/0.9", "permissionDenied"));
    let b = start(w).await;
    let text = b.step(b.door()).await.unwrap_err();
    assert!(text.contains("leave out --vtc"), "{text}");
    assert!(!b.asked().iter().any(|t| t.contains("enrol")));
}

#[tokio::test]
async fn a_trustee_of_an_earlier_election_uses_the_earlier_versions() {
    for (old_vta, old_box) in [(false, false), (true, false), (false, true)] {
        let mut w = sealed("enrolling");
        w.floor = None;
        (w.old_vta, w.old_box) = (old_vta, old_box);
        let b = start(w).await;
        b.step(None).await.unwrap();
        let asked = b.asked();
        assert!(asked.iter().any(|t| t == "trustee/enrol/0.4"), "{asked:?}");
        assert!(asked.iter().any(|t| t == "trustee/read/0.4"), "{asked:?}");
        assert!(!asked.iter().any(|t| t == "trustee/enrol/0.5"), "{asked:?}");
    }
}

/// A 0.5 election is never taken for an earlier one, whoever does not serve the new versions.
#[tokio::test]
async fn a_trustee_does_not_serve_a_0_5_election_under_the_earlier_rules() {
    for (old_vta, old_box) in [(true, false), (false, true)] {
        let mut w = sealed("enrolling");
        (w.old_vta, w.old_box) = (old_vta, old_box);
        let b = start(w).await;
        b.step(None).await.unwrap_err();
        assert!(
            !b.asked().iter().any(|t| t.contains("enrol")),
            "{:?}",
            b.asked()
        );
    }
}

#[tokio::test]
async fn vti_vot_066_a_trustee_decrypts_only_with_the_count() {
    let mut w = sealed("decrypting");
    w.state = "closed";
    w.tickets = Some(10);
    let b = start(w).await;
    b.step(None).await.unwrap();
    let count = b.world.lock().unwrap().count.clone().unwrap();
    assert_eq!(b.sent("trustee/decrypt/0.3")["ticketCount"], count);

    for tickets in [None, Some(9)] {
        let mut w = sealed("decrypting");
        w.state = "closed";
        w.tickets = tickets;
        let b = start(w).await;
        b.step(None).await.unwrap();
        assert!(
            !b.asked().iter().any(|t| t.contains("decrypt")),
            "{tickets:?}"
        );
    }
}

/// The ballot box's phase stays `keyed` until the count is on its board: the trustee is told
/// what is awaited, not that voting has yet to close.
#[tokio::test]
async fn a_trustee_waiting_for_the_count_is_told_so() {
    for (state, want) in [
        ("voting", "voting to close"),
        ("closed", "how many tickets"),
    ] {
        let mut w = sealed("keyed");
        w.state = state;
        let b = start(w).await;
        let ballot_box = b.world.lock().unwrap().ballot_box.clone();
        let t = TrusteeTarget {
            community: community(),
            ballot_box: &ballot_box,
            trustee: MEMBER,
            context: "c",
            community_door: None,
        };
        let bb = BallotBox { url: b.url.clone() };
        let waiting = pass(&b.client, &bb, &t, ID).await.unwrap().waiting.unwrap();
        assert!(waiting.contains(want), "{waiting}");
    }
}

#[tokio::test]
async fn status_reads_the_new_versions_of_a_0_5_election() {
    let mut w = sealed("keyed");
    w.state = "closed";
    w.tickets = Some(3);
    let b = start(w).await;
    let ballot_box = b.world.lock().unwrap().ballot_box.clone();
    let t = TrusteeTarget {
        community: community(),
        ballot_box: &ballot_box,
        trustee: MEMBER,
        context: "c",
        community_door: b.door(),
    };
    cmd_status(&b.client, t, ID).await.unwrap();
    assert_eq!(b.posted("voting/trustees/status/0.2").len(), 1);
}
