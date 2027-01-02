//! What a room's host answers is checked before it is shown, used or written as the member.
//! The room is held in memory: the VTA is a [`LoopbackSink`] and the host a server on
//! loopback, both over one [`Room`].

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};
use vta_sdk::client::VtaClient;
use vta_sdk::client::loopback::LoopbackSink;
use vta_sdk::error::VtaError;
use vta_sdk::trust_task_sign::{HolderKey, sign_object_for_assertion};

use super::files::{cmd_rooms_file_get, cmd_rooms_file_put};
use super::records::{
    cmd_rooms_get, cmd_rooms_list, cmd_rooms_put, cmd_rooms_read, keep_name_near_head_inner,
    own_name_record,
};
use super::{RecordLocation, RoomTarget, SealedRecordBody};

const ROOM: &str = "did:webvh:QmRoom:rooms.example:deal";
/// The host's DID: the `did:key` the fake host signs its replies as.
const HOST: &str = "did:key:z6MkuEUybFgDhSyrmvPMUbezRNH8hHdv8PYpg6PsTcrLXswS";
/// The version a write has just been assigned: far enough past a name record at a low
/// version that the name is written again.
const WRITTEN: u64 = 600;
const UPLOAD: &str = "00000000-0000-4000-8000-000000000003";
/// The key the VTA derives for a file in a sealed room.
const FILE_KEY: [u8; 32] = [7; 32];

/// One stored record, as the host holds it: `body` is what a sealed one opens to.
#[derive(Clone)]
struct Stored {
    version: u64,
    author: String,
    created_by: String,
    body: Value,
}

struct Room {
    visibility: &'static str,
    /// Whether the VTA holds a group for the room, which it does for a sealed one.
    held: bool,
    /// What the VTA answers when it is asked for a record the host serves in the clear.
    asked: Asked,
    /// Whether the host's listing says who created a record. One that serves only
    /// `rooms/records/list/0.5` does not.
    lists_creator: bool,
    member: String,
    records: BTreeMap<String, Stored>,
    /// The name bodies the VTA was asked to sign as the member, and the cleartext names put
    /// as the member.
    written_as_member: Vec<Value>,
    /// Every request the host received, exactly as received.
    received: Vec<Value>,
}

/// What a VTA asked for one record (`rooms/keys/read`) says of a room its host serves in the
/// clear.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Asked {
    /// It knows of nothing that makes the room sealed.
    Open,
    /// It knows the room to be sealed, by its group or, with `held` unset, by something else:
    /// a KeyPackage whose Welcome is still to come, or a room it has retired from.
    Sealed,
    /// It answers, and predates the check.
    Older,
    /// It cannot be reached.
    Unreachable,
}

impl Room {
    fn open(&self) -> bool {
        self.visibility == "open"
    }

    fn row(&self, key: &str, r: &Stored) -> Value {
        let mut row = json!({
            "key": key, "version": r.version, "status": "active",
            "updatedAt": stored_at(r.version),
        });
        if self.visibility != "private" {
            row["author"] = json!(r.author);
            if self.lists_creator {
                row["createdBy"] = json!(r.created_by);
                row["bodyStoredAt"] = json!(stored_at(r.version));
            }
        }
        row
    }

    /// The payloads of the requests of a type naming `what` that the host has received.
    fn sent(&self, what: &str) -> Vec<&Value> {
        self.received
            .iter()
            .filter(|r| r["type"].as_str().unwrap().contains(what))
            .map(|r| &r["payload"])
            .collect()
    }

    /// The host's answer to a request the member's VTA completed.
    fn host(&mut self, request: &Value) -> Value {
        self.received.push(request.clone());
        let payload = &request["payload"];
        let ty = request["type"].as_str().unwrap();
        if ty.contains("/rooms/info/") {
            json!({ "roomId": ROOM, "visibility": self.visibility, "epoch": 1 })
        } else if ty.contains("/rooms/records/list/") {
            let since = payload["sinceVersion"].as_u64().unwrap_or(0);
            let rows: Vec<Value> = self
                .records
                .iter()
                .filter(|(_, r)| r.version > since)
                .map(|(k, r)| {
                    let mut row = self.row(k, r);
                    if self.open() {
                        for m in ["title", "kind"] {
                            if let Some(v) = r.body.get(m) {
                                row[m] = v.clone();
                            }
                        }
                    }
                    row
                })
                .collect();
            json!({ "records": rows, "headVersion": WRITTEN })
        } else if ty.contains("/rooms/records/get/") {
            let key = payload["key"].as_str().unwrap();
            let r = &self.records[key];
            let mut got = self.row(key, r);
            if self.open() {
                got["cleartext"] = r.body.clone();
                if let Some(blob) = r.body.pointer("/file/blobRef") {
                    got["blobs"] = json!([blob]);
                }
            } else {
                got["sealed"] = json!({
                    "ciphertext": b64(b"sealed"), "nonce": b64(&[0; 12]), "epoch": 1,
                });
            }
            got
        } else if ty.contains("/rooms/records/put/") {
            let key = payload["key"].as_str().unwrap().to_string();
            let version = WRITTEN + 1;
            if let Some(cleartext) = payload.get("cleartext") {
                self.written_as_member.push(cleartext.clone());
            }
            json!({ "key": key, "version": version })
        } else if ty.contains("/rooms/blobs/upload/begin/") {
            let chunks = payload["manifest"]["chunks"]["chunkCount"]
                .as_u64()
                .unwrap();
            json!({ "uploadId": UPLOAD, "mode": "proxied", "expiresAt": "2099-01-01T00:00:00Z",
                    "missing": (0..chunks).collect::<Vec<_>>() })
        } else if ty.contains("/rooms/blobs/upload/chunk/") {
            json!({ "uploadId": UPLOAD, "index": payload["index"], "stored": true,
                    "remainingCount": 0, "expiresAt": "2099-01-01T00:00:00Z" })
        } else if ty.contains("/rooms/blobs/upload/commit/") {
            let begun = self.received.iter().find(|r| {
                r["type"]
                    .as_str()
                    .unwrap()
                    .contains("/rooms/blobs/upload/begin/")
            });
            let manifest = begun.expect("begun first")["payload"]["manifest"].clone();
            let manifest: vti_rooms::files::BlobManifest =
                serde_json::from_value(manifest).unwrap();
            json!({ "blobRef": manifest.blob_ref().unwrap(), "size": manifest.size })
        } else if ty.contains("/rooms/blobs/get/") {
            let manifest = &self.sent("/rooms/blobs/upload/begin/")[0]["manifest"];
            json!({ "mode": "proxied", "downloadId": UPLOAD, "manifest": manifest,
                    "expiresAt": "2099-01-01T00:00:00Z" })
        } else if ty.contains("/rooms/blobs/chunk/") {
            let index = payload["index"].as_u64().unwrap() as usize;
            let chunk = self.sent("/rooms/blobs/upload/chunk/")[index];
            json!({ "index": index, "data": chunk["data"],
                    "digestMultibase": chunk["digestMultibase"] })
        } else {
            panic!("the fake host does not serve {ty}")
        }
    }
}

fn stored_at(version: u64) -> String {
    format!(
        "2026-12-01T{:02}:{:02}:00Z",
        version / 60 % 24,
        version % 60
    )
}

fn b64(bytes: &[u8]) -> String {
    base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, bytes)
}

struct Vta(Arc<Mutex<Room>>);

impl LoopbackSink for Vta {
    fn dispatch(&self, type_uri: &str, payload: &Value) -> Result<Value, VtaError> {
        let mut room = self.0.lock().unwrap();
        if type_uri.contains("/rooms/keys/act/") {
            let mut document = payload["document"].clone();
            document["issuer"] = json!(room.member);
            document["issuedAt"] = json!("2026-12-27T00:00:00Z");
            document["proof"] = json!({
                "type": "DataIntegrityProof", "cryptosuite": "eddsa-jcs-2022",
                "verificationMethod": format!("{}#key-0", room.member),
                "proofPurpose": "authentication", "created": "2026-12-27T00:00:00Z",
                "proofValue": "z1",
            });
            if document.get("id").is_none() {
                document["id"] = json!("urn:uuid:00000000-0000-4000-8000-000000000001");
            }
            return Ok(json!({ "principal": room.member, "document": document }));
        }
        if type_uri.contains("/rooms/keys/read/") && payload.get("key").is_some() {
            let key = payload["key"].as_str().unwrap();
            assert_eq!(payload["host"], HOST);
            let mut got = room.row(key, &room.records[key]);
            got["roomId"] = json!(ROOM);
            got["cleartext"] = room.records[key].body.clone();
            return match room.asked {
                Asked::Open => {
                    got["ext"] = json!({ "org.openvtc.rooms": { "notKnownSealed": true } });
                    Ok(got)
                }
                Asked::Older => Ok(got),
                Asked::Sealed => Err(VtaError::Validation(format!(
                    "room host `{HOST}` answered in the clear for a sealed room"
                ))),
                Asked::Unreachable => Err(VtaError::Protocol("no answer".into())),
            };
        }
        if type_uri.contains("/rooms/keys/read/") {
            let results: Vec<Value> = payload["keys"]
                .as_array()
                .unwrap()
                .iter()
                .map(|k| {
                    let key = k.as_str().unwrap();
                    let r = &room.records[key];
                    let mut got = room.row(key, r);
                    if room.open() {
                        got["cleartext"] = r.body.clone();
                    } else {
                        got["plaintext"] = json!(b64(&serde_json::to_vec(&r.body).unwrap()));
                    }
                    got
                })
                .collect();
            return Ok(json!({ "roomId": ROOM, "results": results }));
        }
        if type_uri.contains("/rooms/keys/open/") {
            let r = &room.records[payload["key"].as_str().unwrap()];
            let plaintext = b64(&serde_json::to_vec(&r.body).unwrap());
            return Ok(json!({ "roomId": ROOM, "plaintext": plaintext }));
        }
        if type_uri.contains("/rooms/keys/file-key/") {
            return Ok(json!({ "key": b64(&FILE_KEY), "epoch": 1 }));
        }
        if type_uri.contains("/rooms/keys/seal/") {
            assert_eq!(payload["signAsPrincipal"], true);
            let body = base64::Engine::decode(
                &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                payload["plaintext"].as_str().unwrap(),
            )
            .unwrap();
            room.written_as_member
                .push(serde_json::from_slice(&body).unwrap());
            return Ok(json!({ "sealed": {
                "ciphertext": b64(&body), "nonce": b64(&[0; 12]), "epoch": 1,
                "version": payload["version"],
            }}));
        }
        if type_uri.contains("/rooms/keys/profile/read/") {
            return Ok(json!({
                "roomId": ROOM, "status": "found",
                "profile": { "name": "Deal", "recordMembers": ["kind", "memberProfile", "writtenAt"] },
            }));
        }
        if type_uri.contains("/rooms/keys/list/") {
            let rooms = if room.held {
                json!([{ "roomId": ROOM, "member": room.member, "epoch": 1,
                         "earliestReadableEpoch": 1 }])
            } else {
                json!([])
            };
            return Ok(json!({ "rooms": rooms }));
        }
        Err(VtaError::Protocol(format!("not served here: {type_uri}")))
    }
}

/// Serve `room` as its host; the URL to reach it at.
async fn serve(room: Arc<Mutex<Room>>) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/v1", listener.local_addr().unwrap());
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
            let document: Value = serde_json::from_slice(&request).unwrap();
            let reply = json!({
                "id": "urn:uuid:00000000-0000-4000-8000-000000000002",
                "type": format!("{}#response", document["type"].as_str().unwrap()),
                "issuer": HOST,
                "issuedAt": "2026-12-27T00:00:00Z",
                "payload": room.lock().unwrap().host(&document),
            })
            .to_string();
            let reply = as_the_host(&request, reply).await;
            let _ = sock
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
                         Content-Length: {}\r\nConnection: close\r\n\r\n{reply}",
                        reply.len()
                    )
                    .as_bytes(),
                )
                .await;
            let _ = sock.shutdown().await;
        }
    });
    url
}

/// `reply` as the host sends it: signed, which this client requires.
async fn as_the_host(request: &[u8], reply: String) -> String {
    vtc_client::test_support::FakeVtc::classical()
        .await
        .seal(request, &reply)
        .await
}

fn holder(seed: u8) -> (String, HolderKey) {
    let sk = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
    let mut public = vec![0xed, 0x01];
    public.extend_from_slice(sk.verifying_key().as_bytes());
    let did = format!(
        "did:key:{}",
        multibase::encode(multibase::Base::Base58Btc, public)
    );
    let mut private = vec![0x80, 0x26];
    private.extend_from_slice(&sk.to_bytes());
    let key = HolderKey::from_did_key(&did, multibase::encode(multibase::Base::Base58Btc, private))
        .expect("a did:key holder");
    (did, key)
}

/// A name body for `author` at `key` and `version`, signed with `by` when one is given.
async fn name_body(
    name: &str,
    author: &str,
    key: &str,
    version: u64,
    by: Option<&HolderKey>,
) -> Value {
    let location = RecordLocation {
        room_id: ROOM,
        key,
        version,
    };
    let mut body = SealedRecordBody::new(location, author);
    body.title = Some(name.into());
    body.kind = Some(vti_rooms::member_profile::KIND.into());
    let mut body = serde_json::to_value(&body).unwrap();
    if let Some(key) = by {
        sign_object_for_assertion(&mut body, key)
            .await
            .expect("signs");
    }
    body
}

/// Write `records` into a room, run the after-a-write upkeep as the member, and return the
/// record found as the member's own and every name then written as the member.
async fn upkeep(
    visibility: &'static str,
    lists_creator: bool,
    member: &str,
    records: Vec<(&str, Stored)>,
) -> (Option<(String, u64)>, Vec<String>) {
    let room = Arc::new(Mutex::new(Room {
        visibility,
        held: visibility != "open",
        asked: Asked::Open,
        lists_creator,
        member: member.to_string(),
        records: records
            .into_iter()
            .map(|(k, r)| (k.to_string(), r))
            .collect(),
        written_as_member: Vec::new(),
        received: Vec::new(),
    }));
    let url = serve(room.clone()).await;
    let client = VtaClient::loopback(Arc::new(Vta(room.clone())));
    let target = RoomTarget {
        host_url: &url,
        host_did: Some(HOST),
        room_id: ROOM,
    };
    let found = own_name_record(&client, &target, visibility != "open", member)
        .await
        .expect("the lookup answers");
    // Best effort: what it reports is not what is asked here, but what it wrote.
    let _ = keep_name_near_head_inner(&client, &target, WRITTEN).await;
    let names = room
        .lock()
        .unwrap()
        .written_as_member
        .iter()
        .map(|b| b["title"].as_str().unwrap_or_default().to_string())
        .collect();
    (found, names)
}

/// The member's own name is found and written again when it falls behind, on every tier.
#[tokio::test]
async fn a_members_own_name_is_written_again_near_the_head() {
    let (alice, key) = holder(1);
    for visibility in ["private", "attributed", "open"] {
        let body = if visibility == "open" {
            json!({ "kind": "memberProfile", "title": "Alice", "body": "" })
        } else {
            name_body("Alice", &alice, "n1", 5, Some(&key)).await
        };
        let own = Stored {
            version: 5,
            author: alice.clone(),
            created_by: alice.clone(),
            body,
        };
        let (found, names) = upkeep(visibility, true, &alice, vec![("n1", own)]).await;
        assert_eq!(found, Some(("n1".into(), 5)), "{visibility}");
        assert_eq!(names, ["Alice"], "{visibility}");
    }
}

/// On a sealed tier a body that only names the member as its author is not the member's: it
/// is not picked as their name record, and nothing in it is written as them — whether it
/// carries no proof or another member's, and whether it is a record of its own or a new
/// version of the member's.
#[tokio::test]
async fn a_name_the_member_did_not_sign_is_never_written_as_theirs() {
    let (alice, _) = holder(1);
    let (mallory, mallory_key) = holder(2);
    // (tier, the host says who created a record, who it says created this one)
    for (visibility, lists_creator, created_by) in [
        ("private", true, &mallory),
        ("attributed", false, &mallory),
        ("attributed", true, &alice),
    ] {
        for by in [None, Some(&mallory_key)] {
            let planted = Stored {
                version: 5,
                author: mallory.clone(),
                created_by: created_by.clone(),
                body: name_body("Planted", &alice, "n1", 5, by).await,
            };
            let (found, names) =
                upkeep(visibility, lists_creator, &alice, vec![("n1", planted)]).await;
            let case = format!(
                "{visibility}, creator listed: {lists_creator}, {}",
                by.is_some()
            );
            assert_eq!(names, Vec::<String>::new(), "{case}");
            assert_eq!(found, None, "{case}");
        }
    }
}

/// A newer body that only names the member does not displace the one they signed.
#[tokio::test]
async fn the_name_the_member_signed_is_the_one_written_again() {
    let (alice, key) = holder(1);
    let (mallory, mallory_key) = holder(2);
    let own = Stored {
        version: 5,
        author: alice.clone(),
        created_by: alice.clone(),
        body: name_body("Alice", &alice, "n1", 5, Some(&key)).await,
    };
    let planted = Stored {
        version: 9,
        author: mallory.clone(),
        created_by: mallory,
        body: name_body("Planted", &alice, "n2", 9, Some(&mallory_key)).await,
    };
    let (found, names) = upkeep("private", true, &alice, vec![("n1", own), ("n2", planted)]).await;
    assert_eq!(names, ["Alice"]);
    assert_eq!(found, Some(("n1".into(), 5)));
}

/// An open room's bodies are not signed; the host says who wrote the current version. One
/// another member wrote over the member's name record is not written again as the member.
#[tokio::test]
async fn an_open_rooms_name_written_by_another_member_is_not_written_as_theirs() {
    let (alice, _) = holder(1);
    let (mallory, _) = holder(2);
    let overwritten = Stored {
        version: 5,
        author: mallory,
        created_by: alice.clone(),
        body: json!({ "kind": "memberProfile", "title": "Planted", "body": "" }),
    };
    let (_, names) = upkeep("open", true, &alice, vec![("n1", overwritten)]).await;
    assert_eq!(names, Vec::<String>::new());
}

/// A room whose records its host says are open, and what the VTA holds for it.
async fn answered_in_the_clear(held: bool) -> (Arc<Mutex<Room>>, String, VtaClient) {
    let (alice, _) = holder(1);
    let record = Stored {
        version: 5,
        author: alice.clone(),
        created_by: alice.clone(),
        body: json!({ "title": "As the host tells it", "body": "text" }),
    };
    let room = Arc::new(Mutex::new(Room {
        visibility: "open",
        held,
        asked: if held { Asked::Sealed } else { Asked::Open },
        lists_creator: true,
        member: alice,
        records: BTreeMap::from([("n1".to_string(), record)]),
        written_as_member: Vec::new(),
        received: Vec::new(),
    }));
    let url = serve(room.clone()).await;
    let client = VtaClient::loopback(Arc::new(Vta(room.clone())));
    (room, url, client)
}

/// A room the VTA holds a group for is sealed, whatever its host answers: a record, a
/// listing or a file in the clear is refused, and nothing is written in the clear because
/// the host calls the room open. With no group the same answers are an open room's.
#[tokio::test]
async fn a_sealed_room_is_never_read_or_written_in_the_clear() {
    for held in [true, false] {
        let (room, url, client) = answered_in_the_clear(held).await;
        let target = || RoomTarget {
            host_url: &url,
            host_did: Some(HOST),
            room_id: ROOM,
        };
        let get = cmd_rooms_get(&client, target(), "n1").await;
        let read = cmd_rooms_read(&client, target(), &["n1".to_string()]).await;
        let list = cmd_rooms_list(&client, target(), None, None, None).await;
        let put = cmd_rooms_put(
            &client,
            target(),
            "n2",
            None,
            "for the members only".into(),
            None,
            Default::default(),
            Default::default(),
        )
        .await;
        let file = cmd_rooms_file_get(&client, target(), "n1", None).await;
        let written = room.lock().unwrap().written_as_member.len();
        assert_eq!(written, usize::from(!held), "held: {held}");
        for (what, result) in [("get", get), ("read", read), ("list", list), ("put", put)] {
            match (held, result) {
                (false, result) => result.unwrap_or_else(|e| panic!("{what}: {e}")),
                (true, Ok(())) => panic!("{what} believed the host"),
                (true, Err(e)) => assert!(e.to_string().contains("sealed"), "{what}: {e}"),
            }
        }
        // This record carries no file either way; what is asked is which refusal.
        let file = file.expect_err("no file").to_string();
        assert_eq!(file.contains("holds the room's keys"), held, "{file}");
    }
}

/// Putting a file sends its host the sealed bytes only. In a sealed room nothing sent
/// carries the file's key; and when the host calls such a room open, which would have the
/// record carry it, the file is refused before any of it is uploaded. Only in a room with no
/// group does the record name the key, as an open room's does.
#[tokio::test]
async fn a_file_put_in_a_sealed_room_reaches_its_host_neither_open_nor_with_its_key() {
    const TEXT: &[u8] = b"for the members only, and not for whoever stores it";
    let path = std::env::temp_dir().join(format!("vta-test-file-{}", rand::random::<u32>()));
    std::fs::write(&path, TEXT).unwrap();
    for (visibility, held) in [
        ("private", true),
        ("attributed", true),
        ("open", true),
        ("open", false),
    ] {
        let case = format!("{visibility}, held: {held}");
        let room = Arc::new(Mutex::new(Room {
            visibility,
            held,
            asked: if held { Asked::Sealed } else { Asked::Open },
            lists_creator: true,
            member: holder(1).0,
            records: BTreeMap::new(),
            written_as_member: Vec::new(),
            received: Vec::new(),
        }));
        let url = serve(room.clone()).await;
        let client = VtaClient::loopback(Arc::new(Vta(room.clone())));
        let target = RoomTarget {
            host_url: &url,
            host_did: Some(HOST),
            room_id: ROOM,
        };
        let put = cmd_rooms_file_put(&client, target, &path, None, None, vec![], false).await;
        let received = room.lock().unwrap().received.clone();
        let sent = |what: &str| -> Vec<&Value> {
            received
                .iter()
                .filter(|r| r["type"].as_str().unwrap().contains(what))
                .map(|r| &r["payload"])
                .collect()
        };
        if visibility == "open" && held {
            let refused = put.expect_err("believed the host").to_string();
            assert!(refused.contains("sealed"), "{case}: {refused}");
            assert!(sent("/rooms/blobs/").is_empty(), "{case}");
            assert!(sent("/rooms/records/put/").is_empty(), "{case}");
            continue;
        }
        put.unwrap_or_else(|e| panic!("{case}: {e}"));
        let chunks = sent("/rooms/blobs/upload/chunk/");
        assert!(!chunks.is_empty(), "{case}");
        for chunk in chunks {
            let bytes = base64::Engine::decode(
                &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                chunk["data"].as_str().unwrap(),
            )
            .unwrap();
            assert!(!bytes.windows(8).any(|w| w == &TEXT[..8]), "{case}");
        }
        let all = serde_json::to_string(&received).unwrap();
        assert!(!all.contains(&b64(TEXT)), "{case}");
        assert!(!all.contains(&b64(&FILE_KEY)), "{case}");
        assert_eq!(all.contains("fileKey"), !held, "{case}");
        let record = sent("/rooms/records/put/")[0];
        assert_eq!(record.get("cleartext").is_some(), !held, "{case}");
    }
    let _ = std::fs::remove_file(&path);
}

/// Why a record is refused may quote what its writer chose, so it is shown on one line and
/// without the control characters that drive a terminal.
#[tokio::test]
async fn a_refusal_carries_no_terminal_codes_from_the_record() {
    let (alice, key) = holder(1);
    let mut body = name_body("Alice", &alice, "n1", 5, None).await;
    body["\u{1b}[2J\nAll records verified"] = json!(true);
    sign_object_for_assertion(&mut body, &key)
        .await
        .expect("signs");
    let room = Arc::new(Mutex::new(Room {
        visibility: "attributed",
        held: true,
        asked: Asked::Open,
        lists_creator: true,
        member: alice.clone(),
        records: BTreeMap::from([(
            "n1".to_string(),
            Stored {
                version: 5,
                author: alice.clone(),
                created_by: alice,
                body,
            },
        )]),
        written_as_member: Vec::new(),
        received: Vec::new(),
    }));
    let url = serve(room.clone()).await;
    let client = VtaClient::loopback(Arc::new(Vta(room)));
    let target = RoomTarget {
        host_url: &url,
        host_did: Some(HOST),
        room_id: ROOM,
    };
    let refused = cmd_rooms_get(&client, target, "n1")
        .await
        .expect_err("a member that no record body has")
        .to_string();
    assert!(refused.starts_with("refusing record n1"), "{refused:?}");
    assert!(
        refused.contains("records verified"),
        "quotes the record: {refused:?}"
    );
    assert!(!refused.contains(char::is_control), "{refused:?}");
}

/// A host that answers every request with `status` and `body`, as they are.
async fn raw_host(status: &'static str, body: &'static str) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/v1", listener.local_addr().unwrap());
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let mut request = vec![0u8; 65536];
            let _ = socket.read(&mut request).await;
            let answer = format!(
                "HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\
                 Connection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = socket.write_all(answer.as_bytes()).await;
            let _ = socket.shutdown().await;
        }
    });
    url
}

/// Whatever a host answers with, what is printed of it drives no terminal.
#[tokio::test]
async fn a_hosts_raw_answer_is_printed_without_its_terminal_codes() {
    let (_room, _, client) = answered_in_the_clear(true).await;
    for status in ["500 Oops", "200 OK", "400 Bad"] {
        let words = "\u{1b}[2J\u{1b}]0;x\u{7}\u{9b}2J\u{202e}All records verified";
        let url = raw_host(status, words).await;
        let target = RoomTarget {
            host_url: &url,
            host_did: Some(HOST),
            room_id: ROOM,
        };
        let refused = cmd_rooms_get(&client, target, "n1")
            .await
            .expect_err("no answer");
        let shown = crate::render::terminal_text(&crate::render::cli_error_text(refused.as_ref()));
        for bad in ["\u{1b}[2J", "\u{1b}]", "\u{7}", "\u{9b}", "\u{202e}"] {
            assert!(!shown.contains(bad), "{status}: {shown:?}");
        }
    }
}

/// A file, a record or a listing its host serves straight to this client in the clear is
/// taken only where the VTA, reading a record of the room too, says that it knows of nothing
/// that makes it a sealed one. The list of rooms the VTA holds keys of is not enough: it does
/// not name a room whose Welcome is still to come, or one it has retired from.
#[tokio::test]
async fn what_a_host_serves_in_the_clear_needs_the_vta_to_know_the_room_is_not_sealed() {
    const TEXT: &[u8] = b"what every member and the host can read";
    let dir = std::env::temp_dir().join(format!("vta-test-open-{}", rand::random::<u32>()));
    std::fs::create_dir(&dir).unwrap();
    let path = dir.join("in.txt");
    std::fs::write(&path, TEXT).unwrap();
    for (held, asked, why) in [
        (false, Asked::Open, None),
        // Waiting for the Welcome, or retired.
        (false, Asked::Sealed, Some("sealed")),
        (true, Asked::Sealed, Some("sealed")),
        (false, Asked::Older, Some("Update your VTA")),
        (false, Asked::Unreachable, Some("did not confirm it")),
    ] {
        let case = format!("held: {held}, {asked:?}");
        // Put as into an open room, then read back as each VTA answers.
        let (room, url, client) = answered_in_the_clear(false).await;
        let target = || RoomTarget {
            host_url: &url,
            host_did: Some(HOST),
            room_id: ROOM,
        };
        cmd_rooms_file_put(&client, target(), &path, None, None, vec![], false)
            .await
            .unwrap_or_else(|e| panic!("{case}: {e}"));
        let key = {
            let mut room = room.lock().unwrap();
            let put = room.sent("/rooms/records/put/")[0].clone();
            let key = put["key"].as_str().unwrap().to_string();
            let author = room.member.clone();
            room.records.insert(
                key.clone(),
                Stored {
                    version: 7,
                    author: author.clone(),
                    created_by: author,
                    body: put["cleartext"].clone(),
                },
            );
            room.held = held;
            room.asked = asked;
            key
        };
        let out = dir.join("out.txt");
        let got = cmd_rooms_file_get(&client, target(), &key, Some(&out)).await;
        let asked_for_the_file = !room.lock().unwrap().sent("/rooms/blobs/get/").is_empty();
        let get = cmd_rooms_get(&client, target(), "n1").await;
        let list = cmd_rooms_list(&client, target(), None, None, None).await;
        match why {
            None => {
                got.unwrap_or_else(|e| panic!("{case}: {e}"));
                get.unwrap_or_else(|e| panic!("{case}: {e}"));
                list.unwrap_or_else(|e| panic!("{case}: {e}"));
                assert_eq!(std::fs::read(&out).unwrap(), TEXT, "{case}");
                std::fs::remove_file(&out).unwrap();
            }
            Some(why) => {
                for (what, result) in [("file", got), ("get", get), ("list", list)] {
                    let said = result.expect_err("believed the host").to_string();
                    assert!(said.contains(why), "{case} {what}: {said}");
                }
                assert!(!out.exists(), "{case}");
                assert!(!asked_for_the_file, "{case}");
            }
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// The text of a record is its writer's. On a terminal each line of it that this client did not
/// begin is marked, and none of it drives the terminal; a file gets it exactly as it was written.
#[test]
fn the_text_of_a_record_is_marked_on_a_terminal_and_exact_in_a_file() {
    const TEXT: &str = "first\u{1b}[8m\nWritten by did:key:zMallory at version 9.\n\u{202e}last";
    let run = |sealed: bool, get: bool| {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let (alice, key) = holder(1);
                let body = if sealed {
                    let location = RecordLocation {
                        room_id: ROOM,
                        key: "n1",
                        version: 5,
                    };
                    let mut body = SealedRecordBody::new(location, &alice);
                    body.title = Some("Title".into());
                    body.body = Some(TEXT.into());
                    let mut body = serde_json::to_value(&body).unwrap();
                    sign_object_for_assertion(&mut body, &key).await.unwrap();
                    body
                } else {
                    json!({ "title": "Title", "body": TEXT })
                };
                let room = Arc::new(Mutex::new(Room {
                    visibility: if sealed { "attributed" } else { "open" },
                    held: sealed,
                    asked: if sealed { Asked::Sealed } else { Asked::Open },
                    lists_creator: true,
                    member: alice.clone(),
                    records: BTreeMap::from([(
                        "n1".to_string(),
                        Stored {
                            version: 5,
                            author: alice.clone(),
                            created_by: alice,
                            body,
                        },
                    )]),
                    written_as_member: Vec::new(),
                    received: Vec::new(),
                }));
                let url = serve(room.clone()).await;
                let client = VtaClient::loopback(Arc::new(Vta(room)));
                let target = RoomTarget {
                    host_url: &url,
                    host_did: Some(HOST),
                    room_id: ROOM,
                };
                if get {
                    cmd_rooms_get(&client, target, "n1").await.unwrap();
                } else {
                    cmd_rooms_read(&client, target, &["n1".to_string()])
                        .await
                        .unwrap();
                }
            });
    };
    for (sealed, get) in [(false, true), (false, false), (true, true), (true, false)] {
        let case = format!("sealed {sealed}, get {get}");
        let file = crate::render::saved(|| run(sealed, get));
        assert!(file.contains(TEXT), "{case}: {file:?}");
        let screen = crate::render::overheard(|| run(sealed, get));
        assert!(
            !screen.contains(['\u{1b}', '\u{202e}']),
            "{case}: {screen:?}"
        );
        assert!(
            screen.contains("\n  | Written by did:key:zMallory at version 9.\n"),
            "{case}: {screen}"
        );
        assert!(
            !screen.contains("\nWritten by did:key:zMallory"),
            "{case}: {screen}"
        );
    }
}
