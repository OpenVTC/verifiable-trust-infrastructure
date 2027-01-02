//! Rooms the community owns (`docs/05-design-notes/data-rooms-files.md` §8.4):
//! `vtc/rooms/community/create/0.4`, `vtc/rooms/community/{list,get,update}/0.3`,
//! `vtc/rooms/community/members/{add,list}/0.1`, `vtc/rooms/community/members/remove/0.2` and `vtc/rooms/offers/list/{0.1,0.2}`
//! and `vtc/rooms/offers/accept/0.1`, driven through the signed-document door as an
//! administrator's and a member's clients do.
//!
//! The community's VTA is a stand-in that keeps a real room key: it signs the room's
//! membership and authority credentials as a real VTA would, so the credentials an offer
//! hands a member are ones this community, **as the room's host**, then honours — the
//! owner's record never consulted. What it does not do is run MLS: a Welcome is an opaque
//! token, which is all this community ever sees of one.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use std::time::SystemTime;

use async_trait::async_trait;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use dtg_credentials::{DTGCredential, IssuerScope};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;
use trust_tasks_rs::TrustTask;
use vti_rooms_dtg::test_support::Party;

use vtc_service::acl::{AdminAuthority, VtcRole};
use vtc_service::config::CommunityRoomsConfig;
use vtc_service::members::{Member, store_member};
use vtc_service::rooms::community::codes::*;
use vtc_service::rooms::vta_storage::{PeerError, VtaChannel};
use vtc_service::test_support::{TEST_VTC_DID, TestVtc};

use crate::common::second_party::Gesturer;
use crate::common::signed::{error_code, post, seed_role, signed};

const RP_ORIGIN: &str = "https://vtc.example.com";
const CREATE: &str = "https://trusttasks.org/spec/vtc/rooms/community/create/0.4";
const LIST: &str = "https://trusttasks.org/spec/vtc/rooms/community/list/0.3";
const GET: &str = "https://trusttasks.org/spec/vtc/rooms/community/get/0.3";
const ADD: &str = "https://trusttasks.org/spec/vtc/rooms/community/members/add/0.2";
const REMOVE: &str = "https://trusttasks.org/spec/vtc/rooms/community/members/remove/0.2";
const MEMBERS: &str = "https://trusttasks.org/spec/vtc/rooms/community/members/list/0.1";
const OFFERS: &str = "https://trusttasks.org/spec/vtc/rooms/offers/list/0.4";
const UPDATE: &str = "https://trusttasks.org/spec/vtc/rooms/community/update/0.3";
const ACCEPT: &str = "https://trusttasks.org/spec/vtc/rooms/offers/accept/0.1";
const MEMBERSHIPS: &str = "https://trusttasks.org/spec/vtc/rooms/memberships/list/0.1";

const MINT: &str = "https://trusttasks.org/spec/vta/webvh/dids/create/1.2";
const GROUP_CREATE: &str = "https://trusttasks.org/spec/rooms/owner/group/create/0.1";
const GROUP_ADD: &str = "https://trusttasks.org/spec/rooms/owner/group/add/0.3";
const GROUP_REMOVE: &str = "https://trusttasks.org/spec/rooms/owner/group/remove/0.4";
const OWNER_REVOKE: &str = "https://trusttasks.org/spec/rooms/owner/revoke/0.1";
const INVITE: &str = "https://trusttasks.org/spec/rooms/owner/invite/0.1";
const ISSUE_MEMBERSHIP: &str = "https://trusttasks.org/spec/rooms/owner/issue-membership/0.1";
const ISSUE_AUTHORITY: &str = "https://trusttasks.org/spec/rooms/owner/issue-authority/0.2";
const RECEIVE: &str = "https://trusttasks.org/spec/vault/credentials/receive/0.1";
const PROFILE_READ: &str = "https://trusttasks.org/spec/rooms/keys/profile/read/0.1";
const PROFILE_WRITE: &str = "https://trusttasks.org/spec/rooms/keys/profile/write/0.1";
const OWNER_RETIRE: &str = "https://trusttasks.org/spec/rooms/owner/retire/0.1";
const GET_V4: &str = "https://trusttasks.org/spec/vtc/rooms/community/get/0.4";
const LIST_V4: &str = "https://trusttasks.org/spec/vtc/rooms/community/list/0.4";
const MEMBERS_V2: &str = "https://trusttasks.org/spec/vtc/rooms/community/members/list/0.2";
const MEMBERSHIPS_V2: &str = "https://trusttasks.org/spec/vtc/rooms/memberships/list/0.2";
const ARCHIVE: &str = "https://trusttasks.org/spec/vtc/rooms/community/archive/0.1";
const UNARCHIVE: &str = "https://trusttasks.org/spec/vtc/rooms/community/unarchive/0.1";
const REMOVE_ROOM: &str = "https://trusttasks.org/spec/vtc/rooms/community/remove/0.1";
const CANCEL_REMOVAL: &str = "https://trusttasks.org/spec/vtc/rooms/community/removal/cancel/0.1";
const CREATE_V5: &str = "https://trusttasks.org/spec/vtc/rooms/community/create/0.5";
const GET_V5: &str = "https://trusttasks.org/spec/vtc/rooms/community/get/0.5";
const UPDATE_V4: &str = "https://trusttasks.org/spec/vtc/rooms/community/update/0.4";
const CREATE_V6: &str = "https://trusttasks.org/spec/vtc/rooms/community/create/0.6";
const GET_V6: &str = "https://trusttasks.org/spec/vtc/rooms/community/get/0.6";
const UPDATE_V5: &str = "https://trusttasks.org/spec/vtc/rooms/community/update/0.5";

/// A `trust-task-error` reply's code — the census reads witnesses by this name.
fn tt_error_code(doc: &Value) -> Option<&str> {
    error_code(doc)
}

// ─── the community's VTA, standing in ───────────────────────────────────

/// What the stand-in does with the next request of a type.
#[derive(Clone)]
enum Script {
    /// No answer: the outcome is unknown.
    Silent,
    /// A refusal with this code.
    Refuse(&'static str),
    /// Serve the request — its effect happens — and then lose the answer.
    ServeThenSilent,
    /// Serve the request, with this `ext` in the answer.
    ServeWithExt(Value),
    /// A refusal with this whole error payload.
    RefuseAs(Value),
    /// Serve the request, and answer once told to: says when it was asked, then waits.
    ServeWhenTold {
        asked: Arc<tokio::sync::Notify>,
        answer: Arc<tokio::sync::Notify>,
    },
}

#[derive(Default)]
struct VtaState {
    /// Every request, in order: its type and payload.
    calls: Vec<(String, Value)>,
    /// The key of each room this VTA minted, by the room's DID.
    rooms: HashMap<String, Party>,
    /// Each sealed room's group: its members and its room epoch.
    groups: HashMap<String, (Vec<String>, u64)>,
    /// What to do with the next request of a type, instead of serving it.
    scripted: HashMap<String, Script>,
    /// Answer a serverless mint with this log.
    serverless_log: Option<String>,
    /// The last admission applied per room — member, KeyPackage, epoch, Welcome — as
    /// `rooms/owner/group/add/0.3` item 8 keeps it until the room's next advance.
    admitted: HashMap<String, (String, String, u64, String)>,
    /// Each room's profile as the stand-in holds it — what `rooms/keys/profile/write`
    /// last wrote, or what a test set as a curator's edit in the room.
    profiles: HashMap<String, Value>,
    /// The community's revocation keyspace — where a list this VTA signs lands, standing in
    /// for its `rooms/revocations/put` to the community as the room's host.
    host: Option<vti_common::store::KeyspaceHandle>,
    /// Issue credentials valid from now rather than a minute ago — as the VTA does — so a
    /// test can tell what was issued after a withdrawal from what was issued before it.
    issue_from_now: bool,
    /// The community's router and a room identity's log path, read at each
    /// `rooms/owner/retire` — whether the log was still served when the VTA was asked (#3179).
    log_probe: Option<(axum::Router, String)>,
    log_served_at_retire: Vec<bool>,
    /// The community's host records, read at each `rooms/owner/retire`.
    host_rooms: Option<vti_common::store::KeyspaceHandle>,
    /// Whether the room's host record was still held at each `rooms/owner/retire`.
    host_held_at_retire: Vec<bool>,
    /// The rooms minted serverless.
    serverless_rooms: std::collections::HashSet<String>,
    /// Each retired room's answer, as the VTA's record keeps it: a repeat answers it again
    /// (`rooms/owner/retire/0.1`'s Repeats rule).
    retired: HashMap<String, Value>,
    /// A hosted room's deactivation not yet accepted by its hosting service.
    retire_unpublished: bool,
    /// The real `did:webvh` log a test has this community serve for a room, and the key
    /// that may update it: a serverless room's deactivation is then signed over it as the
    /// VTA's `deactivate` signs it. Without one, the stand-in answers [`DEACTIVATING_ENTRY`],
    /// which verifies against no log.
    room_logs: HashMap<String, (Vec<String>, didwebvh_rs::prelude::Secret)>,
    /// Answer a deactivating entry from another identity's log: signed, but not this log's.
    forge_deactivation: bool,
}

#[derive(Clone, Default)]
struct FakeVta(Arc<Mutex<VtaState>>);

impl FakeVta {
    fn script(&self, type_uri: &str, s: Script) {
        self.0
            .lock()
            .unwrap()
            .scripted
            .insert(type_uri.to_string(), s);
    }

    fn calls(&self) -> Vec<(String, Value)> {
        self.0.lock().unwrap().calls.clone()
    }

    fn types_called(&self) -> Vec<String> {
        self.calls().into_iter().map(|(t, _)| t).collect()
    }

    fn clear_calls(&self) {
        self.0.lock().unwrap().calls.clear();
    }

    fn room_key(&self, room: &str) -> Party {
        let st = self.0.lock().unwrap();
        let p = st.rooms.get(room).expect("a room this VTA minted");
        Party {
            did: p.did.clone(),
            secret_multibase: p.secret_multibase.clone(),
            secret: p.secret.clone(),
        }
    }

    fn group(&self, room: &str) -> Option<(Vec<String>, u64)> {
        self.0.lock().unwrap().groups.get(room).cloned()
    }

    async fn credential(
        room: &Party,
        kind: &str,
        subject: &str,
        payload: &Value,
        from_now: bool,
    ) -> String {
        let now = SystemTime::now();
        let from = if from_now {
            now
        } else {
            now - vtc_service::clock::minutes(1)
        };
        let until = payload["validUntil"]
            .as_str()
            .and_then(|v| affinidi_time::parse_rfc3339(v).ok())
            .unwrap_or(now + vtc_service::clock::days(30));
        let mut c = match kind {
            "membership" => DTGCredential::new_vmc(
                room.did.clone(),
                dtg_credentials::IssuerScope::Public,
                subject.to_string(),
                from,
                Some(until),
                false,
            ),
            "authority" => DTGCredential::new_vac(
                room.did.clone(),
                IssuerScope::Public,
                subject.to_string(),
                room.did.clone(),
                payload["actions"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|a| a.as_str().unwrap().to_string())
                    .collect(),
                from,
                until,
            )
            .expect("a VAC"),
            _ => DTGCredential::new_vic(
                room.did.clone(),
                IssuerScope::Public,
                subject.to_string(),
                from,
                Some(until),
            ),
        };
        c.sign(&room.secret, None).await.expect("sign");
        serde_json::to_string(&c).unwrap()
    }

    fn profile(&self, room: &str) -> Option<Value> {
        self.0.lock().unwrap().profiles.get(room).cloned()
    }

    fn set_profile(&self, room: &str, profile: Value) {
        self.0
            .lock()
            .unwrap()
            .profiles
            .insert(room.to_string(), profile);
    }

    /// Sign the room's next list withdrawing `subject`, as the room, and put it in force at
    /// the community (the room's host). Returns the list, its head and the `revokedAt`.
    async fn withdraw(&self, room_id: &str, subject: &str) -> (Value, Value, String) {
        let now = vti_rooms::clock::now();
        self.withdraw_entries(
            room_id,
            vec![vti_rooms::revocation::Entry::Subject {
                subject: subject.to_string(),
                revoked_at: now,
                until: None,
            }],
            now,
        )
        .await
    }

    /// Sign the room's next list carrying `entries`, as the room, and put it in force at the
    /// community (the room's host).
    async fn withdraw_entries(
        &self,
        room_id: &str,
        entries: Vec<vti_rooms::revocation::Entry>,
        now: std::time::SystemTime,
    ) -> (Value, Value, String) {
        use vti_rooms::revocation::{HeldList, RevocationList, held, next_unsigned, store};
        let room = self.room_key(room_id);
        let host = self
            .0
            .lock()
            .unwrap()
            .host
            .clone()
            .expect("a host keyspace");
        let current = held(&host, room_id)
            .await
            .unwrap()
            .map(|h| RevocationList::parse(&h.list, room_id).unwrap());
        let unsigned = next_unsigned(room_id, current.as_ref(), &entries, now);
        let list = vti_rooms_dtg::test_support::sign_as(&room, unsigned).await;
        store(
            &host,
            room_id,
            &HeldList {
                list: list.clone(),
                in_force_at: now,
            },
        )
        .await
        .unwrap();
        let head = RevocationList::parse(&list, room_id)
            .unwrap()
            .head()
            .to_wire();
        (list, head, vti_rooms::revocation::rfc3339(now))
    }

    async fn serve(&self, type_uri: &str, p: &Value) -> Result<Value, (&'static str, String)> {
        match type_uri {
            OWNER_REVOKE => {
                use vti_rooms::revocation::Entry;
                let room = p["roomId"].as_str().unwrap();
                let now = vti_rooms::clock::now();
                let entries: Vec<Entry> = p["withdraw"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|w| match w["kind"].as_str() {
                        Some("room") => Entry::Room {
                            revoked_at: now,
                            until: None,
                        },
                        _ => Entry::Subject {
                            subject: w["subject"].as_str().unwrap().to_string(),
                            revoked_at: now,
                            until: None,
                        },
                    })
                    .collect();
                let (list, head, _) = self.withdraw_entries(room, entries, now).await;
                Ok(json!({
                    "roomId": room, "list": list, "head": head,
                    "deliveries": [{
                        "host": p["hosts"][0], "outcome": "accepted", "head": head,
                        "inForceAt": vtc_service::clock::secs(SystemTime::now()),
                    }],
                }))
            }
            // An attributed room's removal: it names the room's signing key.
            GROUP_REMOVE if p.get("signingKeyId").is_some() => {
                let room = p["roomId"].as_str().unwrap().to_string();
                let member = p["member"].as_str().unwrap().to_string();
                if !self.group(&room).is_some_and(|(m, _)| m.contains(&member)) {
                    return Err(("rooms/owner/group/remove:notMember", "no leaf".into()));
                }
                // Withdraw first, then advance.
                let (_, head, revoked_at) = self.withdraw(&room, &member).await;
                let mut st = self.0.lock().unwrap();
                st.admitted.remove(&room);
                let group = st.groups.get_mut(&room).expect("a group");
                group.0.retain(|m| *m != member);
                group.1 += 1;
                Ok(json!({
                    "roomId": room, "member": member, "withdrawn": true, "revocation": head,
                    "revokedAt": revoked_at, "epoch": group.1,
                }))
            }
            PROFILE_READ => {
                let room = p["roomId"].as_str().unwrap_or_default().to_string();
                Ok(match self.profile(&room) {
                    Some(profile) => json!({
                        "roomId": room, "status": "found", "profile": profile,
                        "author": TEST_VTC_DID, "issuedAt": "2026-10-16T09:00:00Z",
                        "epoch": 1, "version": 3, "stale": false,
                        "searched": { "fromEpoch": 1, "toEpoch": 1 },
                        "verification": { "trace": "verified", "priorRoots": "noneHeld" },
                    }),
                    None => json!({ "roomId": room, "status": "absent" }),
                })
            }
            PROFILE_WRITE => {
                let room = p["roomId"].as_str().unwrap_or_default().to_string();
                self.set_profile(&room, p["profile"].clone());
                Ok(json!({
                    "roomId": room, "outcome": "written", "key": "Qm4c8XkR2pVt7sLw0aJbYg",
                    "version": 4, "epoch": 1,
                }))
            }
            MINT => {
                let room = Party::new();
                let did = room.did.clone();
                let mut st = self.0.lock().unwrap();
                st.rooms.insert(did.clone(), room);
                let mut answer = json!({
                    "did": did,
                    "contextId": p["contextId"],
                    "scid": "QmScid",
                    "portable": true,
                    "signingKeyId": format!("{did}#key-1"),
                    "kaKeyId": format!("{did}#key-2"),
                    "preRotationKeyCount": 0,
                    "createdAt": vtc_service::clock::rfc3339_offset(SystemTime::now()),
                });
                match st.serverless_log.clone() {
                    Some(log) if p.get("url").is_some() => {
                        answer["serverless"] = json!(true);
                        answer["logEntry"] = json!(log);
                        st.serverless_rooms.insert(did.clone());
                    }
                    _ => answer["serverId"] = p["serverId"].clone(),
                }
                Ok(answer)
            }
            GROUP_CREATE => {
                let room = p["roomId"].as_str().unwrap().to_string();
                let member = p["member"].as_str().unwrap().to_string();
                self.0
                    .lock()
                    .unwrap()
                    .groups
                    .insert(room.clone(), (vec![member], 1));
                Ok(json!({ "roomId": room, "epoch": 1 }))
            }
            ISSUE_MEMBERSHIP | ISSUE_AUTHORITY | INVITE => {
                let room = self.room_key(p["roomId"].as_str().unwrap());
                let subject = p["subject"].as_str().unwrap();
                let kind = match type_uri {
                    ISSUE_MEMBERSHIP => "membership",
                    ISSUE_AUTHORITY => "authority",
                    _ => "invitation",
                };
                let from_now = self.0.lock().unwrap().issue_from_now;
                let credential = Self::credential(&room, kind, subject, p, from_now).await;
                Ok(json!({
                    "credential": credential,
                    "credentialId": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
                }))
            }
            RECEIVE => Ok(json!({
                "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
                "types": ["VerifiableCredential"],
                "status": "valid",
            })),
            GROUP_ADD => {
                let room = p["roomId"].as_str().unwrap().to_string();
                let member = p["member"].as_str().unwrap().to_string();
                let key_package = p["keyPackage"].as_str().unwrap_or_default().to_string();
                let mut st = self.0.lock().unwrap();
                if key_package == "bm90LWEta2V5LXBhY2thZ2U" {
                    return Err((
                        "rooms/owner/group/add:keyPackageInvalid",
                        "the KeyPackage cannot admit the member".into(),
                    ));
                }
                let kept = st.admitted.get(&room).cloned();
                let group = st.groups.get_mut(&room).expect("a group");
                if group.0.contains(&member) {
                    // Item 8: the identical request is answered with the kept Welcome.
                    return match kept {
                        Some((m, kp, epoch, welcome)) if m == member && kp == key_package => {
                            Ok(json!({
                                "roomId": room, "member": member, "epoch": epoch,
                                "welcome": welcome,
                            }))
                        }
                        _ => Err((
                            "rooms/owner/group/add:alreadyMember",
                            "already has a leaf".into(),
                        )),
                    };
                }
                group.0.push(member.clone());
                group.1 += 1;
                let (epoch, welcome) = (group.1, format!("V2VsY29tZQ-{}", group.1));
                st.admitted.insert(
                    room.clone(),
                    (member.clone(), key_package, epoch, welcome.clone()),
                );
                Ok(json!({
                    "roomId": room,
                    "member": member,
                    "epoch": epoch,
                    "welcome": welcome,
                }))
            }
            // A private room's removal: the group alone, nothing withdrawn.
            GROUP_REMOVE => {
                let room = p["roomId"].as_str().unwrap().to_string();
                let member = p["member"].as_str().unwrap().to_string();
                let mut st = self.0.lock().unwrap();
                let group = st.groups.get_mut(&room).expect("a group");
                let Some(at) = group.0.iter().position(|m| *m == member) else {
                    return Err(("rooms/owner/group/remove:notMember", "no leaf".into()));
                };
                group.0.remove(at);
                // The next advance ends the kept admission (add 0.2 item 8).
                st.admitted.remove(&room);
                let group = st.groups.get_mut(&room).expect("a group");
                group.1 += 1;
                Ok(json!({
                    "roomId": room, "member": member, "withdrawn": false, "epoch": group.1,
                }))
            }
            OWNER_RETIRE => {
                let room = p["roomId"].as_str().unwrap().to_string();
                let probe = self.0.lock().unwrap().log_probe.clone();
                if let Some((router, path)) = probe {
                    let res = router
                        .oneshot(Request::get(&path).body(Body::empty()).unwrap())
                        .await
                        .unwrap();
                    self.0
                        .lock()
                        .unwrap()
                        .log_served_at_retire
                        .push(res.status() == StatusCode::OK);
                }
                let host_rooms = self.0.lock().unwrap().host_rooms.clone();
                if let Some(host) = &host_rooms {
                    let held = vti_rooms::storage::get_room(host, &room).await.is_ok();
                    self.0.lock().unwrap().host_held_at_retire.push(held);
                }
                if let Some(kept) = self.0.lock().unwrap().retired.get(&room).cloned() {
                    return Ok(kept);
                }
                let (real, forge) = {
                    let st = self.0.lock().unwrap();
                    (st.room_logs.get(&room).cloned(), st.forge_deactivation)
                };
                let entry = match real {
                    Some(_) if forge => {
                        let (_, key, other) = real_room_log().await;
                        deactivating_entry(&other, &key).await
                    }
                    Some((lines, key)) => deactivating_entry(&lines, &key).await,
                    None => DEACTIVATING_ENTRY.to_string(),
                };
                let now = vti_rooms::clock::now();
                let (list, head, _) = self
                    .withdraw_entries(
                        &room,
                        vec![vti_rooms::revocation::Entry::Room {
                            revoked_at: now,
                            until: None,
                        }],
                        now,
                    )
                    .await;
                let mut st = self.0.lock().unwrap();
                let serverless = st.serverless_rooms.contains(&room);
                let mut deactivation = json!({
                    "method": "webvh",
                    "serverless": serverless,
                    "published": !serverless && !st.retire_unpublished,
                });
                if serverless {
                    deactivation["logEntry"] = json!(entry);
                }
                let answer = json!({
                    "roomId": room,
                    "retiredAt": vtc_service::clock::secs(SystemTime::now()),
                    "list": list,
                    "head": head,
                    "deliveries": [{
                        "host": p["hosts"][0], "outcome": "accepted", "head": head,
                        "inForceAt": vtc_service::clock::secs(SystemTime::now()),
                    }],
                    "deactivation": deactivation,
                });
                st.retired.insert(room.clone(), answer.clone());
                st.rooms.remove(&room);
                Ok(answer)
            }
            other => Err(("unsupportedType", format!("{other} is not served here"))),
        }
    }
}

fn reply(type_uri: &str, payload: Value) -> TrustTask<Value> {
    serde_json::from_value(json!({
        "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        "type": type_uri,
        "threadId": "urn:uuid:00000000-0000-4000-8000-000000000001",
        "issuer": "did:example:community-vta",
        "recipient": TEST_VTC_DID,
        "issuedAt": vtc_service::clock::rfc3339_offset(SystemTime::now()),
        "payload": payload,
    }))
    .unwrap()
}

#[async_trait]
impl VtaChannel for FakeVta {
    async fn exchange(
        &self,
        type_uri: &str,
        payload: &Value,
        _timeout: Duration,
    ) -> Result<TrustTask<Value>, PeerError> {
        let scripted = {
            let mut st = self.0.lock().unwrap();
            st.calls.push((type_uri.to_string(), payload.clone()));
            st.scripted.remove(type_uri)
        };
        match scripted {
            Some(Script::Silent) => {
                return Err(PeerError::Transient("no answer within the timeout".into()));
            }
            Some(Script::Refuse(code)) => {
                return Ok(reply(
                    "https://trusttasks.org/spec/trust-task-error/0.5",
                    json!({ "code": code, "message": "refused by the stand-in" }),
                ));
            }
            Some(Script::ServeThenSilent) => {
                let _ = self.serve(type_uri, payload).await;
                return Err(PeerError::Transient("the answer was lost".into()));
            }
            Some(Script::ServeWhenTold { asked, answer }) => {
                asked.notify_one();
                answer.notified().await;
            }
            Some(Script::RefuseAs(error)) => {
                return Ok(reply(
                    "https://trusttasks.org/spec/trust-task-error/0.5",
                    error,
                ));
            }
            Some(Script::ServeWithExt(ext)) => {
                return Ok(match self.serve(type_uri, payload).await {
                    Ok(mut answer) => {
                        answer["ext"] = ext;
                        reply(&format!("{type_uri}#response"), answer)
                    }
                    Err((code, message)) => reply(
                        "https://trusttasks.org/spec/trust-task-error/0.5",
                        json!({ "code": code, "message": message }),
                    ),
                });
            }
            None => {}
        }
        Ok(match self.serve(type_uri, payload).await {
            Ok(answer) => reply(&format!("{type_uri}#response"), answer),
            Err((code, message)) => reply(
                "https://trusttasks.org/spec/trust-task-error/0.5",
                json!({ "code": code, "message": message }),
            ),
        })
    }
}

// ─── the community ──────────────────────────────────────────────────────

struct Fixture {
    vtc: TestVtc,
    vta: FakeVta,
    gesturer: Gesturer,
    admin: Party,
}

fn config() -> CommunityRoomsConfig {
    CommunityRoomsConfig {
        context: "vtc".into(),
        webvh_server: Some("hosting".into()),
        mediator_did: Some("did:example:mediator".into()),
        authority_valid_days: None,
        authority_renew_within_days: None,
        removal_grace_days: None,
        removal_minimum_grace_days: Some(0),
    }
}

async fn fixture_with(
    community: Option<CommunityRoomsConfig>,
    with_vta: bool,
    serverless_log: Option<&str>,
) -> Fixture {
    let vta = FakeVta::default();
    vta.0.lock().unwrap().serverless_log = serverless_log.map(str::to_string);
    let mut builder = TestVtc::builder()
        .vtc_did(TEST_VTC_DID)
        .with_public_url(RP_ORIGIN)
        .with_signers(true)
        .with_audit(true);
    if let Some(c) = community {
        builder = builder.with_community_rooms(c);
    }
    if with_vta {
        builder = builder.with_community_key_holder(Arc::new(vta.clone()));
    }
    let vtc = builder.build().await;
    vta.0.lock().unwrap().host = Some(vtc.state.room_revocations_ks.clone());
    vta.0.lock().unwrap().host_rooms = Some(vtc.state.rooms_ks.clone());
    vtc_service::policy::default::install_defaults(
        &vtc.state.policies_ks,
        &vtc.state.active_policies_ks,
    )
    .await
    .unwrap();
    let mut gesturer = Gesturer::new();
    let admin = crate::common::signed::admin(&vtc).await;
    gesturer.enrol(&vtc, &admin.did).await;
    Fixture {
        vtc,
        vta,
        gesturer,
        admin,
    }
}

async fn fixture() -> Fixture {
    fixture_with(Some(config()), true, None).await
}

/// An active member of the community: an ACL entry of role `member` and a member record.
async fn member(fix: &Fixture) -> Party {
    let p = Party::new();
    seed_role(&fix.vtc, &p.did, VtcRole::Member, &[]).await;
    store_member(&fix.vtc.state.members_ks, &Member::fresh(&p.did))
        .await
        .unwrap();
    p
}

/// Send as the administrator, through the step-up the change asks for.
async fn admin_call(fix: &mut Fixture, uri: &str, payload: Value) -> (StatusCode, Value) {
    let doc = signed(&fix.admin, uri, payload).await;
    let admin = Party {
        did: fix.admin.did.clone(),
        secret_multibase: fix.admin.secret_multibase.clone(),
        secret: fix.admin.secret.clone(),
    };
    let (status, reply) = fix.gesturer.send_through(&fix.vtc, &admin, &[], &doc).await;
    if reply["type"].as_str() == Some(format!("{uri}#response").as_str()) {
        crate::common::signed::assert_conforms(uri, &reply);
    }
    (status, reply)
}

/// Send as `who`, with no step-up.
async fn call_as(fix: &Fixture, who: &Party, uri: &str, payload: Value) -> Value {
    let (_, reply) = post(&fix.vtc, &signed(who, uri, payload).await).await;
    if reply["type"].as_str() == Some(format!("{uri}#response").as_str()) {
        crate::common::signed::assert_conforms(uri, &reply);
    }
    reply
}

async fn create_room(fix: &mut Fixture, visibility: &str) -> String {
    let (status, reply) = admin_call(
        fix,
        CREATE,
        json!({ "label": "Board pack", "visibility": visibility, "reason": "the board's papers" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    reply["payload"]["room"]["room"]["roomId"]
        .as_str()
        .unwrap()
        .to_string()
}

async fn add_member(fix: &mut Fixture, room: &str, member: &str, valid_until: &str) -> Value {
    admin_call(
        fix,
        ADD,
        json!({
            "roomId": room, "member": member, "actions": ["read", "write"],
            "validUntil": valid_until, "reason": "joins the board",
        }),
    )
    .await
    .1
}

fn in_a_year() -> String {
    vtc_service::clock::rfc3339_offset(SystemTime::now() + vtc_service::clock::days(365))
}

async fn audit_rows(fix: &Fixture) -> String {
    let mut out = String::new();
    for (_, raw) in fix
        .vtc
        .state
        .audit_ks
        .prefix_iter_raw(Vec::new())
        .await
        .unwrap()
    {
        out.push_str(&String::from_utf8_lossy(&raw));
    }
    out
}

// ─── end to end ─────────────────────────────────────────────────────────

/// The whole of an open room's life: the community's VTA mints and equips it, the room is
/// stored as the community's own, a member is offered admission and accepts, and the
/// credentials the offer handed them are what this community, as the room's **host**,
/// honours for a write and a read — the owner's record never consulted. Then they are
/// removed, and told what removal does not do.
#[tokio::test]
async fn an_open_community_room_from_creation_to_use_to_removal() {
    let mut fix = fixture().await;
    let room = create_room(&mut fix, "open").await;

    // Steps 1–3 at the VTA, in order; an open room has no group.
    assert_eq!(
        fix.vta.types_called(),
        vec![
            MINT,
            ISSUE_MEMBERSHIP,
            RECEIVE,
            ISSUE_AUTHORITY,
            RECEIVE,
            PROFILE_READ,
            PROFILE_WRITE
        ],
    );
    let calls = fix.vta.calls();
    assert_eq!(calls[0].1["template"], "room");
    assert_eq!(calls[0].1["setPrimary"], false);
    assert_eq!(calls[0].1["contextId"], "vtc");
    assert_eq!(calls[0].1["serverId"], "hosting");
    // The community's own credentials name the community, admin included, and are kept
    // in its VTA's vault, in the configured context.
    assert_eq!(calls[1].1["subject"], TEST_VTC_DID);
    assert_eq!(calls[3].1["subject"], TEST_VTC_DID);
    assert_eq!(
        calls[3].1["actions"],
        json!(["read", "write", "curate", "admin"])
    );
    assert_eq!(calls[2].1["contextId"], "vtc");

    // Hosted here, owned by the community.
    let hosted = vti_rooms::storage::get_room(&fix.vtc.state.rooms_ks, &room)
        .await
        .unwrap();
    assert_eq!(hosted.owner_did, TEST_VTC_DID);
    let got = call_as(&fix, &fix.admin, GET, json!({ "roomId": room })).await;
    assert_eq!(got["payload"]["room"]["label"], "Board pack");
    assert_eq!(got["payload"]["room"]["room"]["ownerDid"], TEST_VTC_DID);
    let listed = call_as(&fix, &fix.admin, LIST, json!({})).await;
    assert_eq!(listed["payload"]["items"].as_array().unwrap().len(), 1);

    // Offered.
    let alice = member(&fix).await;
    fix.vta.clear_calls();
    let added = add_member(&mut fix, &room, &alice.did, &in_a_year()).await;
    assert_eq!(added["payload"]["member"]["state"], "offered", "{added}");
    assert!(
        added["payload"].get("credentials").is_none(),
        "the credentials are kept for the member, never returned to the administrator"
    );
    assert_eq!(
        fix.vta.types_called(),
        vec![INVITE, ISSUE_MEMBERSHIP, ISSUE_AUTHORITY]
    );
    assert_eq!(fix.vta.calls()[2].1["actions"], json!(["read", "write"]));
    let got = call_as(&fix, &fix.admin, GET, json!({ "roomId": room })).await;
    assert_eq!(got["payload"]["room"]["offered"], 1);

    // The member sees their offer, and nobody else does.
    let offers = call_as(&fix, &alice, OFFERS, json!({})).await;
    let offer = &offers["payload"]["items"][0];
    assert_eq!(offer["roomId"], room, "{offers}");
    assert_eq!(offer["state"], "open");
    assert_eq!(offer["host"], TEST_VTC_DID);
    let bob = member(&fix).await;
    let none = call_as(&fix, &bob, OFFERS, json!({})).await;
    assert_eq!(none["payload"]["items"], json!([]), "{none}");

    // Accepted: an open room has no group, so nothing goes to the VTA.
    fix.vta.clear_calls();
    let accepted = call_as(&fix, &alice, ACCEPT, json!({ "roomId": room })).await;
    assert_eq!(accepted["payload"]["state"], "admitted", "{accepted}");
    assert!(accepted["payload"].get("welcome").is_none());
    assert!(fix.vta.calls().is_empty());

    // The host honours the room's credentials and nothing else.
    let presentation = json!({
        "membership": offer["credentials"]["membership"],
        "authority": [offer["credentials"]["authority"]],
    });
    let put = call_as(
        &fix,
        &alice,
        vti_rooms::wire::ROOMS_RECORDS_PUT_V3_TYPE,
        json!({
            "roomId": room, "key": "minutes", "presentation": presentation,
            "cleartext": { "body": "the board met" },
        }),
    )
    .await;
    assert_eq!(put["payload"]["version"], 1, "{put}");
    let read = call_as(
        &fix,
        &alice,
        vti_rooms::wire::ROOMS_RECORDS_GET_V2_TYPE,
        json!({ "roomId": room, "key": "minutes", "presentation": presentation }),
    )
    .await;
    assert_eq!(read["payload"]["cleartext"]["body"], "the board met");
    assert_eq!(read["payload"]["author"], alice.did);

    // Removed: no group to advance on an open room, and the answer says what removal
    // does not do.
    let (_, removed) = admin_call(
        &mut fix,
        REMOVE,
        json!({ "roomId": room, "member": alice.did, "reason": "left the board" }),
    )
    .await;
    assert_eq!(
        removed["payload"]["member"]["state"], "removed",
        "{removed}"
    );
    assert!(removed["payload"].get("epoch").is_none());
    assert!(
        removed["payload"]["ext"]["org.openvtc"]["notice"]
            .as_str()
            .unwrap()
            .contains("recalls nothing")
    );
    let members = call_as(&fix, &fix.admin, MEMBERS, json!({ "roomId": room })).await;
    assert_eq!(members["payload"]["items"][0]["state"], "removed");
    let offers = call_as(&fix, &alice, OFFERS, json!({})).await;
    assert_eq!(
        offers["payload"]["items"],
        json!([]),
        "a removed member has no offer"
    );

    let audit = audit_rows(&fix).await;
    for event in [
        "created",
        "memberOffered",
        "memberAdmitted",
        "memberRemoved",
    ] {
        assert!(audit.contains(event), "{event} is audited");
    }
    assert!(
        !audit.contains("V2VsY29tZQ") && !audit.contains("\"credential\""),
        "no Welcome and no credential reaches the audit trail"
    );
}

/// A sealed room: the VTA founds the group with the community as its only member, admits
/// the member's KeyPackage advancing the room at this community as its host, a repeat
/// with the same KeyPackage gets the same Welcome, and removal advances the room past
/// the member.
#[tokio::test]
async fn a_sealed_community_room_admits_and_removes_through_the_vta() {
    let mut fix = fixture().await;
    let room = create_room(&mut fix, "attributed").await;
    assert_eq!(
        fix.vta.types_called(),
        vec![
            MINT,
            GROUP_CREATE,
            ISSUE_MEMBERSHIP,
            RECEIVE,
            ISSUE_AUTHORITY,
            RECEIVE,
            PROFILE_READ,
            PROFILE_WRITE
        ],
    );
    assert_eq!(fix.vta.calls()[1].1["member"], TEST_VTC_DID);

    let alice = member(&fix).await;
    add_member(&mut fix, &room, &alice.did, &in_a_year()).await;
    fix.vta.clear_calls();
    let accepted = call_as(
        &fix,
        &alice,
        ACCEPT,
        json!({ "roomId": room, "keyPackage": "S1A" }),
    )
    .await;
    assert_eq!(accepted["payload"]["epoch"], 2, "{accepted}");
    let welcome = accepted["payload"]["welcome"].clone();
    assert!(welcome.is_string());
    let calls = fix.vta.calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].0, GROUP_ADD);
    assert_eq!(
        calls[0].1["host"], TEST_VTC_DID,
        "this community is the room's host"
    );
    assert_eq!(
        calls[0].1["member"], alice.did,
        "the proven signer, never a payload field"
    );

    // A lost answer: the same KeyPackage again is the same Welcome, and nothing moves.
    fix.vta.clear_calls();
    let again = call_as(
        &fix,
        &alice,
        ACCEPT,
        json!({ "roomId": room, "keyPackage": "S1A" }),
    )
    .await;
    assert_eq!(again["payload"]["welcome"], welcome);
    assert_eq!(again["payload"]["epoch"], 2);
    assert!(fix.vta.calls().is_empty());
    let offers = call_as(&fix, &alice, OFFERS, json!({})).await;
    assert_eq!(offers["payload"]["items"][0]["state"], "accepted");

    // A different KeyPackage is not what was offered.
    let other = call_as(
        &fix,
        &alice,
        ACCEPT,
        json!({ "roomId": room, "keyPackage": "S1B" }),
    )
    .await;
    assert_eq!(
        tt_error_code(&other),
        Some(ACCEPT_ALREADY_ACCEPTED),
        "{other}"
    );

    let (_, removed) = admin_call(
        &mut fix,
        REMOVE,
        json!({ "roomId": room, "member": alice.did, "reason": "left the board" }),
    )
    .await;
    assert_eq!(removed["payload"]["epoch"], 3, "{removed}");
    let (members, epoch) = fix.vta.group(&room).unwrap();
    assert_eq!(members, vec![TEST_VTC_DID.to_string()]);
    assert_eq!(epoch, 3);
    let remove_call = fix
        .vta
        .calls()
        .into_iter()
        .find(|(t, _)| t == GROUP_REMOVE)
        .unwrap();
    assert_eq!(remove_call.1["host"], TEST_VTC_DID);
}

/// `vtc/rooms/memberships/list/0.1`: the community's one record of a member's rooms, which
/// every surface reads. An offer is `offered`; an acceptance — from any surface — is
/// `admitted` at once, with `repeatAcceptUntil` while a sealed room's Welcome is kept; a
/// removal is `removed` and keeps when they were admitted; a withdrawn offer is not listed.
#[tokio::test]
async fn every_surface_reads_one_record_of_a_members_rooms() {
    let mut fix = fixture().await;
    let sealed = create_room(&mut fix, "attributed").await;
    let open = create_room(&mut fix, "open").await;
    let withdrawn = create_room(&mut fix, "open").await;
    let alice = member(&fix).await;
    for room in [&sealed, &open, &withdrawn] {
        add_member(&mut fix, room, &alice.did, &in_a_year()).await;
    }
    let by_room = |list: &Value| -> std::collections::BTreeMap<String, Value> {
        list["payload"]["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| (i["roomId"].as_str().unwrap().to_string(), i.clone()))
            .collect()
    };

    let list = call_as(&fix, &alice, MEMBERSHIPS, json!({})).await;
    let rooms = by_room(&list);
    assert_eq!(rooms.len(), 3, "{list}");
    assert!(rooms.values().all(|r| r["state"] == "offered"), "{list}");
    assert!(
        rooms.values().all(|r| r.get("credentials").is_none()),
        "never a credential: those are collected with offers/list"
    );
    assert_eq!(rooms[&sealed]["host"], TEST_VTC_DID);
    assert_eq!(rooms[&sealed]["label"], "Board pack");

    // Withdrawn before it was accepted: never listed (item 3).
    admin_call(
        &mut fix,
        REMOVE,
        json!({ "roomId": withdrawn, "member": alice.did, "reason": "offered in error" }),
    )
    .await;

    // One surface accepts the open room, another the sealed one.
    let r = call_as(&fix, &alice, ACCEPT, json!({ "roomId": open })).await;
    assert_eq!(r["payload"]["state"], "admitted", "{r}");
    let first = call_as(
        &fix,
        &alice,
        ACCEPT,
        json!({ "roomId": sealed, "keyPackage": "S1A" }),
    )
    .await;
    assert_eq!(first["payload"]["state"], "admitted", "{first}");

    let list = call_as(&fix, &alice, MEMBERSHIPS, json!({})).await;
    let rooms = by_room(&list);
    assert_eq!(rooms.len(), 2, "the withdrawn offer is gone: {list}");
    assert_eq!(rooms[&open]["state"], "admitted");
    assert!(rooms[&open]["admittedAt"].is_string());
    assert!(
        rooms[&open].get("repeatAcceptUntil").is_none(),
        "an open room has no Welcome"
    );
    assert_eq!(rooms[&sealed]["state"], "admitted");
    let until = rooms[&sealed]["repeatAcceptUntil"].as_str().unwrap();
    let admitted = rooms[&sealed]["admittedAt"].as_str().unwrap();
    let span = vtc_service::clock::since(
        affinidi_time::parse_rfc3339(until).unwrap(),
        affinidi_time::parse_rfc3339(admitted).unwrap(),
    );
    assert_eq!(span, vtc_service::clock::days(7), "{list}");

    // A second surface finishing the acceptance with the same KeyPackage changes nothing.
    let again = call_as(
        &fix,
        &alice,
        ACCEPT,
        json!({ "roomId": sealed, "keyPackage": "S1A" }),
    )
    .await;
    assert_eq!(again["payload"]["welcome"], first["payload"]["welcome"]);
    assert_eq!(
        by_room(&call_as(&fix, &alice, MEMBERSHIPS, json!({})).await)[&sealed],
        rooms[&sealed]
    );

    // Paged in a stable order.
    let page = call_as(&fix, &alice, MEMBERSHIPS, json!({ "limit": 1 })).await;
    assert_eq!(page["payload"]["items"].as_array().unwrap().len(), 1);
    let cursor = page["payload"]["nextCursor"].as_str().unwrap().to_string();
    let rest = call_as(
        &fix,
        &alice,
        MEMBERSHIPS,
        json!({ "limit": 1, "cursor": cursor }),
    )
    .await;
    assert_eq!(rest["payload"]["items"].as_array().unwrap().len(), 1);
    assert!(rest["payload"].get("nextCursor").is_none(), "{rest}");
    assert_ne!(
        page["payload"]["items"][0]["roomId"],
        rest["payload"]["items"][0]["roomId"]
    );

    // Removed: still listed, with when they were admitted and removed.
    admin_call(
        &mut fix,
        REMOVE,
        json!({ "roomId": sealed, "member": alice.did, "reason": "left the board" }),
    )
    .await;
    let list = call_as(&fix, &alice, MEMBERSHIPS, json!({})).await;
    let removed = &by_room(&list)[&sealed];
    assert_eq!(removed["state"], "removed", "{list}");
    assert!(removed["admittedAt"].is_string());
    assert!(removed["removedAt"].is_string());
    assert!(removed.get("repeatAcceptUntil").is_none());

    // Another member sees none of it.
    let bob = member(&fix).await;
    let theirs = call_as(&fix, &bob, MEMBERSHIPS, json!({})).await;
    assert_eq!(theirs["payload"]["items"], json!([]), "{theirs}");
}

/// `rooms/owner/group/add/0.3` item 8, end to end: the VTA admitted the member and its
/// answer was lost, so the acceptance is `admissionPending` and nothing is recorded here.
/// The member's identical retry reaches the VTA again, which answers with the Welcome it
/// kept — the room does not advance a second time — and the acceptance completes.
#[tokio::test]
async fn an_acceptance_whose_vta_answer_was_lost_gets_the_welcome_on_retry() {
    let mut fix = fixture().await;
    let room = create_room(&mut fix, "attributed").await;
    let alice = member(&fix).await;
    add_member(&mut fix, &room, &alice.did, &in_a_year()).await;

    fix.vta.script(GROUP_ADD, Script::ServeThenSilent);
    let lost = call_as(
        &fix,
        &alice,
        ACCEPT,
        json!({ "roomId": room, "keyPackage": "S1A" }),
    )
    .await;
    assert_eq!(
        tt_error_code(&lost),
        Some(ACCEPT_ADMISSION_PENDING),
        "{lost}"
    );
    assert_eq!(fix.vta.group(&room).unwrap().1, 2, "the VTA did admit them");

    fix.vta.clear_calls();
    let again = call_as(
        &fix,
        &alice,
        ACCEPT,
        json!({ "roomId": room, "keyPackage": "S1A" }),
    )
    .await;
    assert_eq!(again["payload"]["state"], "admitted", "{again}");
    assert_eq!(again["payload"]["epoch"], 2, "{again}");
    assert_eq!(again["payload"]["welcome"], "V2VsY29tZQ-2", "{again}");
    assert_eq!(fix.vta.types_called(), vec![GROUP_ADD]);
    assert_eq!(
        fix.vta.group(&room).unwrap().1,
        2,
        "the room did not advance again"
    );
    let offers = call_as(&fix, &alice, OFFERS, json!({})).await;
    assert_eq!(offers["payload"]["items"][0]["state"], "accepted");
}

/// A room identity minted serverless is served here, at the path the VTA minted it for.
#[tokio::test]
async fn a_served_room_identity_resolves_from_this_community() {
    let mut c = config();
    c.webvh_server = None;
    let mut fix = fixture_with(Some(c), true, Some("{\"versionId\":\"1-Qm\"}")).await;
    let room = create_room(&mut fix, "open").await;
    let url = fix.vta.calls()[0].1["url"].as_str().unwrap().to_string();
    let path = url.strip_prefix(RP_ORIGIN).expect("under the public URL");
    assert!(
        path.starts_with("/room-dids/") && path.ends_with("/did.jsonl"),
        "{path}"
    );
    let res = fix
        .vtc
        .router
        .clone()
        .oneshot(Request::get(path).body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let body = res.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(&body[..], b"{\"versionId\":\"1-Qm\"}");
    assert!(!room.is_empty());
}

// ─── refusals ───────────────────────────────────────────────────────────

/// The fix a client picks for a refusal: the first on the listing whose `when` names the
/// refusal's code and, if it lists any, a phrase its message contains.
fn chosen_fix<'a>(access: &'a Value, code: &str, message: &str) -> Option<&'a Value> {
    access["fixes"].as_array()?.iter().find(|f| {
        f["when"].as_array().into_iter().flatten().any(|w| {
            let refusal = w["refusal"].as_str().unwrap_or_default();
            let phrases: Vec<&str> = w["messageContains"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect();
            code.ends_with(&format!(":{refusal}"))
                && (phrases.is_empty() || phrases.iter().any(|p| message.contains(p)))
        })
    })
}

/// A permission refusal at the community's VTA is answered on the listing — to a holder
/// of `vtc.rooms.manage` — with the `pnm` commands that fix it, filled in with this VTC's
/// DID and contexts. The refusal itself names no VTA context (framework *What a
/// `message` May Not Say*).
#[tokio::test]
async fn vtc_rooms_community_listing_carries_the_commands_that_fix_a_vta_refusal() {
    let mut fix = fixture().await;
    fix.vtc.state.config.write().await.vta_context = Some("vtc".into());
    fix.vta.script(MINT, Script::Refuse("permissionDenied"));
    let (_, r) = admin_call(
        &mut fix,
        CREATE,
        json!({ "label": "Board pack", "visibility": "open", "reason": "r" }),
    )
    .await;
    let code = tt_error_code(&r).unwrap().to_string();
    assert_eq!(code, CREATE_KEY_HOLDER_REFUSED, "{r}");
    let message = r["payload"]["message"].as_str().unwrap().to_string();
    assert!(!message.contains("pnm acl"), "{message}");

    let listed = call_as(&fix, &fix.admin, LIST, json!({})).await;
    let rooms = &listed["payload"]["ext"]["org.openvtc"]["communityRooms"];
    assert_eq!(rooms["enabled"], true, "{listed}");
    let access = &rooms["vtaAccess"];
    assert_eq!(access["vtcDid"], TEST_VTC_DID);
    assert_eq!(access["vtcDidContext"], "vtc");
    assert_eq!(access["roomsContext"], "vtc");
    assert_eq!(access["roomsContextInside"], true);
    assert!(access.get("warning").is_none(), "{access}");

    // The stand-in gave no reason: every command, with which one applies.
    let chosen = chosen_fix(access, &code, &message).expect("a permission refusal has a fix");
    assert_eq!(chosen["id"], "permission");
    let commands: Vec<&str> = chosen["commands"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["command"].as_str().unwrap())
        .collect();
    assert!(
        commands.contains(&format!("pnm acl update {TEST_VTC_DID} --contexts vtc").as_str()),
        "{commands:?}"
    );
    assert_eq!(
        chosen["check"],
        "pnm acl list --context vtc --direction any"
    );

    // The persona refusal of the founding leaf: the entry's scope.
    let persona = format!(
        "the community's VTA refused: permissionDenied `{TEST_VTC_DID}` is not a persona you \
         may act as, so it cannot be the owner's leaf in room `did:x`"
    );
    assert_eq!(chosen_fix(access, &code, &persona).unwrap()["id"], "scope");
    // Not about permission: no fix.
    assert!(
        chosen_fix(
            access,
            &code,
            "the community's VTA refused: malformedRequest x"
        )
        .is_none()
    );
}

/// Every declared refusal of a create, and that none leaves a room behind.
#[tokio::test]
async fn vtc_rooms_community_create_refuses_with_its_declared_codes() {
    let create = |v: &str| json!({ "label": "Board pack", "visibility": v, "reason": "r" });

    // No `[rooms.community]`: off, and the refusal says what to add.
    let mut off = fixture_with(None, true, None).await;
    let (_, r) = admin_call(&mut off, CREATE, create("open")).await;
    assert_eq!(tt_error_code(&r), Some(CREATE_NO_KEY_HOLDER), "{r}");
    assert!(
        r["payload"]["message"]
            .as_str()
            .unwrap()
            .contains("[rooms.community]")
    );
    let listed = call_as(&off, &off.admin, LIST, json!({})).await;
    assert_eq!(
        listed["payload"]["ext"]["org.openvtc"]["communityRooms"]["enabled"], false,
        "the console reads what to add from the listing"
    );
    // No VTA to hold the keys: never a key held here instead.
    let mut unlinked = fixture_with(Some(config()), false, None).await;
    let (_, r) = admin_call(&mut unlinked, CREATE, create("open")).await;
    assert_eq!(tt_error_code(&r), Some(CREATE_NO_KEY_HOLDER), "{r}");

    let mut fix = fixture().await;
    // The shipped rooms policy has not enabled private rooms.
    let (_, r) = admin_call(&mut fix, CREATE, create("private")).await;
    assert_eq!(
        tt_error_code(&r),
        Some(CREATE_VISIBILITY_NOT_PERMITTED),
        "{r}"
    );
    let mut with_config = create("open");
    with_config["storageConfig"] = json!("nowhere");
    let (_, r) = admin_call(&mut fix, CREATE, with_config).await;
    assert_eq!(
        tt_error_code(&r),
        Some(CREATE_UNKNOWN_STORAGE_CONFIG),
        "{r}"
    );
    assert!(fix.vta.calls().is_empty(), "nothing reached the VTA");

    fix.vta.script(MINT, Script::Refuse("permissionDenied"));
    let (_, r) = admin_call(&mut fix, CREATE, create("open")).await;
    assert_eq!(tt_error_code(&r), Some(CREATE_KEY_HOLDER_REFUSED), "{r}");
    assert_eq!(r["payload"]["details"]["code"], "permissionDenied");

    // The VTA minted, then fell silent: nothing stored, and the DID it minted named.
    fix.vta.script(GROUP_CREATE, Script::Silent);
    let (_, r) = admin_call(&mut fix, CREATE, create("attributed")).await;
    assert_eq!(
        tt_error_code(&r),
        Some(CREATE_KEY_HOLDER_UNAVAILABLE),
        "{r}"
    );
    let minted = r["payload"]["details"]["roomId"].as_str().unwrap();
    assert!(minted.starts_with("did:key:"));
    assert!(
        vti_rooms::storage::get_room(&fix.vtc.state.rooms_ks, minted)
            .await
            .is_err(),
        "no room exists at its host without a key holder behind it"
    );
    let listed = call_as(&fix, &fix.admin, LIST, json!({})).await;
    assert_eq!(listed["payload"]["items"], json!([]));
}

/// The owner's reads: a room the community only hosts is `notFound` too.
#[tokio::test]
async fn vtc_rooms_community_reads_answer_not_found() {
    let mut fix = fixture().await;
    let r = call_as(
        &fix,
        &fix.admin,
        GET,
        json!({ "roomId": "did:key:z6MkNobody" }),
    )
    .await;
    assert_eq!(tt_error_code(&r), Some(GET_NOT_FOUND), "{r}");
    let r = call_as(
        &fix,
        &fix.admin,
        MEMBERS,
        json!({ "roomId": "did:key:z6MkNobody" }),
    )
    .await;
    assert_eq!(tt_error_code(&r), Some(MEMBERS_LIST_NOT_FOUND), "{r}");

    // Hosted, owned by a member: not the community's.
    let hosted = vti_rooms::Room {
        room_id: "did:key:z6MkMembersRoom".into(),
        owner_did: "did:key:z6MkAMember".into(),
        visibility: vti_rooms::Visibility::Open,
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
    };
    vti_rooms::storage::create_room(&fix.vtc.state.rooms_ks, &hosted)
        .await
        .unwrap();
    let r = call_as(&fix, &fix.admin, GET, json!({ "roomId": hosted.room_id })).await;
    assert_eq!(tt_error_code(&r), Some(GET_NOT_FOUND), "{r}");

    // A caller without `vtc.rooms.manage` is refused before anything is read.
    let narrow = Party::new();
    let row = vtc_service::acl::VtcAclEntry {
        did: narrow.did.clone(),
        role: VtcRole::Admin,
        label: None,
        // Hosting's authority, and not the owner's.
        admin: {
            let mut a = AdminAuthority::community_admin();
            a.capabilities = vtc_service::acl::CapabilityScope::listed(vec![
                vtc_service::acl::CapabilityGrant::from(
                    "vtc.rooms.admin"
                        .parse::<vtc_service::acl::CapRef>()
                        .unwrap(),
                ),
            ])
            .unwrap();
            a
        },
        delegated_by: None,
        created_at: 0,
        created_by: "did:key:vtc-install".into(),
        updated_at: None,
        updated_by: None,
        expires_at: None,
        resource_grants: Vec::new(),
        group_grants: Vec::new(),
        label_set_by_subject: false,
        lineage: Default::default(),
        suspension: None,
    };
    vtc_service::acl::store_acl_entry(&fix.vtc.state.acl_ks, &row)
        .await
        .unwrap();
    let r = call_as(&fix, &narrow, LIST, json!({})).await;
    assert_eq!(tt_error_code(&r), Some("permissionDenied"), "{r}");
    let room = create_room(&mut fix, "open").await;
    let r = call_as(&fix, &narrow, GET, json!({ "roomId": room })).await;
    assert_eq!(tt_error_code(&r), Some("permissionDenied"), "{r}");
}

/// Every declared refusal of `members/add` and `members/remove`.
#[tokio::test]
async fn vtc_rooms_community_members_refuse_with_their_declared_codes() {
    let mut fix = fixture().await;
    let room = create_room(&mut fix, "attributed").await;
    let alice = member(&fix).await;
    let stranger = Party::new();

    let r = add_member(&mut fix, "did:key:z6MkNobody", &alice.did, &in_a_year()).await;
    assert_eq!(tt_error_code(&r), Some(ADD_NOT_FOUND), "{r}");
    let r = add_member(&mut fix, &room, &stranger.did, &in_a_year()).await;
    assert_eq!(tt_error_code(&r), Some(ADD_NOT_A_MEMBER), "{r}");
    fix.vta.script(INVITE, Script::Silent);
    let r = add_member(&mut fix, &room, &alice.did, &in_a_year()).await;
    assert_eq!(tt_error_code(&r), Some(ADD_KEY_HOLDER_UNAVAILABLE), "{r}");
    fix.vta
        .script(ISSUE_AUTHORITY, Script::Refuse("permissionDenied"));
    let r = add_member(&mut fix, &room, &alice.did, &in_a_year()).await;
    assert_eq!(tt_error_code(&r), Some(ADD_KEY_HOLDER_REFUSED), "{r}");
    assert_eq!(r["payload"]["details"]["code"], "permissionDenied");
    // Nothing was offered by either.
    let members = call_as(&fix, &fix.admin, MEMBERS, json!({ "roomId": room })).await;
    assert_eq!(members["payload"]["items"], json!([]), "{members}");

    let r = add_member(&mut fix, &room, &alice.did, &in_a_year()).await;
    assert_eq!(r["payload"]["member"]["state"], "offered", "{r}");
    let r = add_member(&mut fix, &room, &alice.did, &in_a_year()).await;
    assert_eq!(tt_error_code(&r), Some(ADD_ALREADY_MEMBER), "{r}");

    let remove = |room: &str, who: &str| json!({ "roomId": room, "member": who, "reason": "r" });
    let (_, r) = admin_call(&mut fix, REMOVE, remove("did:key:z6MkNobody", &alice.did)).await;
    assert_eq!(tt_error_code(&r), Some(REMOVE_NOT_FOUND), "{r}");
    let (_, r) = admin_call(&mut fix, REMOVE, remove(&room, &stranger.did)).await;
    assert_eq!(tt_error_code(&r), Some(REMOVE_NOT_IN_ROOM), "{r}");

    // Admitted, then the VTA cannot advance the room: nothing changes here.
    let accepted = call_as(
        &fix,
        &alice,
        ACCEPT,
        json!({ "roomId": room, "keyPackage": "S1A" }),
    )
    .await;
    assert_eq!(accepted["payload"]["state"], "admitted", "{accepted}");
    fix.vta.script(GROUP_REMOVE, Script::Silent);
    let (_, r) = admin_call(&mut fix, REMOVE, remove(&room, &alice.did)).await;
    assert_eq!(
        tt_error_code(&r),
        Some(REMOVE_KEY_HOLDER_UNAVAILABLE),
        "{r}"
    );
    fix.vta.script(
        GROUP_REMOVE,
        Script::Refuse("rooms/owner/group/remove:noAuthority"),
    );
    let (_, r) = admin_call(&mut fix, REMOVE, remove(&room, &alice.did)).await;
    assert_eq!(tt_error_code(&r), Some(REMOVE_KEY_HOLDER_REFUSED), "{r}");
    let members = call_as(
        &fix,
        &fix.admin,
        MEMBERS,
        json!({ "roomId": room, "state": "admitted" }),
    )
    .await;
    assert_eq!(
        members["payload"]["items"][0]["member"], alice.did,
        "{members}"
    );

    // An open offer is withdrawn, its credentials at the host too: the VTA revokes them
    // and nothing else (`members/remove/0.2`).
    let bob = member(&fix).await;
    add_member(&mut fix, &room, &bob.did, &in_a_year()).await;
    fix.vta.clear_calls();
    let (_, r) = admin_call(&mut fix, REMOVE, remove(&room, &bob.did)).await;
    assert_eq!(r["payload"]["member"]["state"], "removed", "{r}");
    assert_eq!(fix.vta.types_called(), vec![OWNER_REVOKE]);
    let accept = call_as(
        &fix,
        &bob,
        ACCEPT,
        json!({ "roomId": room, "keyPackage": "S1A" }),
    )
    .await;
    assert_eq!(
        tt_error_code(&accept),
        Some(ACCEPT_NOT_FOUND),
        "a withdrawn offer is never accepted"
    );
}

/// Every declared refusal of the member's half.
#[tokio::test]
async fn vtc_rooms_offers_refuse_with_their_declared_codes() {
    let mut fix = fixture().await;
    let sealed = create_room(&mut fix, "attributed").await;
    let open = create_room(&mut fix, "open").await;
    let alice = member(&fix).await;
    let stranger = Party::new();

    let r = call_as(&fix, &stranger, OFFERS, json!({})).await;
    assert_eq!(tt_error_code(&r), Some(OFFERS_LIST_NOT_A_MEMBER), "{r}");
    let r = call_as(&fix, &stranger, MEMBERSHIPS, json!({})).await;
    assert_eq!(
        tt_error_code(&r),
        Some(MEMBERSHIPS_LIST_NOT_A_MEMBER),
        "{r}"
    );
    let r = call_as(&fix, &stranger, ACCEPT, json!({ "roomId": open })).await;
    assert_eq!(tt_error_code(&r), Some(ACCEPT_NOT_A_MEMBER), "{r}");
    let r = call_as(&fix, &alice, ACCEPT, json!({ "roomId": open })).await;
    assert_eq!(tt_error_code(&r), Some(ACCEPT_NOT_FOUND), "{r}");

    add_member(&mut fix, &open, &alice.did, &in_a_year()).await;
    let r = call_as(
        &fix,
        &alice,
        ACCEPT,
        json!({ "roomId": open, "keyPackage": "S1A" }),
    )
    .await;
    assert_eq!(
        tt_error_code(&r),
        Some(ACCEPT_KEY_PACKAGE_NOT_EXPECTED),
        "{r}"
    );

    add_member(&mut fix, &sealed, &alice.did, &in_a_year()).await;
    let r = call_as(&fix, &alice, ACCEPT, json!({ "roomId": sealed })).await;
    assert_eq!(tt_error_code(&r), Some(ACCEPT_KEY_PACKAGE_REQUIRED), "{r}");
    let r = call_as(
        &fix,
        &alice,
        ACCEPT,
        json!({ "roomId": sealed, "keyPackage": "bm90LWEta2V5LXBhY2thZ2U" }),
    )
    .await;
    assert_eq!(tt_error_code(&r), Some(ACCEPT_KEY_PACKAGE_INVALID), "{r}");
    fix.vta.script(GROUP_ADD, Script::Silent);
    let r = call_as(
        &fix,
        &alice,
        ACCEPT,
        json!({ "roomId": sealed, "keyPackage": "S1A" }),
    )
    .await;
    assert_eq!(tt_error_code(&r), Some(ACCEPT_ADMISSION_PENDING), "{r}");
    fix.vta.script(
        GROUP_ADD,
        Script::Refuse("rooms/owner/group/add:noAuthority"),
    );
    let r = call_as(
        &fix,
        &alice,
        ACCEPT,
        json!({ "roomId": sealed, "keyPackage": "S1A" }),
    )
    .await;
    assert_eq!(tt_error_code(&r), Some(ACCEPT_KEY_HOLDER_REFUSED), "{r}");
    assert_eq!(
        r["payload"]["details"]["code"],
        "rooms/owner/group/add:noAuthority"
    );
    // Neither left an admission behind.
    let members = call_as(
        &fix,
        &fix.admin,
        MEMBERS,
        json!({ "roomId": sealed, "state": "admitted" }),
    )
    .await;
    assert_eq!(members["payload"]["items"], json!([]));

    // The VTA had in fact admitted them, and no Welcome is kept anywhere — here, or at the
    // VTA (not this admission's, which the VTA never applied as a repeatable one): the
    // member is in the group with no way in.
    fix.vta
        .0
        .lock()
        .unwrap()
        .groups
        .get_mut(&sealed)
        .unwrap()
        .0
        .push(alice.did.clone());
    let r = call_as(
        &fix,
        &alice,
        ACCEPT,
        json!({ "roomId": sealed, "keyPackage": "S1A" }),
    )
    .await;
    assert_eq!(tt_error_code(&r), Some(ACCEPT_ALREADY_ACCEPTED), "{r}");

    // An offer past its expiry.
    let bob = member(&fix).await;
    let soon =
        vtc_service::clock::rfc3339_offset(SystemTime::now() + vtc_service::clock::seconds(1));
    add_member(&mut fix, &open, &bob.did, &soon).await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let r = call_as(&fix, &bob, ACCEPT, json!({ "roomId": open })).await;
    assert_eq!(tt_error_code(&r), Some(ACCEPT_OFFER_EXPIRED), "{r}");
}

// ─── a member who leaves the community leaves its rooms (members/add item 6) ──

const SELF_REMOVE: &str = "https://trusttasks.org/spec/vtc/members/self-remove/0.1";
const ADMIN_REMOVE: &str = "https://trusttasks.org/spec/vtc/members/admin-remove/0.1";

use vtc_service::rooms::community::{CommunityRooms, DepartureCause};
use vtc_service::rooms::departures;

/// `who` admitted to a sealed room and an open room, and offered a third (open) room.
/// Answers the three rooms: sealed, open, offered.
async fn in_three_rooms(fix: &mut Fixture, who: &Party) -> (String, String, String) {
    let sealed = create_room(fix, "attributed").await;
    let open = create_room(fix, "open").await;
    let offered = create_room(fix, "open").await;
    for room in [&sealed, &open, &offered] {
        add_member(fix, room, &who.did, &in_a_year()).await;
    }
    let a = call_as(
        fix,
        who,
        ACCEPT,
        json!({ "roomId": sealed, "keyPackage": "S1A" }),
    )
    .await;
    assert_eq!(a["payload"]["state"], "admitted", "{a}");
    let a = call_as(fix, who, ACCEPT, json!({ "roomId": open })).await;
    assert_eq!(a["payload"]["state"], "admitted", "{a}");
    (sealed, open, offered)
}

async fn state_in(fix: &Fixture, room: &str, did: &str) -> String {
    fix.vtc
        .state
        .community_rooms
        .member(room, did)
        .await
        .unwrap()
        .expect("a record")
        .state
}

async fn owed(fix: &Fixture) -> Vec<(String, String, DepartureCause)> {
    fix.vtc
        .state
        .community_rooms
        .pending_removals()
        .await
        .unwrap()
        .into_iter()
        .map(|p| (p.room_id, p.member, p.cause))
        .collect()
}

/// A member who leaves is owed a removal from every room the community owns, recorded at
/// the departure itself — before the VTA is asked anything. The worker removes them as an
/// administrator's `members/remove/0.2` does (trust-tasks-tf #804): the open room's
/// admission and the offer are withdrawn at the host (`rooms/owner/revoke`), and the sealed
/// room's withdrawn and advanced past them (`rooms/owner/group/remove/0.4`), each at the
/// VTA before it is recorded; each is audited as the community's own act, naming the
/// departure. Rejoining re-adds nothing.
#[tokio::test]
async fn a_member_who_leaves_is_removed_from_every_community_room() {
    let mut fix = fixture().await;
    let alice = member(&fix).await;
    let (sealed, open, offered) = in_three_rooms(&mut fix, &alice).await;
    let bob = member(&fix).await;
    add_member(&mut fix, &open, &bob.did, &in_a_year()).await;

    fix.vta.clear_calls();
    let left = call_as(&fix, &alice, SELF_REMOVE, json!({})).await;
    assert_eq!(left["payload"]["removed"], true, "{left}");
    // Recorded at the departure; the VTA not yet asked.
    let mut want = vec![
        (sealed.clone(), alice.did.clone(), DepartureCause::Left),
        (open.clone(), alice.did.clone(), DepartureCause::Left),
        (offered.clone(), alice.did.clone(), DepartureCause::Left),
    ];
    want.sort_by(|a, b| a.0.cmp(&b.0));
    let mut got = owed(&fix).await;
    got.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(got, want);
    assert!(fix.vta.calls().is_empty());

    // Administrators see what is owed, where they read the room.
    let got = call_as(&fix, &fix.admin, GET, json!({ "roomId": sealed })).await;
    let ext = &got["payload"]["ext"]["org.openvtc"]["departureRemovals"];
    assert_eq!(ext[0]["member"], alice.did, "{got}");
    assert_eq!(ext[0]["cause"], "left");
    assert_eq!(ext[0]["status"], "pending");

    let report = departures::run_once(&fix.vtc.state, vti_rooms::clock::now())
        .await
        .unwrap();
    assert_eq!(report.removed, 3, "{report:?}");
    for room in [&sealed, &open, &offered] {
        assert_eq!(state_in(&fix, room, &alice.did).await, "removed");
        let r = fix
            .vtc
            .state
            .community_rooms
            .member(room, &alice.did)
            .await
            .unwrap()
            .unwrap();
        assert!(r.credentials.is_none(), "the offer's credentials are gone");
    }
    assert_eq!(
        state_in(&fix, &open, &bob.did).await,
        "offered",
        "nobody else moves"
    );
    assert!(owed(&fix).await.is_empty());
    // The sealed room's group was asked once, withdrawing first; the open room and the
    // offer were withdrawn at the host.
    let mut types = fix.vta.types_called();
    types.retain(|t| t == GROUP_REMOVE || t == OWNER_REVOKE);
    types.sort();
    assert_eq!(types, vec![GROUP_REMOVE, OWNER_REVOKE, OWNER_REVOKE]);
    let calls = fix.vta.calls();
    let call = &calls.iter().find(|(t, _)| t == GROUP_REMOVE).unwrap().1;
    assert_eq!(call["member"], alice.did);
    assert_eq!(call["host"], TEST_VTC_DID);
    assert_eq!(call["reason"], DepartureCause::Left.reason());
    for (t, p) in calls.iter().filter(|(t, _)| t == OWNER_REVOKE) {
        assert_eq!(p["withdraw"][0]["subject"], alice.did, "{t}");
        assert_eq!(p["hosts"], json!([TEST_VTC_DID]));
    }
    let (members, _) = fix.vta.group(&sealed).unwrap();
    assert!(!members.contains(&alice.did));
    let got = call_as(&fix, &fix.admin, GET, json!({ "roomId": sealed })).await;
    assert!(
        got["payload"]["ext"]["org.openvtc"]
            .get("departureRemovals")
            .is_none(),
        "{got}"
    );

    let audit = audit_rows(&fix).await;
    assert!(audit.contains(DepartureCause::Left.reason()), "{audit}");
    assert!(audit.contains("offerWithdrawn"));

    // Idempotent: a second departure of the same member owes nothing more.
    assert_eq!(
        fix.vtc
            .state
            .community_rooms
            .record_departure(&alice.did, DepartureCause::Left, vti_rooms::clock::now())
            .await
            .unwrap(),
        0
    );

    // They rejoin: an active member again, and in no room.
    seed_role(&fix.vtc, &alice.did, VtcRole::Member, &[]).await;
    store_member(&fix.vtc.state.members_ks, &Member::fresh(&alice.did))
        .await
        .unwrap();
    fix.vta.clear_calls();
    for later in [5, 10] {
        let report = departures::run_once(
            &fix.vtc.state,
            vti_rooms::clock::now() + Duration::from_secs(later * 60),
        )
        .await
        .unwrap();
        assert_eq!(report, departures::DriveReport::default());
    }
    for room in [&sealed, &open, &offered] {
        assert_eq!(state_in(&fix, room, &alice.did).await, "removed");
    }
    assert!(fix.vta.calls().is_empty());
    let offers = call_as(&fix, &alice, OFFERS, json!({})).await;
    assert_eq!(offers["payload"]["items"], json!([]), "{offers}");
}

/// An administrator's removal of a member from the community is a departure too.
#[tokio::test]
async fn a_member_removed_from_the_community_is_owed_removal_from_its_rooms() {
    let mut fix = fixture().await;
    let alice = member(&fix).await;
    let open = create_room(&mut fix, "open").await;
    add_member(&mut fix, &open, &alice.did, &in_a_year()).await;
    let (status, reply) = admin_call(
        &mut fix,
        ADMIN_REMOVE,
        json!({ "did": alice.did, "reason": "conduct" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    assert_eq!(
        owed(&fix).await,
        vec![(open.clone(), alice.did.clone(), DepartureCause::Removed)]
    );
    departures::run_once(&fix.vtc.state, vti_rooms::clock::now())
        .await
        .unwrap();
    assert_eq!(state_in(&fix, &open, &alice.did).await, "removed");
}

/// What no event announces — an entry that expired — and what a crash could cut off before
/// it was recorded — a suspended entry, an entry revoked with the member row still in place —
/// the reconciler finds, once it has seen it for the grace period. An active member is
/// left alone.
#[tokio::test]
async fn the_reconciler_finds_expired_suspended_and_revoked_entries() {
    let mut fix = fixture().await;
    let open = create_room(&mut fix, "open").await;
    let (bob, carol, dave, erin) = (
        member(&fix).await,
        member(&fix).await,
        member(&fix).await,
        member(&fix).await,
    );
    for p in [&bob, &carol, &dave, &erin] {
        add_member(&mut fix, &open, &p.did, &in_a_year()).await;
    }
    let acl = &fix.vtc.state.acl_ks;
    let mut entry = vtc_service::acl::get_acl_entry(acl, &bob.did)
        .await
        .unwrap()
        .unwrap();
    entry.expires_at = Some(1);
    vtc_service::acl::store_acl_entry(acl, &entry)
        .await
        .unwrap();
    vtc_service::acl::storage::put_suspension(
        acl,
        &carol.did,
        &vtc_service::acl::Suspension {
            action_id: "a1".into(),
            lands_at: u64::MAX,
            requester: fix.admin.did.clone(),
        },
    )
    .await
    .unwrap();
    vtc_service::acl::delete_acl_entry(acl, &dave.did)
        .await
        .unwrap();

    let now = vti_rooms::clock::now();
    assert_eq!(
        departures::reconcile(&fix.vtc.state, now).await.unwrap(),
        0,
        "nothing is acted on before the grace period"
    );
    assert_eq!(
        departures::reconcile(&fix.vtc.state, now + departures::GRACE)
            .await
            .unwrap(),
        3
    );
    let mut got = owed(&fix).await;
    got.sort_by(|a, b| a.1.cmp(&b.1));
    let mut want = vec![
        (open.clone(), bob.did.clone(), DepartureCause::Expired),
        (open.clone(), carol.did.clone(), DepartureCause::Suspended),
        (open.clone(), dave.did.clone(), DepartureCause::AclRemoved),
    ];
    want.sort_by(|a, b| a.1.cmp(&b.1));
    assert_eq!(got, want);
    departures::drive(&fix.vtc.state, now + departures::GRACE)
        .await
        .unwrap();
    for p in [&bob, &carol, &dave] {
        assert_eq!(state_in(&fix, &open, &p.did).await, "removed");
    }
    assert_eq!(state_in(&fix, &open, &erin.did).await, "offered");
}

/// A departure does not wait on the community's VTA. One that does not answer is retried
/// with backoff — and the room's reads say so — until it does; an attempt whose answer was
/// lost is settled by the next, which the VTA answers `notMember`.
#[tokio::test]
async fn an_unreachable_vta_is_retried_until_the_removal_completes() {
    let mut fix = fixture().await;
    let alice = member(&fix).await;
    let room = create_room(&mut fix, "attributed").await;
    add_member(&mut fix, &room, &alice.did, &in_a_year()).await;
    call_as(
        &fix,
        &alice,
        ACCEPT,
        json!({ "roomId": room, "keyPackage": "S1A" }),
    )
    .await;

    fix.vta.script(GROUP_REMOVE, Script::Silent);
    let left = call_as(&fix, &alice, SELF_REMOVE, json!({})).await;
    assert_eq!(
        left["payload"]["removed"], true,
        "the departure is not held up: {left}"
    );

    let t0 = vti_rooms::clock::now();
    let report = departures::run_once(&fix.vtc.state, t0).await.unwrap();
    assert_eq!(report.retrying, 1, "{report:?}");
    assert_eq!(state_in(&fix, &room, &alice.did).await, "admitted");
    let listed = call_as(&fix, &fix.admin, MEMBERS, json!({ "roomId": room })).await;
    let owed_row = &listed["payload"]["ext"]["org.openvtc"]["departureRemovals"][0];
    assert_eq!(owed_row["status"], "retrying", "{listed}");
    assert_eq!(owed_row["attempts"], 1);
    assert!(
        owed_row["lastError"]
            .as_str()
            .unwrap()
            .contains("could not be reached")
    );

    // Not due yet: the VTA is not asked again.
    fix.vta.clear_calls();
    departures::run_once(&fix.vtc.state, t0 + Duration::from_secs(10))
        .await
        .unwrap();
    assert!(fix.vta.calls().is_empty());

    // Due: the VTA removes them, and the answer is lost.
    fix.vta.script(GROUP_REMOVE, Script::ServeThenSilent);
    let t1 = t0 + departures::backoff(1);
    let report = departures::run_once(&fix.vtc.state, t1).await.unwrap();
    assert_eq!(report.retrying, 1, "{report:?}");
    let (members, epoch) = fix.vta.group(&room).unwrap();
    assert!(!members.contains(&alice.did), "the VTA did remove them");
    assert_eq!(state_in(&fix, &room, &alice.did).await, "admitted");

    // The next attempt is answered `notMember`: removed is what is true.
    let report = departures::run_once(&fix.vtc.state, t1 + departures::backoff(2))
        .await
        .unwrap();
    assert_eq!(report.removed, 1, "{report:?}");
    assert_eq!(state_in(&fix, &room, &alice.did).await, "removed");
    assert_eq!(fix.vta.group(&room).unwrap().1, epoch, "advanced once");
    assert!(owed(&fix).await.is_empty());
}

/// Owed removals are durable: a restarted service — nothing in memory — resumes them from
/// the keyspace. And an administrator who removes the member by hand meanwhile settles the
/// one owed in that room.
#[tokio::test]
async fn owed_removals_survive_a_restart_and_yield_to_a_manual_removal() {
    let mut fix = fixture().await;
    let alice = member(&fix).await;
    let (sealed, open, offered) = in_three_rooms(&mut fix, &alice).await;
    fix.vta.script(GROUP_REMOVE, Script::Silent);
    call_as(&fix, &alice, SELF_REMOVE, json!({})).await;
    // The sealed room's VTA does not answer. Every removal asks the VTA now — the open
    // room's and the offer's withdraw their credentials at the host — so the pass stops at
    // the first silence and whatever it had not reached stays owed.
    departures::run_once(&fix.vtc.state, vti_rooms::clock::now())
        .await
        .unwrap();
    assert_eq!(state_in(&fix, &sealed, &alice.did).await, "admitted");
    let mut still = 0;
    for room in [&sealed, &open, &offered] {
        if state_in(&fix, room, &alice.did).await != "removed" {
            still += 1;
        }
    }
    assert!(still >= 1);
    assert_eq!(owed(&fix).await.len(), still);

    // A restart: the same keyspace, a fresh service around it.
    let mut restarted = fix.vtc.state.clone();
    restarted.community_rooms = CommunityRooms::new(
        fix.vtc.state.community_rooms.keyspace().clone(),
        Some(Arc::new(fix.vta.clone())),
    );
    let report = departures::run_once(
        &restarted,
        vti_rooms::clock::now() + Duration::from_secs(2 * 3600),
    )
    .await
    .unwrap();
    assert_eq!(report.removed, still, "{report:?}");
    for room in [&sealed, &open, &offered] {
        assert_eq!(state_in(&fix, room, &alice.did).await, "removed");
    }

    // By hand: an owed removal is settled by the administrator's.
    let bob = member(&fix).await;
    add_member(&mut fix, &open, &bob.did, &in_a_year()).await;
    vtc_service::acl::delete_acl_entry(&fix.vtc.state.acl_ks, &bob.did)
        .await
        .unwrap();
    fix.vtc
        .state
        .community_rooms
        .record_departure(
            &bob.did,
            DepartureCause::AclRemoved,
            vti_rooms::clock::now(),
        )
        .await
        .unwrap();
    let (_, removed) = admin_call(
        &mut fix,
        REMOVE,
        json!({ "roomId": open, "member": bob.did, "reason": "left" }),
    )
    .await;
    assert_eq!(
        removed["payload"]["member"]["state"], "removed",
        "{removed}"
    );
    assert!(owed(&fix).await.is_empty());
}

// ─── a room's details: label, description, tags ─────────────────────────

/// An administrator holding hosting's `vtc.rooms.admin` and not the owner's
/// `vtc.rooms.manage`.
async fn host_admin_only(fix: &Fixture) -> Party {
    let narrow = Party::new();
    let row = vtc_service::acl::VtcAclEntry {
        did: narrow.did.clone(),
        role: VtcRole::Admin,
        label: None,
        admin: {
            let mut a = AdminAuthority::community_admin();
            a.capabilities = vtc_service::acl::CapabilityScope::listed(vec![
                vtc_service::acl::CapabilityGrant::from(
                    "vtc.rooms.admin"
                        .parse::<vtc_service::acl::CapRef>()
                        .unwrap(),
                ),
            ])
            .unwrap();
            a
        },
        delegated_by: None,
        created_at: 0,
        created_by: "did:key:vtc-install".into(),
        updated_at: None,
        updated_by: None,
        expires_at: None,
        resource_grants: Vec::new(),
        group_grants: Vec::new(),
        label_set_by_subject: false,
        lineage: Default::default(),
        suspension: None,
    };
    vtc_service::acl::store_acl_entry(&fix.vtc.state.acl_ks, &row)
        .await
        .unwrap();
    narrow
}

/// A room created at 0.2 with a description and tags.
async fn create_described(fix: &mut Fixture, label: &str, tags: Value) -> String {
    let (status, reply) = admin_call(
        fix,
        CREATE,
        json!({
            "label": label, "visibility": "open", "reason": "the board's papers",
            "description": "Papers for the board's meetings.", "tags": tags,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    let room = &reply["payload"]["room"];
    assert_eq!(room["description"], "Papers for the board's meetings.");
    assert!(
        room.get("detailsUpdatedAt").is_none(),
        "absent until the first change after creation"
    );
    room["room"]["roomId"].as_str().unwrap().to_string()
}

/// Every `detailsUpdated` row, parsed.
async fn details_rows(fix: &Fixture) -> Vec<Value> {
    let mut out = Vec::new();
    for (_, raw) in fix
        .vtc
        .state
        .audit_ks
        .prefix_iter_raw(Vec::new())
        .await
        .unwrap()
    {
        let Ok(v) = serde_json::from_slice::<Value>(&raw) else {
            continue;
        };
        if v.to_string().contains("\"detailsUpdated\"") {
            out.push(v);
        }
    }
    out
}

/// The one row's `details`, wherever the audit envelope nests the event data.
fn row_details(row: &Value) -> Value {
    fn find(v: &Value) -> Option<Value> {
        match v {
            Value::Object(m) => {
                if m.get("event").and_then(Value::as_str) == Some("detailsUpdated") {
                    return Some(Value::Object(m.clone()));
                }
                m.values().find_map(find)
            }
            Value::Array(a) => a.iter().find_map(find),
            _ => None,
        }
    }
    find(row).expect("a detailsUpdated event")
}

/// The room's host record's signal delay — what the watcher reads when it fires.
async fn hosted_delay(fix: &Fixture, room: &str) -> vti_rooms::signal_delay::SignalDelay {
    vti_rooms::storage::get_room(&fix.vtc.state.rooms_ks, room)
        .await
        .unwrap()
        .signal_delay
}

/// `vtc/rooms/community/create/0.5` items 10–11, `get/0.5` item 5 and `update/0.4` items 13
/// and 3–6: a community room states its signal delay at creation — recorded in the room's
/// host record, which the watcher reads, echoed, and audited when it is `none` — reads it
/// back, and changes it alone: a change audited with the delay replaced and the one
/// recorded, no profile write, and an unchanged request that writes nothing. The earlier
/// versions still create and change rooms, with the delay they always had.
#[tokio::test]
async fn vtc_rooms_community_signal_delay_is_set_at_create_read_and_changed() {
    use vti_rooms::signal_delay::SignalDelay;
    let mut fix = fixture().await;

    // Create 0.5 with `none`.
    let (status, reply) = admin_call(
        &mut fix,
        CREATE_V5,
        json!({
            "label": "Board chat", "visibility": "open", "signalDelay": "none",
            "reason": "the board talks here",
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    assert_eq!(reply["payload"]["signalDelay"], "none", "{reply}");
    let chat = reply["payload"]["room"]["room"]["roomId"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(hosted_delay(&fix, &chat).await, SignalDelay::None);
    let created = audit_rows(&fix).await;
    assert!(
        created.contains("\"signalDelay\"") && created.contains("\"none\""),
        "a `none` create is audited with the create: {created}"
    );

    // Create 0.5 without one, and create 0.4: both `randomised`.
    let (_, reply) = admin_call(
        &mut fix,
        CREATE_V5,
        json!({ "label": "Board pack", "visibility": "open", "reason": "the board's papers" }),
    )
    .await;
    assert_eq!(reply["payload"]["signalDelay"], "randomised", "{reply}");
    let older = create_room(&mut fix, "open").await;
    assert_eq!(hosted_delay(&fix, &older).await, SignalDelay::Randomised);

    // Get 0.5 reads it; get 0.4 still answers, without it.
    let got = call_as(&fix, &fix.admin, GET_V5, json!({ "roomId": chat })).await;
    assert_eq!(got["payload"]["signalDelay"], "none", "{got}");
    let got = call_as(&fix, &fix.admin, GET_V4, json!({ "roomId": chat })).await;
    assert!(got["payload"].get("signalDelay").is_none(), "{got}");

    // Update 0.4: the delay alone is a change, needing no profile write and asking the VTA
    // nothing.
    fix.vta.clear_calls();
    let before = details_rows(&fix).await.len();
    let r = call_as(
        &fix,
        &fix.admin,
        UPDATE_V4,
        json!({ "roomId": older, "signalDelay": "none", "reason": "the board talks here too" }),
    )
    .await;
    assert_eq!(r["payload"]["changed"], true, "{r}");
    assert_eq!(r["payload"]["signalDelay"], "none", "{r}");
    assert_eq!(r["payload"]["roomProfile"], "unchanged", "{r}");
    assert_eq!(r["payload"]["room"]["detailsUpdatedBy"], fix.admin.did);
    assert_eq!(hosted_delay(&fix, &older).await, SignalDelay::None);
    assert!(
        !fix.vta.types_called().iter().any(|t| t == PROFILE_WRITE),
        "{:?}",
        fix.vta.calls()
    );
    let rows = details_rows(&fix).await;
    assert_eq!(rows.len(), before + 1, "{rows:?}");
    let d = row_details(rows.last().unwrap());
    assert_eq!(
        d["details"],
        json!([{ "field": "signalDelay", "old": "randomised", "new": "none" }])
    );

    // The same delay again changes nothing and audits nothing.
    let r = call_as(
        &fix,
        &fix.admin,
        UPDATE_V4,
        json!({ "roomId": older, "signalDelay": "none", "reason": "again" }),
    )
    .await;
    assert_eq!(r["payload"]["changed"], false, "{r}");
    assert_eq!(r["payload"]["signalDelay"], "none", "{r}");
    assert_eq!(details_rows(&fix).await.len(), before + 1);

    // And back, with a rename in the same request: applied together.
    let r = call_as(
        &fix,
        &fix.admin,
        UPDATE_V4,
        json!({
            "roomId": older, "label": "Board papers", "signalDelay": "randomised",
            "reason": "papers again",
        }),
    )
    .await;
    assert_eq!(r["payload"]["changed"], true, "{r}");
    assert_eq!(r["payload"]["room"]["label"], "Board papers");
    assert_eq!(hosted_delay(&fix, &older).await, SignalDelay::Randomised);

    // Update 0.3 leaves the delay where it is.
    let r = call_as(
        &fix,
        &fix.admin,
        UPDATE,
        json!({ "roomId": chat, "label": "Board talk", "reason": "rename" }),
    )
    .await;
    assert_eq!(r["payload"]["changed"], true, "{r}");
    assert_eq!(hosted_delay(&fix, &chat).await, SignalDelay::None);
}

/// `vtc/rooms/community/update/0.3` items 3–6: each detail given replaces the stored one
/// and the rest are left alone, `tags: []` clears, `removeDescription` removes, a request
/// that changes nothing writes nothing — no details, no `detailsUpdated*`, no audit row —
/// and every change is one audit row with each changed detail's previous and new value.
#[tokio::test]
async fn vtc_rooms_community_update_replaces_what_it_names_and_nothing_else() {
    let mut fix = fixture().await;
    let room = create_described(&mut fix, "Board pack", json!(["finance", "board"])).await;
    let hosted_before = vti_rooms::storage::get_room(&fix.vtc.state.rooms_ks, &room)
        .await
        .unwrap();
    fix.vta.clear_calls();

    // A rename: label only, so the description and tags stay. No step-up is asked for:
    // `call_as` sends with none.
    let r = call_as(
        &fix,
        &fix.admin,
        UPDATE,
        json!({ "roomId": room, "label": "Board pack — 2027", "reason": "the 2027 cycle" }),
    )
    .await;
    assert_eq!(r["payload"]["changed"], true, "{r}");
    let after = &r["payload"]["room"];
    assert_eq!(after["label"], "Board pack — 2027");
    assert_eq!(after["description"], "Papers for the board's meetings.");
    assert_eq!(after["tags"], json!(["board", "finance"]));
    assert_eq!(after["detailsUpdatedBy"], fix.admin.did);
    let first_change = after["detailsUpdatedAt"].clone();
    assert!(first_change.is_string());

    // Item 8: only the profile — the label and description — reached the VTA (item 10),
    // never the tags, and the host record did not move.
    assert_eq!(
        fix.vta.types_called(),
        vec![PROFILE_READ, PROFILE_WRITE],
        "{:?}",
        fix.vta.calls()
    );
    assert!(
        !fix.vta.calls()[1].1.to_string().contains("finance"),
        "{:?}",
        fix.vta.calls()
    );
    let hosted_after = vti_rooms::storage::get_room(&fix.vtc.state.rooms_ks, &room)
        .await
        .unwrap();
    assert_eq!(hosted_after.updated_at, hosted_before.updated_at);
    assert_eq!(hosted_after.epoch, hosted_before.epoch);

    // Item 6: one row, naming the requester, the room, the label before and after, and
    // the reason — and only the detail that changed.
    let rows = details_rows(&fix).await;
    assert_eq!(rows.len(), 1, "{rows:?}");
    let d = row_details(&rows[0]);
    assert_eq!(d["roomId"], room);
    assert_eq!(d["reason"], "the 2027 cycle");
    assert_eq!(
        d["details"],
        json!([{ "field": "label", "old": "Board pack", "new": "Board pack — 2027" }])
    );
    assert_eq!(
        rows[0]["actor_did_plain"], fix.admin.did,
        "the requester is recorded: {}",
        rows[0]
    );

    // Item 4: the same values again — tags in another order, a set — change nothing,
    // write nothing and audit nothing.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let r = call_as(
        &fix,
        &fix.admin,
        UPDATE,
        json!({
            "roomId": room, "label": "Board pack — 2027",
            "description": "Papers for the board's meetings.",
            "tags": ["finance", "board"], "reason": "again",
        }),
    )
    .await;
    assert_eq!(r["payload"]["changed"], false, "{r}");
    assert_eq!(r["payload"]["room"]["detailsUpdatedAt"], first_change);
    assert_eq!(details_rows(&fix).await.len(), 1, "a no-op is not audited");

    // `tags: []` clears them; the description is untouched.
    let r = call_as(
        &fix,
        &fix.admin,
        UPDATE,
        json!({ "roomId": room, "tags": [], "reason": "no filing" }),
    )
    .await;
    assert_eq!(r["payload"]["changed"], true, "{r}");
    assert!(r["payload"]["room"].get("tags").is_none(), "{r}");
    assert_eq!(
        r["payload"]["room"]["description"],
        "Papers for the board's meetings."
    );
    let rows = details_rows(&fix).await;
    assert_eq!(
        row_details(rows.last().unwrap())["details"],
        json!([{ "field": "tags", "old": ["board", "finance"] }])
    );

    // `removeDescription` removes it.
    let r = call_as(
        &fix,
        &fix.admin,
        UPDATE,
        json!({ "roomId": room, "removeDescription": true, "reason": "named a supplier" }),
    )
    .await;
    assert_eq!(r["payload"]["changed"], true, "{r}");
    assert!(r["payload"]["room"].get("description").is_none(), "{r}");
    // Removing what is not there is a no-op.
    let r = call_as(
        &fix,
        &fix.admin,
        UPDATE,
        json!({ "roomId": room, "removeDescription": true, "reason": "again" }),
    )
    .await;
    assert_eq!(r["payload"]["changed"], false, "{r}");

    // The schema's own rules: a description and its removal together, and a request
    // naming no detail, are malformed.
    for bad in [
        json!({ "roomId": room, "description": "x", "removeDescription": true, "reason": "r" }),
        json!({ "roomId": room, "reason": "r" }),
        json!({ "roomId": room, "tags": ["Not A Tag"], "reason": "r" }),
    ] {
        let r = call_as(&fix, &fix.admin, UPDATE, bad.clone()).await;
        assert_eq!(tt_error_code(&r), Some("malformedRequest"), "{bad}: {r}");
    }
}

/// Item 2: `notFound` for a room the community only hosts, and nothing kept for it.
/// Item 1: `permissionDenied` without `vtc.rooms.manage`, `vtc.rooms.admin` alone
/// included.
#[tokio::test]
async fn vtc_rooms_community_update_answers_not_found_for_a_room_it_only_hosts() {
    let mut fix = fixture().await;
    let hosted = vti_rooms::Room {
        room_id: "did:key:z6MkMembersRoom".into(),
        owner_did: "did:key:z6MkAMember".into(),
        visibility: vti_rooms::Visibility::Open,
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
    };
    vti_rooms::storage::create_room(&fix.vtc.state.rooms_ks, &hosted)
        .await
        .unwrap();
    let r = call_as(
        &fix,
        &fix.admin,
        UPDATE,
        json!({ "roomId": hosted.room_id, "label": "Somebody's room", "reason": "naming it" }),
    )
    .await;
    assert_eq!(tt_error_code(&r), Some(UPDATE_NOT_FOUND), "{r}");
    assert!(
        fix.vtc
            .state
            .community_rooms
            .room(&hosted.room_id)
            .await
            .unwrap()
            .is_none(),
        "no label is kept for a room the community does not own"
    );
    let r = call_as(
        &fix,
        &fix.admin,
        UPDATE,
        json!({ "roomId": "did:key:z6MkNobody", "label": "x", "reason": "r" }),
    )
    .await;
    assert_eq!(tt_error_code(&r), Some(UPDATE_NOT_FOUND), "{r}");

    let room = create_room(&mut fix, "open").await;
    let narrow = host_admin_only(&fix).await;
    let r = call_as(
        &fix,
        &narrow,
        UPDATE,
        json!({ "roomId": room, "label": "Mine now", "reason": "r" }),
    )
    .await;
    assert_eq!(tt_error_code(&r), Some("permissionDenied"), "{r}");
    let alice = member(&fix).await;
    let r = call_as(
        &fix,
        &alice,
        UPDATE,
        json!({ "roomId": room, "label": "Mine now", "reason": "r" }),
    )
    .await;
    assert_eq!(tt_error_code(&r), Some("permissionDenied"), "{r}");
    let got = call_as(&fix, &fix.admin, GET, json!({ "roomId": room })).await;
    assert_eq!(got["payload"]["room"]["label"], "Board pack");
}

/// The reads carry each room's details, and its host record's instants as RFC 3339
/// strings (`vtc/_shared/0.3/community-room`). `list`'s `tag` lists only the rooms carrying
/// it, paged within the filter.
#[tokio::test]
async fn vtc_rooms_community_reads_carry_the_details_and_rfc3339_instants() {
    let mut fix = fixture().await;
    let board = create_described(&mut fix, "Board pack", json!(["board"])).await;
    let library = create_described(&mut fix, "Library", json!(["library"])).await;
    let plain = create_room(&mut fix, "open").await;

    let got = call_as(&fix, &fix.admin, GET, json!({ "roomId": board })).await;
    for instant in ["createdAt", "updatedAt", "epochExpiresAt"] {
        let at = got["payload"]["room"]["room"][instant]
            .as_str()
            .unwrap_or_else(|| panic!("{instant} is a string: {got}"));
        assert!(affinidi_time::parse_rfc3339(at).is_ok(), "{instant}: {got}");
    }
    let got = call_as(&fix, &fix.admin, GET, json!({ "roomId": board })).await;
    assert_eq!(got["payload"]["room"]["tags"], json!(["board"]), "{got}");
    let got = call_as(&fix, &fix.admin, GET, json!({ "roomId": plain })).await;
    assert!(got["payload"]["room"].get("tags").is_none(), "{got}");
    assert!(got["payload"]["room"].get("description").is_none(), "{got}");

    let ids = |v: &Value| -> Vec<String> {
        v["payload"]["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| i["room"]["roomId"].as_str().unwrap().to_string())
            .collect()
    };
    let all = call_as(&fix, &fix.admin, LIST, json!({})).await;
    assert_eq!(ids(&all).len(), 3, "{all}");
    let tagged = call_as(&fix, &fix.admin, LIST, json!({ "tag": "board" })).await;
    assert_eq!(ids(&tagged), vec![board.clone()], "{tagged}");
    let none = call_as(&fix, &fix.admin, LIST, json!({ "tag": "nothing" })).await;
    assert_eq!(none["payload"]["items"], json!([]), "{none}");

    // Paging within the filter: tag both, one per page.
    for r in [&board, &library] {
        call_as(
            &fix,
            &fix.admin,
            UPDATE,
            json!({ "roomId": r, "tags": ["shared"], "reason": "file together" }),
        )
        .await;
    }
    let page1 = call_as(
        &fix,
        &fix.admin,
        LIST,
        json!({ "tag": "shared", "limit": 1 }),
    )
    .await;
    assert_eq!(ids(&page1).len(), 1);
    let next = page1["payload"]["nextCursor"].as_str().unwrap().to_string();
    let page2 = call_as(
        &fix,
        &fix.admin,
        LIST,
        json!({ "tag": "shared", "cursor": next, "limit": 1 }),
    )
    .await;
    assert_eq!(ids(&page2).len(), 1);
    assert!(page2["payload"].get("nextCursor").is_none(), "{page2}");
    let mut both = [ids(&page1), ids(&page2)].concat();
    both.sort();
    let mut want = vec![board, library];
    want.sort();
    assert_eq!(both, want);
}

/// `vtc/rooms/offers/list/0.4`: the room's current label and description — a rename
/// reaches an open offer — and never its tags.
#[tokio::test]
async fn vtc_rooms_offers_list_shows_the_rooms_description_and_never_its_tags() {
    let mut fix = fixture().await;
    let room = create_described(&mut fix, "Board pack", json!(["board"])).await;
    let alice = member(&fix).await;
    add_member(&mut fix, &room, &alice.did, &in_a_year()).await;
    call_as(
        &fix,
        &fix.admin,
        UPDATE,
        json!({
            "roomId": room, "label": "Board pack — 2027",
            "description": "Agendas, minutes and the finance pack.", "reason": "2027",
        }),
    )
    .await;

    let offers = call_as(&fix, &alice, OFFERS, json!({})).await;
    let offer = &offers["payload"]["items"][0];
    assert_eq!(offer["label"], "Board pack — 2027", "{offers}");
    assert_eq!(
        offer["description"],
        "Agendas, minutes and the finance pack."
    );
    assert!(offer.get("tags").is_none(), "{offer}");
    assert!(!offers.to_string().contains("\"board\""), "{offers}");
}

// ─── the room's own profile (create, update) ─────────────────────────

/// The `rooms/keys/profile/write` requests the stand-in received, in order.
fn profile_writes(fix: &Fixture) -> Vec<Value> {
    fix.vta
        .calls()
        .into_iter()
        .filter(|(t, _)| t == PROFILE_WRITE)
        .map(|(_, p)| p)
        .collect()
}

async fn create_v0_3(fix: &mut Fixture, label: &str, visibility: &str) -> Value {
    let (status, reply) = admin_call(
        fix,
        CREATE,
        json!({
            "label": label, "visibility": visibility, "reason": "the board's papers",
            "description": "Papers for the board's meetings.", "tags": ["board", "finance"],
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    reply
}

/// `vtc/rooms/community/create/0.4` step 5 and items 8–9: once the room is stored, the
/// community's own VTA is asked to write the label as the profile's `name` and the
/// description as its `description` — **never the tags** — as the community, with this
/// community as the host; the answer is `written`, and the room's `get` says so.
#[tokio::test]
async fn vtc_rooms_community_create_0_3_writes_label_and_description_as_the_rooms_profile() {
    let mut fix = fixture().await;
    let reply = create_v0_3(&mut fix, "Board pack", "attributed").await;
    let room = reply["payload"]["room"]["room"]["roomId"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(reply["payload"]["roomProfile"], "written", "{reply}");

    let writes = profile_writes(&fix);
    assert_eq!(writes.len(), 1, "{:?}", fix.vta.types_called());
    let w = &writes[0];
    assert_eq!(w["roomId"], room);
    assert_eq!(w["host"], TEST_VTC_DID, "the community is the room's host");
    assert_eq!(
        w["profile"],
        json!({ "name": "Board pack", "description": "Papers for the board's meetings." }),
        "tags are administrators' filing and never go into the room"
    );
    assert_eq!(
        w["ext"]["org.openvtc.rooms"]["member"], TEST_VTC_DID,
        "written as the community's own place in the room"
    );
    // Remote first: the room was stored before the profile was asked for.
    let types = fix.vta.types_called();
    assert_eq!(
        types.last().map(String::as_str),
        Some(PROFILE_WRITE),
        "{types:?}"
    );

    let (_, got) = admin_call(&mut fix, GET, json!({ "roomId": room })).await;
    assert_eq!(
        got["payload"]["ext"]["org.openvtc"]["roomProfile"]["state"], "written",
        "{got}"
    );
    // Nothing of the profile reached the host's record of the room.
    let hosted = vti_rooms::storage::get_room(&fix.vtc.state.rooms_ks, &room)
        .await
        .unwrap();
    assert!(
        !serde_json::to_string(&hosted)
            .unwrap()
            .contains("Board pack")
    );
}

/// Item 9: a profile the VTA did not write does not fail the create or remove the room —
/// the answer is `pending`, the room stands, and the sweeper, the one retry owner, writes
/// it on a later pass.
#[tokio::test]
async fn vtc_rooms_community_create_0_3_answers_pending_and_the_sweeper_writes_it() {
    let mut fix = fixture().await;
    fix.vta.script(
        PROFILE_WRITE,
        Script::Refuse("rooms/keys/profile/write:hostUnreachable"),
    );
    let reply = create_v0_3(&mut fix, "Board pack", "attributed").await;
    assert_eq!(reply["payload"]["roomProfile"], "pending", "{reply}");
    let room = reply["payload"]["room"]["room"]["roomId"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(
        fix.vtc
            .state
            .community_rooms
            .room(&room)
            .await
            .unwrap()
            .is_some()
    );
    let (_, got) = admin_call(&mut fix, GET, json!({ "roomId": room })).await;
    let state = &got["payload"]["ext"]["org.openvtc"]["roomProfile"];
    assert_eq!(state["state"], "pending", "{got}");
    assert_eq!(state["attempts"], 1);
    assert!(
        state["lastError"]
            .as_str()
            .unwrap()
            .contains("hostUnreachable")
    );

    // Before its backoff ends the sweeper leaves it; after, it writes it.
    let report =
        vtc_service::rooms::community_profile::sweep(&fix.vtc.state, vti_rooms::clock::now())
            .await
            .unwrap();
    assert!(report.written.is_empty(), "{report:?}");
    let later = vti_rooms::clock::now() + Duration::from_secs(7 * 3600);
    let report = vtc_service::rooms::community_profile::sweep(&fix.vtc.state, later)
        .await
        .unwrap();
    assert_eq!(report.written, vec![room.clone()]);
    assert_eq!(fix.vta.profile(&room).unwrap()["name"], "Board pack");
    let (_, got) = admin_call(&mut fix, GET, json!({ "roomId": room })).await;
    assert_eq!(
        got["payload"]["ext"]["org.openvtc"]["roomProfile"]["state"], "written",
        "{got}"
    );
    // And a written room is not written again.
    fix.vta.clear_calls();
    let report = vtc_service::rooms::community_profile::sweep(&fix.vtc.state, later)
        .await
        .unwrap();
    assert!(report.written.is_empty() && profile_writes(&fix).is_empty());
}

/// `vtc/rooms/community/update/0.3` items 10–11: a rename writes the profile again,
/// carrying over every member a curator set in the room — tags, emoji and the
/// `recordMembers` its writers reply and react with; a change of the
/// administrators' tags alone writes nothing (`unchanged`); and the change to the
/// community's own record stands whatever the VTA answers.
#[tokio::test]
async fn vtc_rooms_community_update_0_2_rewrites_the_profile_on_a_rename_only() {
    let mut fix = fixture().await;
    let reply = create_v0_3(&mut fix, "Board pack", "attributed").await;
    let room = reply["payload"]["room"]["room"]["roomId"]
        .as_str()
        .unwrap()
        .to_string();
    // A curator gave the room tags, an emoji and record members of its own, in the room.
    fix.vta.set_profile(
        &room,
        json!({ "name": "Board pack", "description": "Papers for the board's meetings.",
                "tags": ["minutes"], "emoji": "📋",
                "recordMembers": ["kind", "inReplyTo", "writtenAt"] }),
    );
    fix.vta.clear_calls();

    let r = call_as(
        &fix,
        &fix.admin,
        UPDATE,
        json!({ "roomId": room, "label": "Board pack — 2027", "reason": "the 2027 cycle" }),
    )
    .await;
    assert_eq!(r["payload"]["changed"], true, "{r}");
    assert_eq!(r["payload"]["roomProfile"], "written", "{r}");
    assert_eq!(
        fix.vta.profile(&room).unwrap(),
        json!({ "name": "Board pack — 2027", "description": "Papers for the board's meetings.",
                "tags": ["minutes"], "emoji": "📋",
                "recordMembers": ["kind", "inReplyTo", "writtenAt"] }),
        "the members the community does not manage are carried over"
    );

    // Tags only: the administrators' filing, never in the room.
    fix.vta.clear_calls();
    let r = call_as(
        &fix,
        &fix.admin,
        UPDATE,
        json!({ "roomId": room, "tags": ["archive"], "reason": "filed" }),
    )
    .await;
    assert_eq!(r["payload"]["changed"], true, "{r}");
    assert_eq!(r["payload"]["roomProfile"], "unchanged", "{r}");
    assert!(profile_writes(&fix).is_empty());

    // Nothing at all: unchanged, nothing written.
    let r = call_as(
        &fix,
        &fix.admin,
        UPDATE,
        json!({ "roomId": room, "label": "Board pack — 2027", "reason": "again" }),
    )
    .await;
    assert_eq!(r["payload"]["changed"], false, "{r}");
    assert_eq!(r["payload"]["roomProfile"], "unchanged", "{r}");

    // Removing the description writes a profile without one; a VTA that refuses leaves
    // it pending and the update stands.
    fix.vta.script(
        PROFILE_WRITE,
        Script::Refuse("rooms/keys/profile/write:contended"),
    );
    let r = call_as(
        &fix,
        &fix.admin,
        UPDATE,
        json!({ "roomId": room, "removeDescription": true, "reason": "named a supplier" }),
    )
    .await;
    assert_eq!(r["payload"]["changed"], true, "{r}");
    assert_eq!(r["payload"]["roomProfile"], "pending", "{r}");
    assert!(r["payload"]["room"].get("description").is_none(), "{r}");
    // A later update supersedes the pending one: what is written is the room as it is.
    let r = call_as(
        &fix,
        &fix.admin,
        UPDATE,
        json!({ "roomId": room, "tags": ["archive", "minutes"], "reason": "refiled" }),
    )
    .await;
    assert_eq!(r["payload"]["roomProfile"], "written", "{r}");
    let written = fix.vta.profile(&room).unwrap();
    assert_eq!(written["name"], "Board pack — 2027");
    assert!(written.get("description").is_none(), "{written}");
    assert_eq!(
        written["recordMembers"],
        json!(["kind", "inReplyTo", "writtenAt"]),
        "{written}"
    );
}

/// Update item 10: a profile the community could not read first is not written blind —
/// one without its `recordMembers` would stop the room's writers replying and reacting.
/// The write stays pending, and the next attempt carries them over.
#[tokio::test]
async fn vtc_rooms_community_update_does_not_write_the_profile_when_it_cannot_read_it() {
    let mut fix = fixture().await;
    let reply = create_v0_3(&mut fix, "Board pack", "attributed").await;
    let room = reply["payload"]["room"]["room"]["roomId"]
        .as_str()
        .unwrap()
        .to_string();
    let set = json!({ "name": "Board pack", "tags": ["minutes"],
                      "recordMembers": ["kind", "inReplyTo", "writtenAt"] });
    fix.vta.set_profile(&room, set.clone());
    fix.vta.clear_calls();

    fix.vta.script(
        PROFILE_READ,
        Script::Refuse("rooms/keys/profile/read:unavailable"),
    );
    let r = call_as(
        &fix,
        &fix.admin,
        UPDATE,
        json!({ "roomId": room, "label": "Board pack — 2027", "reason": "the 2027 cycle" }),
    )
    .await;
    assert_eq!(r["payload"]["changed"], true, "{r}");
    assert_eq!(r["payload"]["roomProfile"], "pending", "{r}");
    assert!(profile_writes(&fix).is_empty(), "nothing is written blind");
    assert_eq!(fix.vta.profile(&room).unwrap(), set);

    // The next attempt reads the profile and carries the record members over.
    let r = call_as(
        &fix,
        &fix.admin,
        UPDATE,
        json!({ "roomId": room, "label": "Board pack — 2028", "reason": "the 2028 cycle" }),
    )
    .await;
    assert_eq!(r["payload"]["roomProfile"], "written", "{r}");
    assert_eq!(
        fix.vta.profile(&room).unwrap(),
        json!({ "name": "Board pack — 2028", "description": "Papers for the board's meetings.",
                "tags": ["minutes"], "recordMembers": ["kind", "inReplyTo", "writtenAt"] }),
    );
}

/// A profile read where a newer record, naming `author`, could not be checked.
fn in_doubt(author: &str) -> Script {
    Script::ServeWithExt(json!({ "org.openvtc.rooms": {
        "newerInDoubt": true, "newerNamesAuthor": author,
    } }))
}

/// A profile read while the DID of the profile's author does not answer.
fn author_unread() -> Script {
    use vta_sdk::protocols::trust_task_reject_details as details;
    Script::RefuseAs(json!({
        "code": "unavailable",
        "message": "the profile is not known yet: did:web:curator.example does not answer",
        "details": { details::REASON: details::NOT_KNOWN_YET },
    }))
}

/// With the author's DID not answering, the write waits, and says what settles it; an
/// administrator who gives the whole set settles it. Another failure of the read is not settled
/// by one.
#[tokio::test]
async fn vtc_rooms_community_record_members_settle_a_profile_not_known_yet() {
    let mut fix = fixture().await;
    let reply = create_v0_3(&mut fix, "Board pack", "attributed").await;
    let room = reply["payload"]["room"]["room"]["roomId"]
        .as_str()
        .unwrap()
        .to_string();
    let set = json!({ "name": "Board pack", "tags": ["minutes"], "recordMembers": ["preview"] });
    fix.vta.set_profile(&room, set.clone());
    fix.vta.clear_calls();

    fix.vta.script(PROFILE_READ, author_unread());
    let update = json!({ "roomId": room, "label": "Board pack 2027", "reason": "the cycle" });
    let r = call_as(&fix, &fix.admin, UPDATE, update).await;
    assert_eq!(r["payload"]["roomProfile"], "pending", "{r}");
    let got = call_as(&fix, &fix.admin, GET, json!({ "roomId": room })).await;
    let why = got["payload"]["ext"]["org.openvtc"]["roomProfile"]["lastError"]
        .as_str()
        .unwrap_or_default();
    for part in ["did:web:curator.example", "cnm rooms update"] {
        assert!(why.contains(part), "{part}: {got}");
    }

    let members = json!({ "roomId": room, "recordMembers": ["kind"], "reason": "settled" });
    fix.vta.script(
        PROFILE_READ,
        Script::Refuse("rooms/keys/profile/read:hostUnreachable"),
    );
    let r = call_as(&fix, &fix.admin, UPDATE_V5, members.clone()).await;
    assert_eq!(r["payload"]["roomProfile"], "pending", "{r}");
    assert!(profile_writes(&fix).is_empty());
    assert_eq!(fix.vta.profile(&room).unwrap(), set);

    fix.vta.script(PROFILE_READ, author_unread());
    let r = call_as(&fix, &fix.admin, UPDATE_V5, members).await;
    assert_eq!(r["payload"]["roomProfile"], "written", "{r}");
    assert_eq!(
        fix.vta.profile(&room).unwrap(),
        json!({ "name": "Board pack 2027", "description": "Papers for the board's meetings.",
                "recordMembers": ["kind"] }),
    );
}

/// Where that record names the community itself, the write is the community's own last word: its
/// label and description now, and the record members it last wrote. They come from its own store.
#[tokio::test]
async fn vtc_rooms_community_update_writes_its_own_last_word_over_one_of_its_own_in_doubt() {
    let mut fix = fixture().await;
    let (_, reply) = admin_call(
        &mut fix,
        CREATE_V6,
        json!({ "label": "Board pack", "visibility": "attributed", "reason": "the papers",
                "recordMembers": ["kind", "inReplyTo"] }),
    )
    .await;
    let room = reply["payload"]["room"]["room"]["roomId"]
        .as_str()
        .unwrap()
        .to_string();
    // What the read gives beside the record in doubt is not the community's word either.
    fix.vta.set_profile(
        &room,
        json!({ "name": "Another name", "description": "Another text", "tags": ["other"],
                "emoji": "📋", "recordMembers": ["preview"] }),
    );
    fix.vta.script(PROFILE_READ, in_doubt(TEST_VTC_DID));
    let r = call_as(
        &fix,
        &fix.admin,
        UPDATE,
        json!({ "roomId": room, "label": "Board pack 2027", "reason": "the cycle" }),
    )
    .await;
    assert_eq!(r["payload"]["roomProfile"], "written", "{r}");
    assert_eq!(
        fix.vta.profile(&room).unwrap(),
        json!({ "name": "Board pack 2027", "recordMembers": ["kind", "inReplyTo"] }),
    );
}

/// An administrator who sets the record members settles a write that waits: nothing has to be
/// carried over then. The set may be the one the community last wrote.
#[tokio::test]
async fn vtc_rooms_community_record_members_settle_a_profile_in_doubt() {
    let mut fix = fixture().await;
    let reply = create_v0_3(&mut fix, "Board pack", "attributed").await;
    let room = reply["payload"]["room"]["room"]["roomId"]
        .as_str()
        .unwrap()
        .to_string();
    fix.vta.set_profile(
        &room,
        json!({ "name": "Board pack", "tags": ["minutes"], "recordMembers": ["preview"] }),
    );
    for (n, set) in [json!(["kind", "inReplyTo"]), json!(["kind", "inReplyTo"])]
        .into_iter()
        .enumerate()
    {
        let label = format!("Board pack {n}");
        fix.vta
            .script(PROFILE_READ, in_doubt("did:web:curator.example"));
        let update = json!({ "roomId": room, "label": label, "reason": "the cycle" });
        let r = call_as(&fix, &fix.admin, UPDATE, update).await;
        assert_eq!(r["payload"]["roomProfile"], "pending", "{r}");

        fix.vta
            .script(PROFILE_READ, in_doubt("did:web:curator.example"));
        let update = json!({ "roomId": room, "recordMembers": set, "reason": "settled" });
        let r = call_as(&fix, &fix.admin, UPDATE_V5, update).await;
        assert_eq!(r["payload"]["roomProfile"], "written", "{r}");
        assert_eq!(
            fix.vta.profile(&room).unwrap(),
            json!({ "name": label, "description": "Papers for the board's meetings.",
                    "recordMembers": set }),
        );
    }
}

/// A member joins, and is removed: where the VTA says that the profile was not carried on to the
/// new epoch, the community owes it a write.
#[tokio::test]
async fn vtc_rooms_community_profile_not_carried_on_by_an_advance_is_written_again() {
    use vtc_service::rooms::community_profile::sweep;
    let mut fix = fixture().await;
    let room = create_room(&mut fix, "attributed").await;
    let alice = member(&fix).await;
    add_member(&mut fix, &room, &alice.did, &in_a_year()).await;
    let why = "the profile was not written again";
    let withheld =
        || Script::ServeWithExt(json!({ "org.openvtc.rooms": { "profileNotCarried": why } }));

    fix.vta.script(GROUP_ADD, withheld());
    let accept = json!({ "roomId": room, "keyPackage": "S1A" });
    let r = call_as(&fix, &alice, ACCEPT, accept).await;
    assert_eq!(r["payload"]["state"], "admitted", "{r}");
    owes_a_profile(&fix, &room, why).await;
    fix.vta.clear_calls();
    let now = vti_rooms::clock::now();
    let report = sweep(&fix.vtc.state, now).await.unwrap();
    assert_eq!(report.written, vec![room.clone()]);
    assert_eq!(profile_writes(&fix).len(), 1);

    fix.vta.script(GROUP_REMOVE, withheld());
    let remove = json!({ "roomId": room, "member": alice.did, "reason": "left the board" });
    let (status, r) = admin_call(&mut fix, REMOVE, remove).await;
    assert_eq!(status, StatusCode::OK, "{r}");
    owes_a_profile(&fix, &room, why).await;
}

/// An advance that does not carry the profile on while a write is under way: that write may
/// have gone to the epoch before, so another one is still owed.
#[tokio::test]
async fn vtc_rooms_community_profile_not_carried_on_during_a_write_is_still_owed() {
    use vtc_service::rooms::community_profile::{after_advance, sweep};
    let mut fix = fixture().await;
    let room = create_room(&mut fix, "attributed").await;
    let why = "the profile was not written again";
    let answer = json!({ "ext": { "org.openvtc.rooms": { "profileNotCarried": why } } });
    let state = &fix.vtc.state;
    after_advance(&state.community_rooms, &room, &answer).await;

    let asked = Arc::new(tokio::sync::Notify::new());
    let told = Arc::new(tokio::sync::Notify::new());
    fix.vta.script(
        PROFILE_WRITE,
        Script::ServeWhenTold {
            asked: asked.clone(),
            answer: told.clone(),
        },
    );
    fix.vta.clear_calls();
    let (report, ()) = tokio::join!(sweep(state, vti_rooms::clock::now()), async {
        asked.notified().await;
        after_advance(&state.community_rooms, &room, &answer).await;
        told.notify_one();
    });
    assert_eq!(report.unwrap().failed, vec![room.clone()]);
    assert_eq!(profile_writes(&fix).len(), 1);
    owes_a_profile(&fix, &room, why).await;

    // The next pass writes it, and then nothing is owed.
    let report = sweep(state, vti_rooms::clock::now()).await.unwrap();
    assert_eq!(report.written, vec![room.clone()]);
    assert_eq!(profile_writes(&fix).len(), 2);
    assert_eq!(
        sweep(state, vti_rooms::clock::now()).await.unwrap(),
        Default::default()
    );
}

async fn owes_a_profile(fix: &Fixture, room: &str, why: &str) {
    let got = call_as(fix, &fix.admin, GET, json!({ "roomId": room })).await;
    let state = &got["payload"]["ext"]["org.openvtc"]["roomProfile"];
    assert_eq!(state["state"], "pending", "{got}");
    assert_eq!(state["lastError"], why, "{got}");
}

/// Nor is anything carried over from a profile that may not be the present one: the VTA says
/// so where a newer record is in doubt.
#[tokio::test]
async fn vtc_rooms_community_update_carries_nothing_from_a_profile_a_newer_one_puts_in_doubt() {
    let mut fix = fixture().await;
    let reply = create_v0_3(&mut fix, "Board pack", "attributed").await;
    let room = reply["payload"]["room"]["room"]["roomId"]
        .as_str()
        .unwrap()
        .to_string();
    let older = json!({ "name": "Board pack", "tags": ["minutes"], "recordMembers": ["kind"] });
    fix.vta.set_profile(&room, older.clone());
    fix.vta.clear_calls();
    fix.vta
        .script(PROFILE_READ, in_doubt("did:web:curator.example"));
    let update = |label: &str| json!({ "roomId": room, "label": label, "reason": "the cycle" });
    let r = call_as(&fix, &fix.admin, UPDATE, update("Board pack 2027")).await;
    assert_eq!(r["payload"]["roomProfile"], "pending", "{r}");
    assert!(profile_writes(&fix).is_empty());
    assert_eq!(fix.vta.profile(&room).unwrap(), older);
    // Its administrators are told why, and what settles it, from the first attempt on.
    let got = call_as(&fix, &fix.admin, GET, json!({ "roomId": room })).await;
    let state = &got["payload"]["ext"]["org.openvtc"]["roomProfile"];
    assert_eq!(state["state"], "pending", "{got}");
    assert_eq!(state["attempts"], 1, "{got}");
    assert!(state["nextAttemptAt"].is_string(), "{got}");
    let why = state["lastError"].as_str().unwrap_or_default();
    for part in [
        "names did:web:curator.example as its author",
        "Replies and reactions",
        "cnm rooms update",
        &format!("--host-did {TEST_VTC_DID} --member {TEST_VTC_DID}"),
        "--record-members",
    ] {
        assert!(why.contains(part), "{part}: {got}");
    }
    // And it is not asked again before its wait is over.
    let now = vti_rooms::clock::now();
    let report = vtc_service::rooms::community_profile::sweep(&fix.vtc.state, now)
        .await
        .unwrap();
    assert_eq!(report, Default::default());

    // Once it is settled, the next attempt writes.
    let r = call_as(&fix, &fix.admin, UPDATE, update("Board pack 2028")).await;
    assert_eq!(r["payload"]["roomProfile"], "written", "{r}");
    assert_eq!(fix.vta.profile(&room).unwrap()["tags"], json!(["minutes"]));
}

/// Item 10: a room made before create 0.3 (by an older VTC) has never had its profile
/// written, so the first update writes it even when it changes nothing — and audits no
/// change.
#[tokio::test]
async fn vtc_rooms_community_update_writes_the_profile_of_a_room_made_before_create_0_3() {
    let mut fix = fixture().await;
    let room = create_described(&mut fix, "Board pack", json!(["board"])).await;
    // As an older VTC left it: no profile record at all.
    fix.vtc
        .state
        .community_rooms
        .keyspace()
        .remove(format!("room-profile:{room}").into_bytes())
        .await
        .unwrap();
    fix.vta.clear_calls();

    let audited = details_rows(&fix).await.len();
    let r = call_as(
        &fix,
        &fix.admin,
        UPDATE,
        json!({ "roomId": room, "label": "Board pack", "reason": "nothing" }),
    )
    .await;
    assert_eq!(r["payload"]["changed"], false, "{r}");
    assert_eq!(r["payload"]["roomProfile"], "written", "{r}");
    assert_eq!(fix.vta.profile(&room).unwrap()["name"], "Board pack");
    assert_eq!(
        details_rows(&fix).await.len(),
        audited,
        "not audited as a change"
    );

    // Written once; the next no-op update has nothing to write.
    let r = call_as(
        &fix,
        &fix.admin,
        UPDATE,
        json!({ "roomId": room, "label": "Board pack", "reason": "nothing" }),
    )
    .await;
    assert_eq!(r["payload"]["roomProfile"], "unchanged", "{r}");
}

// ─── vtc/rooms/community/members/remove/0.2 (trust-tasks-tf #804) ───────────────

/// An offer accepted on an open room, and the presentation its credentials make.
async fn admitted_on_open_room(fix: &mut Fixture) -> (String, Party, Value) {
    let room = create_room(fix, "open").await;
    let alice = member(fix).await;
    add_member(fix, &room, &alice.did, &in_a_year()).await;
    let offers = call_as(fix, &alice, OFFERS, json!({})).await;
    let offer = offers["payload"]["items"][0].clone();
    let accepted = call_as(fix, &alice, ACCEPT, json!({ "roomId": room })).await;
    assert_eq!(accepted["payload"]["state"], "admitted", "{accepted}");
    let presentation = json!({
        "membership": offer["credentials"]["membership"],
        "authority": [offer["credentials"]["authority"]],
    });
    (room, alice, presentation)
}

async fn read_as(fix: &Fixture, who: &Party, room: &str, presentation: &Value) -> Value {
    call_as(
        fix,
        who,
        vti_rooms::wire::ROOMS_RECORDS_LIST_V5_TYPE,
        json!({ "roomId": room, "presentation": presentation }),
    )
    .await
}

/// Item 2, `open`: the VTA withdraws the member (`rooms/owner/revoke`, one `subject`
/// withdrawal delivered to this community as the room's host), and from then on this
/// community refuses the credentials the offer gave them — the removal takes effect at
/// the host at once. The answer carries the list's head and `revokedAt`, and no epoch.
#[tokio::test]
async fn removal_0_2_on_an_open_room_withdraws_the_member_at_the_host() {
    let mut fix = fixture().await;
    let (room, alice, presentation) = admitted_on_open_room(&mut fix).await;
    let read = read_as(&fix, &alice, &room, &presentation).await;
    assert!(
        read["payload"]["records"].is_array(),
        "reads before: {read}"
    );

    fix.vta.clear_calls();
    let (status, removed) = admin_call(
        &mut fix,
        REMOVE,
        json!({ "roomId": room, "member": alice.did, "reason": "left the board" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{removed}");
    let p = &removed["payload"];
    assert_eq!(p["member"]["state"], "removed");
    assert_eq!(p["revocation"]["sequence"], 1, "{removed}");
    assert!(p["revokedAt"].is_string());
    assert!(p.get("epoch").is_none());

    let calls = fix.vta.calls();
    assert_eq!(fix.vta.types_called(), vec![OWNER_REVOKE]);
    assert_eq!(calls[0].1["hosts"], json!([TEST_VTC_DID]));
    assert_eq!(calls[0].1["withdraw"][0]["kind"], "subject");
    assert_eq!(calls[0].1["withdraw"][0]["subject"], alice.did);

    let refused = read_as(&fix, &alice, &room, &presentation).await;
    assert_eq!(error_code(&refused), Some("permissionDenied"), "{refused}");
}

/// Item 2, `attributed`: `rooms/owner/group/remove/0.4` — withdraw first, then advance.
#[tokio::test]
async fn removal_0_2_on_an_attributed_room_withdraws_then_advances() {
    let mut fix = fixture().await;
    let room = create_room(&mut fix, "attributed").await;
    let alice = member(&fix).await;
    add_member(&mut fix, &room, &alice.did, &in_a_year()).await;
    call_as(
        &fix,
        &alice,
        ACCEPT,
        json!({ "roomId": room, "keyPackage": "S1A" }),
    )
    .await;

    fix.vta.clear_calls();
    let (_, removed) = admin_call(
        &mut fix,
        REMOVE,
        json!({ "roomId": room, "member": alice.did, "reason": "left the board" }),
    )
    .await;
    let p = &removed["payload"];
    assert_eq!(p["epoch"], 3, "{removed}");
    assert_eq!(p["revocation"]["sequence"], 1);
    assert!(p["revokedAt"].is_string());
    assert_eq!(fix.vta.types_called(), vec![GROUP_REMOVE]);
    let call = &fix.vta.calls()[0].1;
    assert_eq!(call["host"], TEST_VTC_DID);
    assert!(call["signingKeyId"].is_string());
    assert_eq!(
        fix.vta.group(&room).unwrap().0,
        vec![TEST_VTC_DID.to_string()]
    );
}

/// Item 3: an open offer is withdrawn, and on `open` and `attributed` rooms its
/// credentials at the host too — a member may already have collected them.
#[tokio::test]
async fn removal_0_2_withdraws_an_open_offers_credentials() {
    let mut fix = fixture().await;
    let room = create_room(&mut fix, "attributed").await;
    let alice = member(&fix).await;
    add_member(&mut fix, &room, &alice.did, &in_a_year()).await;
    fix.vta.clear_calls();
    let (_, removed) = admin_call(
        &mut fix,
        REMOVE,
        json!({ "roomId": room, "member": alice.did, "reason": "changed our minds" }),
    )
    .await;
    assert_eq!(
        removed["payload"]["member"]["state"], "removed",
        "{removed}"
    );
    assert_eq!(removed["payload"]["revocation"]["sequence"], 1);
    assert!(removed["payload"].get("epoch").is_none());
    assert_eq!(fix.vta.types_called(), vec![OWNER_REVOKE]);
}

/// Item 2: a withdrawal the host did not accept is never a removal — the VTA's refusal
/// is `keyHolderRefused`, its silence `keyHolderUnavailable`, and nothing is recorded.
#[tokio::test]
async fn removal_0_2_records_nothing_until_the_withdrawal_is_accepted() {
    let mut fix = fixture().await;
    let (room, alice, _) = admitted_on_open_room(&mut fix).await;

    fix.vta.script(
        OWNER_REVOKE,
        Script::Refuse("rooms/owner/revoke:noAuthority"),
    );
    let (_, refused) = admin_call(
        &mut fix,
        REMOVE,
        json!({ "roomId": room, "member": alice.did, "reason": "left the board" }),
    )
    .await;
    assert_eq!(
        error_code(&refused),
        Some(REMOVE_KEY_HOLDER_REFUSED),
        "{refused}"
    );

    fix.vta.script(OWNER_REVOKE, Script::Silent);
    let (_, silent) = admin_call(
        &mut fix,
        REMOVE,
        json!({ "roomId": room, "member": alice.did, "reason": "left the board" }),
    )
    .await;
    assert_eq!(
        error_code(&silent),
        Some(REMOVE_KEY_HOLDER_UNAVAILABLE),
        "{silent}"
    );
    let members = call_as(&fix, &fix.admin, MEMBERS, json!({ "roomId": room })).await;
    assert_eq!(members["payload"]["items"][0]["state"], "admitted");
}

/// `rooms/owner/revoke:tierUnknown` (declared retryable) means the VTA could not read the
/// room's tier from its host — this community — and signed nothing. That is the VTA not
/// reaching us, so it is `keyHolderUnavailable`, never `keyHolderRefused`, whose console
/// hint points an administrator at the VTC's ACL entry for a transport fault.
#[tokio::test]
async fn removal_0_2_a_tier_the_vta_could_not_read_is_unavailable_not_refused() {
    let mut fix = fixture().await;
    let (room, alice, _) = admitted_on_open_room(&mut fix).await;

    fix.vta.script(
        OWNER_REVOKE,
        Script::Refuse("rooms/owner/revoke:tierUnknown"),
    );
    let (_, answer) = admin_call(
        &mut fix,
        REMOVE,
        json!({ "roomId": room, "member": alice.did, "reason": "left the board" }),
    )
    .await;
    assert_eq!(
        error_code(&answer),
        Some(REMOVE_KEY_HOLDER_UNAVAILABLE),
        "{answer}"
    );
    let members = call_as(&fix, &fix.admin, MEMBERS, json!({ "roomId": room })).await;
    assert_eq!(members["payload"]["items"][0]["state"], "admitted");
}

/// Re-admission after a removal works: the withdrawal is keyed on time, and the fresh
/// credentials a second offer gives postdate it.
#[tokio::test]
async fn a_member_removed_at_0_2_can_be_admitted_again() {
    let mut fix = fixture().await;
    let (room, alice, _) = admitted_on_open_room(&mut fix).await;
    admin_call(
        &mut fix,
        REMOVE,
        json!({ "roomId": room, "member": alice.did, "reason": "left the board" }),
    )
    .await;
    // Issued from now, as the VTA issues them: after the withdrawal. A credential's
    // `validFrom` is written to the second, so one issued within the second of a
    // withdrawal reads as issued before it and stays withdrawn — fail closed.
    fix.vta.0.lock().unwrap().issue_from_now = true;
    tokio::time::sleep(Duration::from_millis(1100)).await;
    add_member(&mut fix, &room, &alice.did, &in_a_year()).await;
    let offers = call_as(&fix, &alice, OFFERS, json!({})).await;
    let offer = offers["payload"]["items"][0].clone();
    call_as(&fix, &alice, ACCEPT, json!({ "roomId": room })).await;
    let presentation = json!({
        "membership": offer["credentials"]["membership"],
        "authority": [offer["credentials"]["authority"]],
    });
    let read = read_as(&fix, &alice, &room, &presentation).await;
    assert!(read["payload"]["records"].is_array(), "re-admitted: {read}");
}

/// An `attributed` room with Alice admitted and joined, ready for a removal.
async fn joined_on_attributed_room(fix: &mut Fixture) -> (String, Party) {
    let room = create_room(fix, "attributed").await;
    let alice = member(fix).await;
    add_member(fix, &room, &alice.did, &in_a_year()).await;
    call_as(
        fix,
        &alice,
        ACCEPT,
        json!({ "roomId": room, "keyPackage": "S1A" }),
    )
    .await;
    fix.vta.clear_calls();
    (room, alice)
}

/// The `attributed` counterpart of [`a_member_removed_at_0_2_can_be_admitted_again`], on
/// the community's side: a member removed from a sealed room (withdrawn and dropped from
/// the group) is offered admission again and accepts with a fresh KeyPackage, and the
/// record says `admitted`. The member's own key holder accepting that second Welcome —
/// the old group a prior membership, not `alreadyJoined` (`rooms/keys/welcome/0.1`) — is
/// the VTA's, and is held end to end against a real MLS group in `vta-service`
/// (`room_owner_group::a_member_removed_from_an_attributed_room_is_admitted_again_and_reads_on`):
/// this harness's VTA is scripted and holds no group.
#[tokio::test]
async fn a_member_removed_from_an_attributed_room_can_be_admitted_again() {
    let mut fix = fixture().await;
    let (room, alice) = joined_on_attributed_room(&mut fix).await;
    let (_, removed) = admin_call(
        &mut fix,
        REMOVE,
        json!({ "roomId": room, "member": alice.did, "reason": "left the board" }),
    )
    .await;
    assert!(removed["payload"]["epoch"].is_number(), "{removed}");
    assert_eq!(state_in(&fix, &room, &alice.did).await, "removed");

    fix.vta.0.lock().unwrap().issue_from_now = true;
    tokio::time::sleep(Duration::from_millis(1100)).await;
    add_member(&mut fix, &room, &alice.did, &in_a_year()).await;
    let accepted = call_as(
        &fix,
        &alice,
        ACCEPT,
        json!({ "roomId": room, "keyPackage": "S1B" }),
    )
    .await;
    assert!(
        accepted["payload"]["welcome"].is_string(),
        "a Welcome for the re-admission: {accepted}"
    );
    assert_eq!(state_in(&fix, &room, &alice.did).await, "admitted");
}

/// `rooms/owner/group/remove/0.4` item 8.2: the VTA gave up an earlier removal it was
/// settling and did nothing of this one. The administrator is told so — and what to do —
/// nothing is recorded, and repeating the removal proceeds.
#[tokio::test]
async fn an_earlier_removal_the_vta_gave_up_is_surfaced_and_nothing_is_recorded() {
    let mut fix = fixture().await;
    let (room, alice) = joined_on_attributed_room(&mut fix).await;
    fix.vta.script(
        GROUP_REMOVE,
        Script::Refuse("rooms/owner/group/remove:earlierRemovalRefused"),
    );
    let (_, refused) = admin_call(
        &mut fix,
        REMOVE,
        json!({ "roomId": room, "member": alice.did, "reason": "left the board" }),
    )
    .await;
    assert_eq!(
        error_code(&refused),
        Some(REMOVE_KEY_HOLDER_REFUSED),
        "{refused}"
    );
    assert_eq!(
        refused["payload"]["details"]["code"], "rooms/owner/group/remove:earlierRemovalRefused",
        "{refused}"
    );
    let message = refused["payload"]["message"].as_str().unwrap();
    assert!(
        message.contains("did not take effect") && message.contains("Repeat this removal"),
        "{message}"
    );
    assert_eq!(state_in(&fix, &room, &alice.did).await, "admitted");

    let (_, removed) = admin_call(
        &mut fix,
        REMOVE,
        json!({ "roomId": room, "member": alice.did, "reason": "left the board" }),
    )
    .await;
    assert_eq!(removed["payload"]["epoch"], 3, "{removed}");
    assert_eq!(state_in(&fix, &room, &alice.did).await, "removed");
}

/// `rooms/owner/group/add/0.3` item 6.1: the VTA gave up an earlier removal from the room
/// it was settling and did nothing of this admission. The member is told nothing was done
/// and to send the same request again — never which member that removal concerned — and
/// nothing is recorded; the repeat proceeds.
#[tokio::test]
async fn an_acceptance_after_an_earlier_removal_the_vta_gave_up_is_refused_and_retried() {
    let mut fix = fixture().await;
    let room = create_room(&mut fix, "attributed").await;
    let alice = member(&fix).await;
    add_member(&mut fix, &room, &alice.did, &in_a_year()).await;
    fix.vta.script(
        GROUP_ADD,
        Script::Refuse("rooms/owner/group/add:earlierRemovalRefused"),
    );
    let refused = call_as(
        &fix,
        &alice,
        ACCEPT,
        json!({ "roomId": room, "keyPackage": "S1A" }),
    )
    .await;
    assert_eq!(
        tt_error_code(&refused),
        Some(ACCEPT_KEY_HOLDER_REFUSED),
        "{refused}"
    );
    assert_eq!(
        refused["payload"]["details"]["code"], "rooms/owner/group/add:earlierRemovalRefused",
        "{refused}"
    );
    let message = refused["payload"]["message"].as_str().unwrap();
    assert!(
        message.contains("nothing was done") && message.contains("send the same request again"),
        "{message}"
    );
    assert!(
        !refused.to_string().contains("refused by the stand-in"),
        "the VTA's own message is the administrators', not the member's: {refused}"
    );
    assert_eq!(fix.vta.group(&room).unwrap().1, 1, "nothing was admitted");

    let accepted = call_as(
        &fix,
        &alice,
        ACCEPT,
        json!({ "roomId": room, "keyPackage": "S1A" }),
    )
    .await;
    assert_eq!(accepted["payload"]["state"], "admitted", "{accepted}");
    assert_eq!(accepted["payload"]["epoch"], 2, "{accepted}");
}

// ─── a group's room bindings (`vtc/groups/bindings/*`) ──────────────────

const BINDINGS_ADD: &str = "https://trusttasks.org/spec/vtc/groups/bindings/add/0.1";
const BINDINGS_REMOVE: &str = "https://trusttasks.org/spec/vtc/groups/bindings/remove/0.1";
const BINDINGS_LIST: &str = "https://trusttasks.org/spec/vtc/groups/bindings/list/0.1";
const BINDINGS_ADD_ERR_NOT_FOUND: &str =
    vti_specs::vtc::groups::bindings::add::v0_1::error_codes::NOT_FOUND.code;
const BINDINGS_ADD_ERR_ROOM_NOT_FOUND: &str =
    vti_specs::vtc::groups::bindings::add::v0_1::error_codes::ROOM_NOT_FOUND.code;
const BINDINGS_ADD_ERR_BINDING_EXISTS: &str =
    vti_specs::vtc::groups::bindings::add::v0_1::error_codes::BINDING_EXISTS.code;
const BINDINGS_ADD_ERR_TOO_MANY_BINDINGS: &str =
    vti_specs::vtc::groups::bindings::add::v0_1::error_codes::TOO_MANY_BINDINGS.code;
const BINDINGS_REMOVE_ERR_NOT_FOUND: &str =
    vti_specs::vtc::groups::bindings::remove::v0_1::error_codes::NOT_FOUND.code;
const BINDINGS_REMOVE_ERR_BINDING_NOT_FOUND: &str =
    vti_specs::vtc::groups::bindings::remove::v0_1::error_codes::BINDING_NOT_FOUND.code;
const BINDINGS_LIST_ERR_NOT_FOUND: &str =
    vti_specs::vtc::groups::bindings::list::v0_1::error_codes::NOT_FOUND.code;

/// A closed static group stored directly, with `members` in it.
async fn a_group_with(fix: &Fixture, members: &[&Party]) -> String {
    use vtc_service::groups;
    let ks = fix.vtc.state.directory.ks();
    let group_id = format!("grp_{}", &uuid::Uuid::new_v4().simple().to_string()[..22]);
    let group: groups::Group = serde_json::from_value(json!({
        "groupId": group_id,
        "groupDid": format!("did:webvh:Qm{group_id}:groups.example"),
        "signingKeyId": "key-1",
        "name": "Board",
        "joinPolicy": "closed",
        "visibility": "members",
        "showMembers": "members",
        "issuesCredentials": false,
        "createdAt": "2026-10-20T00:00:00Z",
        "updatedAt": "2026-10-20T00:00:00Z",
    }))
    .unwrap();
    groups::put(ks, &group).await.unwrap();
    for m in members {
        join_group(fix, &group_id, m).await;
    }
    group_id
}

async fn join_group(fix: &Fixture, group_id: &str, who: &Party) {
    let ks = fix.vtc.state.directory.ks();
    let card = vtc_service::directory::cards::ensure(
        ks,
        &who.did,
        &fix.vtc.state.directory.settings(),
        None,
    )
    .await
    .unwrap();
    vtc_service::groups::put_membership(
        ks,
        &vtc_service::groups::Membership {
            group_id: group_id.to_string(),
            entry_id: card.entry_id,
            source: "added".into(),
            since: SystemTime::now(),
            state: "active".into(),
            credential_id: None,
            credential_valid_until: None,
        },
    )
    .await
    .unwrap();
}

fn room_binding(room: &str) -> Value {
    json!({ "kind": "room", "roomId": room, "actions": ["read"], "validFor": "P30D" })
}

async fn bind(fix: &mut Fixture, group: &str, room: &str) -> Value {
    let (status, reply) = admin_call(
        fix,
        BINDINGS_ADD,
        json!({ "groupId": group, "binding": room_binding(room), "reason": "the board's room" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    reply["payload"]["binding"].clone()
}

async fn reconcile(fix: &Fixture) -> vtc_service::groups::bindings::Report {
    vtc_service::groups::bindings::reconcile(&fix.vtc.state, SystemTime::now())
        .await
        .unwrap()
}

/// A room binding offers every member of the group admission; they accept as from any
/// offer; before their authority lapses the community renews it into
/// `offers/list/0.4`'s `renewals`; and leaving the group owes their removal.
#[tokio::test]
async fn a_room_binding_admits_renews_and_withdraws_a_groups_members() {
    let mut fix = fixture().await;
    let room = create_room(&mut fix, "open").await;
    let alice = member(&fix).await;
    let group = a_group_with(&fix, &[&alice]).await;

    let binding = bind(&mut fix, &group, &room).await;
    assert_eq!(binding["state"], "active");
    let id = binding["bindingId"].as_str().unwrap().to_string();

    let report = reconcile(&fix).await;
    assert_eq!(report.offered, vec![(room.clone(), alice.did.clone())]);
    assert!(reconcile(&fix).await.offered.is_empty(), "offered once");

    let offers = call_as(&fix, &alice, OFFERS, json!({})).await;
    assert_eq!(
        offers["payload"]["items"][0]["roomId"],
        room.as_str(),
        "{offers}"
    );
    assert!(offers["payload"].get("renewals").is_none());
    let accepted = call_as(&fix, &alice, ACCEPT, json!({ "roomId": room })).await;
    assert_eq!(accepted["payload"]["state"], "admitted", "{accepted}");

    // Due: within a third of 30 days of the expiry.
    let rooms = &fix.vtc.state.community_rooms;
    let mut record = rooms.member(&room, &alice.did).await.unwrap().unwrap();
    assert_eq!(record.sources, vec![id.clone()]);
    let old_until = vtc_service::clock::secs(SystemTime::now() + vtc_service::clock::days(5));
    record.valid_until = old_until.clone();
    rooms.put_member(&record).await.unwrap();
    fix.vta.clear_calls();
    let report = reconcile(&fix).await;
    assert_eq!(report.renewed, vec![(room.clone(), alice.did.clone())]);
    assert_eq!(
        fix.vta.types_called(),
        vec![ISSUE_MEMBERSHIP.to_string(), ISSUE_AUTHORITY.to_string()],
        "a renewal is a membership and an authority, never an invitation"
    );
    let offers = call_as(&fix, &alice, OFFERS, json!({})).await;
    let renewal = &offers["payload"]["renewals"][0];
    assert_eq!(renewal["roomId"], room.as_str(), "{offers}");
    assert_eq!(renewal["renewsAt"], old_until.as_str());
    assert!(renewal["credentials"]["authority"].is_string());
    assert!(renewal["credentials"].get("invitation").is_none());
    let record = rooms.member(&room, &alice.did).await.unwrap().unwrap();
    assert_eq!(
        record.valid_until,
        renewal["validUntil"].as_str().unwrap(),
        "the renewed expiry is the admission's own"
    );
    // Leaving the group: nothing else covers her, so her removal is owed.
    vtc_service::groups::remove_membership(
        fix.vtc.state.directory.ks(),
        &group,
        &vtc_service::directory::cards::entry_of(fix.vtc.state.directory.ks(), &alice.did)
            .await
            .unwrap()
            .unwrap(),
    )
    .await
    .unwrap();
    let report = reconcile(&fix).await;
    assert_eq!(report.withdrawn, vec![(room.clone(), alice.did.clone())]);
    assert!(
        rooms
            .pending_removal(&room, &alice.did)
            .await
            .unwrap()
            .is_some()
    );
}

const EVENT_CREATE: &str = "https://trusttasks.org/spec/vtc/events/create/0.4";
const EVENT_PUBLISH: &str = "https://trusttasks.org/spec/vtc/events/publish/0.4";
const EVENT_REGISTER: &str = "https://trusttasks.org/spec/vtc/events/registrations/register/0.3";
const EVENT_WITHDRAW: &str = "https://trusttasks.org/spec/vtc/events/registrations/withdraw/0.3";
const ATTACH: &str = "https://trusttasks.org/spec/vtc/events/attachments/add/0.1";
const DETACH: &str = "https://trusttasks.org/spec/vtc/events/attachments/remove/0.1";

/// A published event with a visible roster, run by the community's administrator.
async fn visible_event(fix: &Fixture) -> String {
    let start = vtc_service::clock::local_secs(SystemTime::now() + vtc_service::clock::days(7));
    let created = call_as(
        fix,
        &fix.admin,
        EVENT_CREATE,
        json!({
            "title": "Soldering night",
            "when": { "start": start.to_string(), "timeZone": "Etc/UTC", "duration": "PT2H" },
            "roster": "visible",
        }),
    )
    .await;
    let id = created["payload"]["event"]["eventId"]
        .as_str()
        .unwrap_or_else(|| panic!("{created}"))
        .to_string();
    let published = call_as(fix, &fix.admin, EVENT_PUBLISH, json!({ "eventId": id })).await;
    assert_eq!(
        published["payload"]["event"]["status"], "published",
        "{published}"
    );
    id
}

/// VTI-EVT-240 – 242: a room bound to an event's roster offers admission to each registrant
/// going, records the attachment as the admission's source, owes the removal of one who
/// withdraws, and is forgotten once its hosts detach it and nothing names it.
#[tokio::test]
async fn vti_evt_240_a_room_bound_to_an_events_roster_follows_it() {
    let mut fix = fixture().await;
    let room = create_room(&mut fix, "open").await;
    let alice = member(&fix).await;
    let id = visible_event(&fix).await;
    let reg = call_as(
        &fix,
        &alice,
        EVENT_REGISTER,
        json!({ "eventId": id, "status": "going" }),
    )
    .await;
    assert_eq!(reg["payload"]["registration"]["status"], "going", "{reg}");

    let attached = call_as(
        &fix,
        &fix.admin,
        ATTACH,
        json!({ "eventId": id, "kind": "room", "roomId": room }),
    )
    .await;
    let att = attached["payload"]["attachment"]["attachmentId"]
        .as_str()
        .unwrap_or_else(|| panic!("{attached}"))
        .to_string();
    assert_eq!(attached["payload"]["attachment"]["admits"], "going");

    let report = reconcile(&fix).await;
    assert_eq!(report.offered, vec![(room.clone(), alice.did.clone())]);
    let rooms = &fix.vtc.state.community_rooms;
    let record = rooms.member(&room, &alice.did).await.unwrap().unwrap();
    assert_eq!(
        record.sources,
        vec![att.clone()],
        "VTI-EVT-240: the binding is the source"
    );
    assert!(reconcile(&fix).await.offered.is_empty(), "offered once");

    // VTI-EVT-241: a withdrawal owes the removal of an admission nothing else covers.
    let withdrawn = call_as(&fix, &alice, EVENT_WITHDRAW, json!({ "eventId": id })).await;
    assert_eq!(
        withdrawn["payload"]["registration"]["status"], "withdrawn",
        "{withdrawn}"
    );
    let report = reconcile(&fix).await;
    assert_eq!(report.withdrawn, vec![(room.clone(), alice.did.clone())]);

    // VTI-EVT-242: detached, it is forgotten once no admission names it.
    let detached = call_as(&fix, &fix.admin, DETACH, json!({ "attachmentId": att })).await;
    assert_eq!(
        detached["payload"]["attachmentId"],
        att.as_str(),
        "{detached}"
    );
    let report = reconcile(&fix).await;
    assert!(report.deleted.contains(&att), "{report:?}");
    assert!(
        vtc_service::community_events::attachments::get(&fix.vtc.state.events_ks, &att)
            .await
            .unwrap()
            .is_none()
    );
}

/// VTI-EVT-241: a room binding stands after the event ends only until the community's
/// retention period for event rooms runs out; then it covers nobody.
#[tokio::test]
async fn vti_evt_241_an_event_rooms_binding_ends_with_its_retention() {
    let mut fix = fixture().await;
    let room = create_room(&mut fix, "open").await;
    let alice = member(&fix).await;
    let id = visible_event(&fix).await;
    call_as(
        &fix,
        &alice,
        EVENT_REGISTER,
        json!({ "eventId": id, "status": "going" }),
    )
    .await;
    let attached = call_as(
        &fix,
        &fix.admin,
        ATTACH,
        json!({ "eventId": id, "kind": "room", "roomId": room }),
    )
    .await;
    let att = attached["payload"]["attachment"]["attachmentId"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(reconcile(&fix).await.offered.len(), 1);
    // A day after the event ends, with no days of retention (the room's own authority, a year,
    // still stands).
    fix.vtc
        .state
        .config
        .write()
        .await
        .events
        .room_retention_days = 0;
    let later = SystemTime::now() + vtc_service::clock::days(8);
    let report = vtc_service::groups::bindings::reconcile(&fix.vtc.state, later)
        .await
        .unwrap();
    assert_eq!(report.withdrawn, vec![(room.clone(), alice.did.clone())]);
    // Nothing names it any longer, so it goes in the same pass.
    assert!(report.deleted.contains(&att), "{report:?}");
}

// ─── an event's opt-in room (VTI-EVT-244, 246) ──────────────────────────

const EVENT_CANCEL: &str = "https://trusttasks.org/spec/vtc/events/cancel/0.4";
const ENTER: &str = "https://trusttasks.org/spec/vtc/events/attachments/enter/0.1";
const LEAVE: &str = "https://trusttasks.org/spec/vtc/events/attachments/leave/0.1";
const DISCLOSURE: &str = "Those in this room see each other.";

use vti_specs::vtc::events::attachments as ea;
const ATT_ENTER_ERR_EVENTS_OFF: &str = ea::enter::v0_1::error_codes::EVENTS_OFF.code;
const ATT_ENTER_ERR_EVENT_CANCELLED: &str = ea::enter::v0_1::error_codes::EVENT_CANCELLED.code;
const ATT_ENTER_ERR_ATTACHMENT_NOT_FOUND: &str =
    ea::enter::v0_1::error_codes::ATTACHMENT_NOT_FOUND.code;
const ATT_ENTER_ERR_NOT_OPT_IN: &str = ea::enter::v0_1::error_codes::NOT_OPT_IN.code;
const ATT_ENTER_ERR_NOT_GOING: &str = ea::enter::v0_1::error_codes::NOT_GOING.code;
const ATT_ENTER_ERR_DISCLOSURE_CHANGED: &str =
    ea::enter::v0_1::error_codes::DISCLOSURE_CHANGED.code;
const ATT_LEAVE_ERR_EVENTS_OFF: &str = ea::leave::v0_1::error_codes::EVENTS_OFF.code;
const ATT_LEAVE_ERR_ATTACHMENT_NOT_FOUND: &str =
    ea::leave::v0_1::error_codes::ATTACHMENT_NOT_FOUND.code;
const ATT_LEAVE_ERR_NOT_OPT_IN: &str = ea::leave::v0_1::error_codes::NOT_OPT_IN.code;

/// A published event with a hidden roster, run by the community's administrator.
async fn hidden_event(fix: &Fixture) -> String {
    let start = vtc_service::clock::local_secs(SystemTime::now() + vtc_service::clock::days(7));
    let created = call_as(
        fix,
        &fix.admin,
        EVENT_CREATE,
        json!({
            "title": "Support circle",
            "when": { "start": start.to_string(), "timeZone": "Etc/UTC", "duration": "PT2H" },
            "roster": "hidden",
        }),
    )
    .await;
    let id = created["payload"]["event"]["eventId"]
        .as_str()
        .unwrap_or_else(|| panic!("{created}"))
        .to_string();
    let published = call_as(fix, &fix.admin, EVENT_PUBLISH, json!({ "eventId": id })).await;
    assert_eq!(
        published["payload"]["event"]["status"], "published",
        "{published}"
    );
    id
}

async fn going(fix: &Fixture, who: &Party, event: &str) {
    let reg = call_as(
        fix,
        who,
        EVENT_REGISTER,
        json!({ "eventId": event, "status": "going" }),
    )
    .await;
    assert_eq!(reg["payload"]["registration"]["status"], "going", "{reg}");
}

async fn opt_in_room(fix: &Fixture, event: &str, room: &str) -> String {
    let attached = call_as(
        fix,
        &fix.admin,
        ATTACH,
        json!({ "eventId": event, "kind": "optInRoom", "roomId": room, "disclosure": DISCLOSURE }),
    )
    .await;
    attached["payload"]["attachment"]["attachmentId"]
        .as_str()
        .unwrap_or_else(|| panic!("{attached}"))
        .to_string()
}

fn entering(event: &str, att: &str) -> Value {
    json!({
        "eventId": event,
        "attachmentId": att,
        "disclosureDigest": vtc_service::community_events::attachments::disclosure_digest(DISCLOSURE),
    })
}

/// VTI-EVT-244, 246: an opt-in room admits nobody of the community's own accord; a registrant
/// going enters by their own request, is offered admission with the entry as its source, and
/// accepts as from any offer; leaving, withdrawing the registration and detaching the room each
/// owe the removal — and a registrant who withdrew is not readmitted by registering again.
#[tokio::test]
async fn vti_evt_246_an_opt_in_room_admits_only_on_a_registrants_own_entry() {
    let mut fix = fixture().await;
    let room = create_room(&mut fix, "open").await;
    let alice = member(&fix).await;
    let bob = member(&fix).await;
    let id = hidden_event(&fix).await;
    going(&fix, &alice, &id).await;
    going(&fix, &bob, &id).await;
    let att = opt_in_room(&fix, &id, &room).await;

    // VTI-EVT-244: nobody is admitted of the community's own accord.
    assert!(reconcile(&fix).await.offered.is_empty());

    let entered = call_as(&fix, &alice, ENTER, entering(&id, &att)).await;
    assert_eq!(entered["payload"]["changed"], true, "{entered}");
    assert_eq!(entered["payload"]["attachment"]["kind"], "optInRoom");
    let again = call_as(&fix, &alice, ENTER, entering(&id, &att)).await;
    assert_eq!(again["payload"]["changed"], false, "{again}");

    let report = reconcile(&fix).await;
    assert_eq!(report.offered, vec![(room.clone(), alice.did.clone())]);
    let rooms = &fix.vtc.state.community_rooms;
    let record = rooms.member(&room, &alice.did).await.unwrap().unwrap();
    assert_eq!(record.sources, vec![att.clone()], "the entry is the source");
    let accepted = call_as(&fix, &alice, ACCEPT, json!({ "roomId": room })).await;
    assert_eq!(accepted["payload"]["state"], "admitted", "{accepted}");

    // Nothing about the entry reaches the hosts.
    let listed = call_as(
        &fix,
        &fix.admin,
        "https://trusttasks.org/spec/vtc/events/attachments/list/0.1",
        json!({ "eventId": id }),
    )
    .await;
    assert!(
        !listed.to_string().contains(&alice.did),
        "the listing names nobody who entered: {listed}"
    );

    // Leaving owes the removal; the registration stands.
    let left = call_as(
        &fix,
        &alice,
        LEAVE,
        json!({ "eventId": id, "attachmentId": att }),
    )
    .await;
    assert_eq!(left["payload"]["changed"], true, "{left}");
    let report = reconcile(&fix).await;
    assert_eq!(report.withdrawn, vec![(room.clone(), alice.did.clone())]);
    let left = call_as(
        &fix,
        &alice,
        LEAVE,
        json!({ "eventId": id, "attachmentId": att }),
    )
    .await;
    assert_eq!(left["payload"]["changed"], false, "{left}");

    // Withdrawing the registration ends the entry, for good.
    let entered = call_as(&fix, &bob, ENTER, entering(&id, &att)).await;
    assert_eq!(entered["payload"]["changed"], true, "{entered}");
    assert_eq!(
        reconcile(&fix).await.offered,
        vec![(room.clone(), bob.did.clone())]
    );
    let withdrawn = call_as(&fix, &bob, EVENT_WITHDRAW, json!({ "eventId": id })).await;
    assert_eq!(
        withdrawn["payload"]["registration"]["status"], "withdrawn",
        "{withdrawn}"
    );
    assert_eq!(
        reconcile(&fix).await.withdrawn,
        vec![(room.clone(), bob.did.clone())]
    );
    going(&fix, &bob, &id).await;
    let report = reconcile(&fix).await;
    assert!(
        report.offered.is_empty(),
        "registering again does not readmit: {report:?}"
    );

    // A persona enters as itself (VTI-EVT-230), and accepts its offer as the member it is.
    let persona = Party::new();
    let ks = &fix.vtc.state.events_ks;
    let mut reg = vtc_service::community_events::registrations_of(ks, &id)
        .await
        .unwrap()
        .into_iter()
        .find(|r| r.status == vtc_service::community_events::RegStatus::Going)
        .unwrap();
    reg.registration_id = vtc_service::community_events::new_id_with("reg");
    reg.entry_id = persona.did.clone();
    reg.registrant_did = Some(persona.did.clone());
    reg.persona = true;
    vtc_service::community_events::put_registration(ks, &reg)
        .await
        .unwrap();
    let offers = call_as(&fix, &persona, OFFERS, json!({})).await;
    assert_eq!(
        error_code(&offers),
        Some(OFFERS_LIST_NOT_A_MEMBER),
        "a persona that has not entered is offered nothing: {offers}"
    );
    let entered = call_as(&fix, &persona, ENTER, entering(&id, &att)).await;
    assert_eq!(entered["payload"]["changed"], true, "{entered}");
    assert_eq!(
        reconcile(&fix).await.offered,
        vec![(room.clone(), persona.did.clone())]
    );
    let offers = call_as(&fix, &persona, OFFERS, json!({})).await;
    assert_eq!(
        offers["payload"]["items"][0]["roomId"],
        room.as_str(),
        "{offers}"
    );
    let accepted = call_as(&fix, &persona, ACCEPT, json!({ "roomId": room })).await;
    assert_eq!(accepted["payload"]["state"], "admitted", "{accepted}");

    // Detaching the room owes the removal of every admission it was the source of, and forgets
    // its entries.
    let detached = call_as(&fix, &fix.admin, DETACH, json!({ "attachmentId": att })).await;
    assert_eq!(
        detached["payload"]["attachmentId"],
        att.as_str(),
        "{detached}"
    );
    let report = reconcile(&fix).await;
    assert_eq!(report.withdrawn, vec![(room.clone(), persona.did.clone())]);
    assert!(report.deleted.contains(&att), "{report:?}");
    assert!(
        vtc_service::community_events::attachments::entries_of(ks, &att)
            .await
            .unwrap()
            .is_empty()
    );
}

/// VTI-EVT-246: each declared refusal of `attachments/enter` and `attachments/leave`.
#[tokio::test]
async fn vti_evt_246_entering_and_leaving_refusals() {
    let mut fix = fixture().await;
    let room = create_room(&mut fix, "open").await;
    let alice = member(&fix).await;
    let carol = member(&fix).await;
    let id = hidden_event(&fix).await;
    going(&fix, &alice, &id).await;
    let att = opt_in_room(&fix, &id, &room).await;
    let leaving = json!({ "eventId": id, "attachmentId": att });

    // Not going.
    let r = call_as(&fix, &carol, ENTER, entering(&id, &att)).await;
    assert_eq!(tt_error_code(&r), Some(ATT_ENTER_ERR_NOT_GOING), "{r}");
    // A disclosure other than the room's.
    let mut stale = entering(&id, &att);
    stale["disclosureDigest"] =
        json!(vtc_service::community_events::attachments::disclosure_digest("Something else."));
    let r = call_as(&fix, &alice, ENTER, stale).await;
    assert_eq!(
        tt_error_code(&r),
        Some(ATT_ENTER_ERR_DISCLOSURE_CHANGED),
        "{r}"
    );
    // No such attachment.
    let missing = "att_AAAAAAAAAAAAAAAAAAAAAA";
    let r = call_as(&fix, &alice, ENTER, entering(&id, missing)).await;
    assert_eq!(
        tt_error_code(&r),
        Some(ATT_ENTER_ERR_ATTACHMENT_NOT_FOUND),
        "{r}"
    );
    let r = call_as(
        &fix,
        &alice,
        LEAVE,
        json!({ "eventId": id, "attachmentId": missing }),
    )
    .await;
    assert_eq!(
        tt_error_code(&r),
        Some(ATT_LEAVE_ERR_ATTACHMENT_NOT_FOUND),
        "{r}"
    );
    // Not an opt-in room.
    let material = call_as(
        &fix,
        &fix.admin,
        ATTACH,
        json!({ "eventId": id, "kind": "material", "material": { "name": "Kit list", "url": "https://example.org/kit.pdf" } }),
    )
    .await;
    let mat = material["payload"]["attachment"]["attachmentId"]
        .as_str()
        .unwrap_or_else(|| panic!("{material}"))
        .to_string();
    let r = call_as(&fix, &alice, ENTER, entering(&id, &mat)).await;
    assert_eq!(tt_error_code(&r), Some(ATT_ENTER_ERR_NOT_OPT_IN), "{r}");
    let r = call_as(
        &fix,
        &alice,
        LEAVE,
        json!({ "eventId": id, "attachmentId": mat }),
    )
    .await;
    assert_eq!(tt_error_code(&r), Some(ATT_LEAVE_ERR_NOT_OPT_IN), "{r}");
    // Events turned off.
    fix.vtc.state.config.write().await.events.enabled = false;
    let r = call_as(&fix, &alice, ENTER, entering(&id, &att)).await;
    assert_eq!(tt_error_code(&r), Some(ATT_ENTER_ERR_EVENTS_OFF), "{r}");
    let r = call_as(&fix, &alice, LEAVE, leaving).await;
    assert_eq!(tt_error_code(&r), Some(ATT_LEAVE_ERR_EVENTS_OFF), "{r}");
    fix.vtc.state.config.write().await.events.enabled = true;
    // A cancelled event.
    let cancelled = call_as(
        &fix,
        &fix.admin,
        EVENT_CANCEL,
        json!({ "eventId": id, "reason": "venue closed" }),
    )
    .await;
    assert_eq!(
        cancelled["payload"]["event"]["status"], "cancelled",
        "{cancelled}"
    );
    let r = call_as(&fix, &alice, ENTER, entering(&id, &att)).await;
    assert_eq!(
        tt_error_code(&r),
        Some(ATT_ENTER_ERR_EVENT_CANCELLED),
        "{r}"
    );
}

/// An administrator's direct admission is a source of its own: a binding that also
/// covers the member never removes them when they leave the group.
#[tokio::test]
async fn a_direct_admission_outlives_the_binding_that_also_covered_it() {
    let mut fix = fixture().await;
    let room = create_room(&mut fix, "open").await;
    let bob = member(&fix).await;
    let added = add_member(&mut fix, &room, &bob.did, &in_a_year()).await;
    assert_eq!(added["payload"]["member"]["state"], "offered", "{added}");
    let group = a_group_with(&fix, &[&bob]).await;
    let id = bind(&mut fix, &group, &room).await["bindingId"]
        .as_str()
        .unwrap()
        .to_string();
    let report = reconcile(&fix).await;
    assert!(report.offered.is_empty());
    assert_eq!(report.covered, vec![(room.clone(), bob.did.clone())]);
    assert_eq!(
        fix.vtc
            .state
            .community_rooms
            .member(&room, &bob.did)
            .await
            .unwrap()
            .unwrap()
            .sources,
        vec!["direct".to_string(), id.clone()]
    );

    // The binding goes: it named an admission, so it is removed through the reconciler.
    let (status, removed) = admin_call(
        &mut fix,
        BINDINGS_REMOVE,
        json!({ "groupId": group, "bindingId": id, "reason": "the board moved" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{removed}");
    assert_eq!(removed["payload"]["state"], "removing");
    let report = reconcile(&fix).await;
    assert!(report.withdrawn.is_empty(), "the direct admission stands");
    assert_eq!(report.deleted, vec![id]);
    let record = fix
        .vtc
        .state
        .community_rooms
        .member(&room, &bob.did)
        .await
        .unwrap()
        .unwrap();
    assert!(record.sources.is_empty() && record.state == "offered");
}

#[tokio::test]
async fn vtc_groups_bindings_add_refuses_what_its_specification_declares() {
    let mut fix = fixture().await;
    let room = create_room(&mut fix, "open").await;
    let group = a_group_with(&fix, &[]).await;
    let add = |group: &str, binding: Value| json!({ "groupId": group, "binding": binding, "reason": "why" });

    let (_, doc) = admin_call(
        &mut fix,
        BINDINGS_ADD,
        add("grp_NoSuchGroupNoSuchGrp", room_binding(&room)),
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        Some(BINDINGS_ADD_ERR_NOT_FOUND),
        "{doc}"
    );

    let (_, doc) = admin_call(
        &mut fix,
        BINDINGS_ADD,
        add(
            &group,
            room_binding("did:webvh:QmNoSuchRoom:rooms.example:x"),
        ),
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        Some(BINDINGS_ADD_ERR_ROOM_NOT_FOUND),
        "{doc}"
    );

    bind(&mut fix, &group, &room).await;
    let (_, doc) = admin_call(&mut fix, BINDINGS_ADD, add(&group, room_binding(&room))).await;
    assert_eq!(
        tt_error_code(&doc),
        Some(BINDINGS_ADD_ERR_BINDING_EXISTS),
        "{doc}"
    );

    let ks = fix.vtc.state.directory.ks();
    for n in 1..vtc_service::groups::bindings::MAX_BINDINGS {
        let mut spec = room_binding(&room);
        spec["validFor"] = json!(format!("P{n}D"));
        vtc_service::groups::bindings::put(
            ks,
            &vtc_service::groups::bindings::Binding {
                binding_id: vtc_service::groups::bindings::new_binding_id(),
                group_id: group.clone(),
                binding: spec,
                state: "active".into(),
                created_at: SystemTime::now(),
                created_by: fix.admin.did.clone(),
                reason: "filler".into(),
                delegated_by: None,
            },
        )
        .await
        .unwrap();
    }
    let mut spec = room_binding(&room);
    spec["validFor"] = json!("P999D");
    let (_, doc) = admin_call(&mut fix, BINDINGS_ADD, add(&group, spec)).await;
    assert_eq!(
        tt_error_code(&doc),
        Some(BINDINGS_ADD_ERR_TOO_MANY_BINDINGS),
        "{doc}"
    );
}

#[tokio::test]
async fn vtc_groups_bindings_remove_refuses_what_its_specification_declares() {
    let mut fix = fixture().await;
    let group = a_group_with(&fix, &[]).await;
    let (_, doc) = admin_call(
        &mut fix,
        BINDINGS_REMOVE,
        json!({ "groupId": "grp_NoSuchGroupNoSuchGrp", "bindingId": "gb_NoSuchBindingNoSuchBi", "reason": "x" }),
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        Some(BINDINGS_REMOVE_ERR_NOT_FOUND),
        "{doc}"
    );
    let (_, doc) = admin_call(
        &mut fix,
        BINDINGS_REMOVE,
        json!({ "groupId": group, "bindingId": "gb_NoSuchBindingNoSuchBi", "reason": "x" }),
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        Some(BINDINGS_REMOVE_ERR_BINDING_NOT_FOUND),
        "{doc}"
    );

    // One that covered nobody goes at once.
    let room = create_room(&mut fix, "open").await;
    let id = bind(&mut fix, &group, &room).await["bindingId"]
        .as_str()
        .unwrap()
        .to_string();
    let (_, doc) = admin_call(
        &mut fix,
        BINDINGS_REMOVE,
        json!({ "groupId": group, "bindingId": id, "reason": "x" }),
    )
    .await;
    assert_eq!(doc["payload"]["state"], "removed", "{doc}");
}

#[tokio::test]
async fn vtc_groups_bindings_list_refuses_what_its_specification_declares() {
    let mut fix = fixture().await;
    let room = create_room(&mut fix, "open").await;
    let group = a_group_with(&fix, &[]).await;
    bind(&mut fix, &group, &room).await;
    let (_, listed) = admin_call(&mut fix, BINDINGS_LIST, json!({ "groupId": group })).await;
    assert_eq!(
        listed["payload"]["items"][0]["binding"]["roomId"],
        room.as_str(),
        "{listed}"
    );

    // A member who manages nothing: notFound, as for a group that does not exist.
    let carol = member(&fix).await;
    let doc = call_as(&fix, &carol, BINDINGS_LIST, json!({ "groupId": group })).await;
    assert_eq!(
        tt_error_code(&doc),
        Some(BINDINGS_LIST_ERR_NOT_FOUND),
        "{doc}"
    );
}

// ─── archive, unarchive, remove (`rooms::community_lifecycle`) ──────────

/// Offer `who` admission to an open room, have them accept, and answer the credentials
/// the offer handed them as a presentation.
async fn admit_open(fix: &mut Fixture, room: &str, who: &Party) -> Value {
    let added = add_member(fix, room, &who.did, &in_a_year()).await;
    assert_eq!(added["payload"]["member"]["state"], "offered", "{added}");
    let offers = call_as(fix, who, OFFERS, json!({})).await;
    let offer = offers["payload"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["roomId"] == room)
        .cloned()
        .expect("the offer");
    let accepted = call_as(fix, who, ACCEPT, json!({ "roomId": room })).await;
    assert_eq!(accepted["payload"]["state"], "admitted", "{accepted}");
    json!({
        "membership": offer["credentials"]["membership"],
        "authority": [offer["credentials"]["authority"]],
    })
}

async fn put_record(fix: &Fixture, who: &Party, room: &str, key: &str, p: &Value) -> Value {
    call_as(
        fix,
        who,
        vti_rooms::wire::ROOMS_RECORDS_PUT_V3_TYPE,
        json!({
            "roomId": room, "key": key, "presentation": p,
            "cleartext": { "body": "the board met" },
        }),
    )
    .await
}

async fn get_record(fix: &Fixture, who: &Party, room: &str, key: &str, p: &Value) -> Value {
    call_as(
        fix,
        who,
        vti_rooms::wire::ROOMS_RECORDS_GET_V2_TYPE,
        json!({ "roomId": room, "key": key, "presentation": p }),
    )
    .await
}

fn is_refused(reply: &Value) -> bool {
    reply["type"]
        .as_str()
        .is_some_and(|t| t.contains("trust-task-error"))
}

async fn status_of(fix: &Fixture, room: &str) -> Value {
    let got = call_as(fix, &fix.admin, GET_V4, json!({ "roomId": room })).await;
    got["payload"]["room"]["status"].clone()
}

/// Run the lifecycle worker as if `ahead` had passed, so every backoff and grace period
/// shorter than that is due.
async fn worker(fix: &Fixture, ahead: Duration) {
    vtc_service::rooms::community_lifecycle::run_once(
        &fix.vtc.state,
        vti_rooms::clock::now() + ahead,
    )
    .await
    .expect("a lifecycle pass");
}

/// Archived read-only: the host refuses every member write and keeps serving reads, nobody
/// is admitted, open offers are withdrawn — and unarchiving undoes all of it but the offers.
#[tokio::test]
async fn a_room_archived_read_only_keeps_reads_and_refuses_writes() {
    let mut fix = fixture().await;
    let room = create_room(&mut fix, "open").await;
    let alice = member(&fix).await;
    let p = admit_open(&mut fix, &room, &alice).await;
    let put = put_record(&fix, &alice, &room, "minutes", &p).await;
    assert_eq!(put["payload"]["version"], 1, "{put}");
    // An open offer, withdrawn by the archival.
    let bob = member(&fix).await;
    add_member(&mut fix, &room, &bob.did, &in_a_year()).await;

    fix.vta.clear_calls();
    let (status, archived) = admin_call(
        &mut fix,
        ARCHIVE,
        json!({ "roomId": room, "access": "readOnly", "reason": "the cycle closed" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{archived}");
    let a = &archived["payload"];
    assert_eq!(a["changed"], true);
    assert_eq!(a["withdrawnOffers"], 1);
    assert_eq!(a["room"]["status"]["state"], "archived");
    assert_eq!(a["room"]["status"]["access"], "readOnly");
    assert_eq!(a["room"]["status"]["changedBy"], fix.admin.did);
    // Bob's offer's credentials were withdrawn at the host (item 4); nothing else.
    assert_eq!(fix.vta.types_called(), vec![OWNER_REVOKE]);
    assert_eq!(
        fix.vta.calls()[0].1["withdraw"],
        json!([{ "kind": "subject", "subject": bob.did }])
    );
    assert!(a.get("revokedAt").is_some(), "{archived}");
    assert_eq!(
        call_as(&fix, &bob, OFFERS, json!({})).await["payload"]["items"],
        json!([])
    );

    // Reads work; writes do not, whatever the credentials confer.
    let read = get_record(&fix, &alice, &room, "minutes", &p).await;
    assert_eq!(
        read["payload"]["cleartext"]["body"], "the board met",
        "{read}"
    );
    let refused = put_record(&fix, &alice, &room, "agenda", &p).await;
    assert!(is_refused(&refused), "{refused}");
    assert!(refused.to_string().contains("archived"), "{refused}");

    // Nobody is admitted.
    let carol = member(&fix).await;
    let r = add_member(&mut fix, &room, &carol.did, &in_a_year()).await;
    assert_eq!(tt_error_code(&r), Some(ADD_WRONG_STATE), "{r}");
    assert_eq!(r["payload"]["details"]["state"], "archived");

    // A repeat changes nothing.
    let (_, again) = admin_call(
        &mut fix,
        ARCHIVE,
        json!({ "roomId": room, "access": "readOnly", "reason": "again" }),
    )
    .await;
    assert_eq!(again["payload"]["changed"], false, "{again}");

    // Unarchived: writes again.
    let (_, un) = admin_call(
        &mut fix,
        UNARCHIVE,
        json!({ "roomId": room, "reason": "reopened" }),
    )
    .await;
    assert_eq!(un["payload"]["room"]["status"]["state"], "active", "{un}");
    let put = put_record(&fix, &alice, &room, "agenda", &p).await;
    assert_eq!(put["payload"]["version"], 2, "{put}");
    // Unarchiving an active room changes nothing.
    let (_, un) = admin_call(
        &mut fix,
        UNARCHIVE,
        json!({ "roomId": room, "reason": "again" }),
    )
    .await;
    assert_eq!(un["payload"]["changed"], false, "{un}");

    let audit = audit_rows(&fix).await;
    assert!(audit.contains("\"archived\"") && audit.contains("\"unarchived\""));
}

/// Records that share a version stay while their room is archived, and have one each once it
/// is unarchived, without a restart: who asks only for what is new learns of both.
#[tokio::test]
async fn unarchiving_a_room_gives_its_records_a_version_each() {
    use vti_rooms::storage;
    let mut fix = fixture().await;
    fix.vta.0.lock().unwrap().issue_from_now = true;
    let room = create_room(&mut fix, "open").await;
    let alice = member(&fix).await;
    let p = admit_open(&mut fix, &room, &alice).await;
    put_record(&fix, &alice, &room, "minutes", &p).await;
    put_record(&fix, &alice, &room, "agenda", &p).await;
    // As a host that stopped between a record's write and the room's counter left it.
    let records = fix.vtc.state.room_records_ks.clone();
    let mut second = storage::get_record(&records, &room, "agenda")
        .await
        .unwrap();
    second.version = 1;
    let row = storage::record_storage_key(&room, "agenda");
    records.insert(row, &second).await.unwrap();
    storage::reindex_room(&records, &room).await.unwrap();

    let archive = json!({ "roomId": room, "access": "readOnly", "reason": "kept" });
    admin_call(&mut fix, ARCHIVE, archive).await;
    let versions = async || {
        let mut out = Vec::new();
        for key in ["agenda", "minutes"] {
            let record = storage::get_record(&records, &room, key).await.unwrap();
            out.push(record.version);
        }
        out
    };
    assert_eq!(versions().await, [1, 1]);
    let unarchive = json!({ "roomId": room, "reason": "reopened" });
    let (_, un) = admin_call(&mut fix, UNARCHIVE, unarchive).await;
    assert_eq!(un["payload"]["room"]["status"]["state"], "active", "{un}");
    let after = versions().await;
    assert!(after.iter().all(|v| *v > 1), "{after:?}");
    assert_ne!(after[0], after[1]);
}

/// No access: the room is reset — every credential withdrawn at the host, the community's
/// own re-issued after it — its members suspended; unarchived, each is restored with fresh
/// credentials they collect as a renewal, which the host honours.
#[tokio::test]
async fn no_access_resets_the_room_and_unarchiving_restores_its_members() {
    let mut fix = fixture().await;
    fix.vta.0.lock().unwrap().issue_from_now = true;
    let room = create_room(&mut fix, "open").await;
    let alice = member(&fix).await;
    let p = admit_open(&mut fix, &room, &alice).await;
    put_record(&fix, &alice, &room, "minutes", &p).await;

    fix.vta.clear_calls();
    let (status, archived) = admin_call(
        &mut fix,
        ARCHIVE,
        json!({ "roomId": room, "access": "noAccess", "reason": "kept, no longer read" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{archived}");
    // Reset first, then the community's own credentials, issued after it.
    assert_eq!(
        fix.vta.types_called(),
        vec![
            OWNER_REVOKE,
            ISSUE_MEMBERSHIP,
            RECEIVE,
            ISSUE_AUTHORITY,
            RECEIVE
        ]
    );
    assert_eq!(
        fix.vta.calls()[0].1["withdraw"],
        json!([{ "kind": "room" }])
    );
    assert_eq!(fix.vta.calls()[1].1["subject"], TEST_VTC_DID);
    let a = &archived["payload"];
    assert_eq!(a["room"]["status"]["access"], "noAccess", "{archived}");
    assert_eq!(a["room"]["suspended"], 1);
    assert_eq!(a["room"]["admitted"], 0);
    assert!(a.get("revokedAt").is_some());

    // The host refuses the member's every task, reads included.
    let read = get_record(&fix, &alice, &room, "minutes", &p).await;
    assert!(is_refused(&read), "{read}");

    // Suspended in 0.2; still admitted in 0.1, which has no other word for it.
    let m2 = call_as(&fix, &fix.admin, MEMBERS_V2, json!({ "roomId": room })).await;
    assert_eq!(m2["payload"]["items"][0]["state"], "suspended", "{m2}");
    assert!(m2["payload"]["items"][0].get("suspendedAt").is_some());
    let m1 = call_as(&fix, &fix.admin, MEMBERS, json!({ "roomId": room })).await;
    assert_eq!(m1["payload"]["items"][0]["state"], "admitted", "{m1}");
    let mine = call_as(&fix, &alice, MEMBERSHIPS_V2, json!({})).await;
    let entry = &mine["payload"]["items"][0];
    assert_eq!(entry["state"], "suspended", "{mine}");
    assert_eq!(entry["roomState"], "archived");
    assert_eq!(entry["roomAccess"], "noAccess");
    let mine = call_as(&fix, &alice, MEMBERSHIPS, json!({})).await;
    assert_eq!(mine["payload"]["items"][0]["state"], "admitted", "{mine}");

    // Unarchived: the worker restores her, with the same actions and expiry.
    let (_, un) = admin_call(
        &mut fix,
        UNARCHIVE,
        json!({ "roomId": room, "reason": "reopened" }),
    )
    .await;
    assert_eq!(un["payload"]["room"]["status"]["restoring"], 1, "{un}");
    worker(&fix, Duration::ZERO).await;
    let m2 = call_as(&fix, &fix.admin, MEMBERS_V2, json!({ "roomId": room })).await;
    assert_eq!(m2["payload"]["items"][0]["state"], "admitted", "{m2}");
    assert!(status_of(&fix, &room).await.get("restoring").is_none());

    // The renewal she collects is honoured by the host.
    let offers = call_as(&fix, &alice, OFFERS, json!({})).await;
    let renewal = offers["payload"]["renewals"]
        .as_array()
        .and_then(|r| r.first())
        .cloned()
        .expect("a renewal");
    let fresh = json!({
        "membership": renewal["credentials"]["membership"],
        "authority": [renewal["credentials"]["authority"]],
    });
    let read = get_record(&fix, &alice, &room, "minutes", &fresh).await;
    assert_eq!(
        read["payload"]["cleartext"]["body"], "the board met",
        "{read}"
    );
    let audit = audit_rows(&fix).await;
    assert!(audit.contains("memberRestored"));
}

/// A reset the host accepted whose re-issue did not land is never reported as done and
/// never forgotten: the room shows a pending change, and the worker finishes it without
/// resetting the room again.
#[tokio::test]
async fn a_reset_whose_reissue_failed_is_finished_by_the_worker() {
    let mut fix = fixture().await;
    let room = create_room(&mut fix, "open").await;
    fix.vta.clear_calls();
    fix.vta.script(ISSUE_MEMBERSHIP, Script::Silent);
    let (_, r) = admin_call(
        &mut fix,
        ARCHIVE,
        json!({ "roomId": room, "access": "noAccess", "reason": "closed" }),
    )
    .await;
    assert_eq!(
        tt_error_code(&r),
        Some(ARCHIVE_KEY_HOLDER_UNAVAILABLE),
        "{r}"
    );
    let status = status_of(&fix, &room).await;
    assert_eq!(status["state"], "active", "{status}");
    assert_eq!(status["pendingChange"]["state"], "archived");
    assert_eq!(status["pendingChange"]["access"], "noAccess");

    worker(&fix, Duration::from_secs(2 * 3600)).await;
    let status = status_of(&fix, &room).await;
    assert_eq!(status["state"], "archived", "{status}");
    assert!(status.get("pendingChange").is_none());
    let resets = fix
        .vta
        .types_called()
        .iter()
        .filter(|t| *t == OWNER_REVOKE)
        .count();
    assert_eq!(resets, 1, "the room is reset once");
}

/// Removal starts from archived; scheduled, it waits out its grace period and can be
/// cancelled back to archived with no access.
#[tokio::test]
async fn a_removal_is_scheduled_from_archived_and_can_be_cancelled() {
    let mut fix = fixture().await;
    let room = create_room(&mut fix, "open").await;
    let (_, r) = admin_call(
        &mut fix,
        REMOVE_ROOM,
        json!({ "roomId": room, "reason": "done" }),
    )
    .await;
    assert_eq!(tt_error_code(&r), Some(REMOVE_ROOM_WRONG_STATE), "{r}");
    assert_eq!(r["payload"]["details"]["state"], "active");
    assert!(r.to_string().contains("archive it first"), "{r}");

    admin_call(
        &mut fix,
        ARCHIVE,
        json!({ "roomId": room, "access": "readOnly", "reason": "closed" }),
    )
    .await;
    fix.vta.clear_calls();
    let (status, removed) = admin_call(
        &mut fix,
        REMOVE_ROOM,
        json!({ "roomId": room, "graceDays": 30, "reason": "no longer needed" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{removed}");
    let st = &removed["payload"]["room"]["status"];
    assert_eq!(st["state"], "removalScheduled", "{removed}");
    assert_eq!(st["access"], "noAccess");
    let purge_at = affinidi_time::parse_rfc3339(st["purgeAt"].as_str().unwrap()).unwrap();
    assert!(purge_at > SystemTime::now() + vtc_service::clock::days(29));
    // A read-only room is reset as it is scheduled.
    assert_eq!(fix.vta.types_called()[0], OWNER_REVOKE);

    // Not yet due: nothing is purged.
    worker(&fix, Duration::from_secs(86_400)).await;
    assert_eq!(status_of(&fix, &room).await["state"], "removalScheduled");
    assert!(
        vti_rooms::storage::get_room(&fix.vtc.state.rooms_ks, &room)
            .await
            .is_ok()
    );

    // Not unarchivable while scheduled; cancelled, archived with no access, no gesture.
    let (_, r) = admin_call(
        &mut fix,
        UNARCHIVE,
        json!({ "roomId": room, "reason": "x" }),
    )
    .await;
    assert_eq!(tt_error_code(&r), Some(UNARCHIVE_WRONG_STATE), "{r}");
    assert_eq!(r["payload"]["details"]["state"], "removalScheduled");
    let cancelled = call_as(
        &fix,
        &fix.admin,
        CANCEL_REMOVAL,
        json!({ "roomId": room, "reason": "removed by mistake" }),
    )
    .await;
    let st = &cancelled["payload"]["room"]["status"];
    assert_eq!(st["state"], "archived", "{cancelled}");
    assert_eq!(st["access"], "noAccess");
    let again = call_as(
        &fix,
        &fix.admin,
        CANCEL_REMOVAL,
        json!({ "roomId": room, "reason": "again" }),
    )
    .await;
    assert_eq!(
        tt_error_code(&again),
        Some(REMOVAL_CANCEL_WRONG_STATE),
        "{again}"
    );
    let audit = audit_rows(&fix).await;
    assert!(audit.contains("removalScheduled") && audit.contains("removalCancelled"));
}

/// An instant removal: the content is purged — records, the host record, the community's
/// keeping of it — the room's DID retired at the VTA, and a tombstone kept that the 0.4
/// reads show and the 0.3 reads do not.
#[tokio::test]
async fn an_instant_removal_purges_the_room_and_keeps_a_tombstone() {
    let mut fix = fixture().await;
    let room = create_room(&mut fix, "open").await;
    let alice = member(&fix).await;
    let p = admit_open(&mut fix, &room, &alice).await;
    put_record(&fix, &alice, &room, "minutes", &p).await;
    admin_call(
        &mut fix,
        ARCHIVE,
        json!({ "roomId": room, "access": "noAccess", "reason": "closed" }),
    )
    .await;
    let (_, removed) = admin_call(
        &mut fix,
        REMOVE_ROOM,
        json!({ "roomId": room, "graceDays": 0, "reason": "remove it now" }),
    )
    .await;
    assert_eq!(
        removed["payload"]["room"]["status"]["state"], "purging",
        "{removed}"
    );

    fix.vta.clear_calls();
    worker(&fix, Duration::ZERO).await;
    assert!(fix.vta.types_called().contains(&OWNER_RETIRE.to_string()));
    let got = call_as(&fix, &fix.admin, GET_V4, json!({ "roomId": room })).await;
    let r = &got["payload"]["room"];
    assert_eq!(r["status"]["state"], "removed", "{got}");
    assert!(r["status"].get("removedAt").is_some());
    // The host record as it last stood.
    assert_eq!(r["room"]["roomId"], room);
    assert_eq!(r["label"], "Board pack");
    assert!(
        got["payload"]["ext"]["org.openvtc"]["lifecycle"]["didRetirement"]
            .as_str()
            .unwrap()
            .starts_with("retired"),
        "{got}"
    );

    // Gone from the host.
    assert!(
        vti_rooms::storage::get_room(&fix.vtc.state.rooms_ks, &room)
            .await
            .is_err()
    );
    let raw = vti_rooms::storage::list_records(&fix.vtc.state.room_records_ks, &room, None, None)
        .await
        .unwrap();
    assert!(raw.is_empty(), "the room's records are purged");

    // Members' records stay, removed, without credentials.
    let m2 = call_as(&fix, &fix.admin, MEMBERS_V2, json!({ "roomId": room })).await;
    assert_eq!(m2["payload"]["items"][0]["state"], "removed", "{m2}");

    // 0.3 has no word for it.
    let r = call_as(&fix, &fix.admin, GET, json!({ "roomId": room })).await;
    assert_eq!(tt_error_code(&r), Some(GET_NOT_FOUND), "{r}");
    let l3 = call_as(&fix, &fix.admin, LIST, json!({})).await;
    assert_eq!(l3["payload"]["items"], json!([]), "{l3}");
    // 0.4 lists it only when asked.
    let l4 = call_as(&fix, &fix.admin, LIST_V4, json!({})).await;
    assert_eq!(l4["payload"]["items"], json!([]), "{l4}");
    let l4 = call_as(&fix, &fix.admin, LIST_V4, json!({ "states": ["removed"] })).await;
    assert_eq!(l4["payload"]["items"].as_array().unwrap().len(), 1, "{l4}");

    // Nothing of it is left to change.
    let (_, r) = admin_call(
        &mut fix,
        UPDATE,
        json!({ "roomId": room, "label": "x", "reason": "x" }),
    )
    .await;
    assert_eq!(tt_error_code(&r), Some(UPDATE_NOT_FOUND), "{r}");
    let (_, r) = admin_call(
        &mut fix,
        ARCHIVE,
        json!({ "roomId": room, "access": "readOnly", "reason": "x" }),
    )
    .await;
    assert_eq!(tt_error_code(&r), Some(ARCHIVE_WRONG_STATE), "{r}");
    assert_eq!(r["payload"]["details"]["state"], "removed");
    let (_, r) = admin_call(
        &mut fix,
        REMOVE_ROOM,
        json!({ "roomId": room, "reason": "x" }),
    )
    .await;
    assert_eq!(tt_error_code(&r), Some(REMOVE_ROOM_WRONG_STATE), "{r}");

    let audit = audit_rows(&fix).await;
    for event in ["removedNow", "\"removed\""] {
        assert!(audit.contains(event), "{event} is audited");
    }
}

// ─── a removed room's retirement at the VTA (#3179) ─────────────────────

const ACTIONS_LIST: &str = "https://trusttasks.org/spec/vtc/admin/actions/list/0.3";
const KIND_DID_RETIREMENT: &str = "rooms.didRetirement.review";
const RETIRE_NO_AUTHORITY: &str = "rooms/owner/retire:noAuthority";
const RETIRE_NOT_DEACTIVATABLE: &str = "rooms/owner/retire:notDeactivatable";
/// The entry the stand-in answers as a serverless room's deactivation when a test serves no
/// real log for the room: one deactivating line, signed by nobody, chained to nothing.
const DEACTIVATING_ENTRY: &str =
    r#"{"versionId":"2-QmDeact","parameters":{"deactivated":true,"updateKeys":[]}}"#;

/// A real signed `did:webvh` log — genesis plus one service update — and its update key,
/// as a VTA mints a room identity.
async fn real_room_log() -> (String, didwebvh_rs::prelude::Secret, Vec<String>) {
    use didwebvh_rs::prelude::*;
    let (_, key) = didwebvh_rs::did_key::generate_did_key(KeyType::Ed25519).unwrap();
    let pk = key.get_public_keymultibase().unwrap();
    let document = json!({
        "id": "{DID}",
        "@context": ["https://www.w3.org/ns/did/v1"],
        "verificationMethod": [{
            "id": "{DID}#key-1", "type": "Multikey", "controller": "{DID}",
            "publicKeyMultibase": pk,
        }],
        "assertionMethod": ["{DID}#key-1"],
    });
    let parameters = Parameters {
        update_keys: Some(Arc::new(vec![Multibase::new(pk)])),
        ..Default::default()
    };
    // Backdated, so the entries after it stay strictly later at second granularity.
    let config = CreateDIDConfig::builder()
        .address("https://vtc.example.com/room-dids/abc/")
        .authorization_key(key.clone())
        .did_document(document)
        .parameters(parameters)
        .version_time(SystemTime::now() - Duration::from_secs(600))
        .build()
        .unwrap();
    let created = create_did(config).await.unwrap();
    let did = created.did().to_string();
    let lines = vec![serde_json::to_string(created.log_entry()).unwrap()];
    (did, key, lines)
}

/// The deactivating entry of the log `lines`, signed with `key` as the VTA's `deactivate`
/// signs it (`didwebvh-rs` `update_did` with `deactivate(true)`).
async fn deactivating_entry(lines: &[String], key: &didwebvh_rs::prelude::Secret) -> String {
    use didwebvh_rs::log_entry::LogEntry;
    use didwebvh_rs::prelude::*;
    let mut entries = Vec::new();
    let mut version = None;
    for line in lines {
        let entry = LogEntry::deserialize_string(line, version).unwrap();
        version = Some(entry.get_webvh_version());
        entries.push(entry);
    }
    let mut state = DIDWebVHState::from_log_entries(entries);
    state.validate().unwrap().assert_complete().unwrap();
    let cfg = UpdateDIDConfig::<Secret, Secret>::builder_generic()
        .state(state)
        .signing_key(key.clone())
        .deactivate(true)
        .build()
        .unwrap();
    let result = update_did(cfg).await.unwrap();
    serde_json::to_string(result.log_entry()).unwrap()
}

/// Have this community serve a real signed log under the room identity's `path`, and the
/// stand-in deactivate that log when asked to retire `room`. The served log, as text.
async fn serve_real_log(fix: &Fixture, room: &str, path: &str) -> String {
    let (did, key, lines) = real_room_log().await;
    let id = path
        .strip_prefix("/room-dids/")
        .and_then(|p| p.strip_suffix("/did.jsonl"))
        .expect("a room identity path");
    let log = format!("{}\n", lines.join("\n"));
    fix.vtc
        .state
        .community_rooms
        .put_did_log(id, &did, &log)
        .await
        .unwrap();
    fix.vta
        .0
        .lock()
        .unwrap()
        .room_logs
        .insert(room.to_string(), (lines, key));
    log
}
const A_DAY_AND_MORE: Duration = Duration::from_secs(25 * 3600);

/// Archive `room` with no access and remove it now: `purging`, for the worker.
async fn remove_now(fix: &mut Fixture, room: &str) {
    admin_call(
        fix,
        ARCHIVE,
        json!({ "roomId": room, "access": "noAccess", "reason": "closed" }),
    )
    .await;
    let (_, removed) = admin_call(
        fix,
        REMOVE_ROOM,
        json!({ "roomId": room, "graceDays": 0, "reason": "remove it now" }),
    )
    .await;
    assert_eq!(
        removed["payload"]["room"]["status"]["state"], "purging",
        "{removed}"
    );
}

/// The DID retirement reviews in `view` of the administrator's action list.
async fn retirement_items(fix: &Fixture, view: &str) -> Vec<Value> {
    let r = call_as(fix, &fix.admin, ACTIONS_LIST, json!({ "view": view })).await;
    r["payload"]["actions"]
        .as_array()
        .unwrap_or_else(|| panic!("{r}"))
        .iter()
        .filter(|a| a["kind"] == KIND_DID_RETIREMENT)
        .cloned()
        .collect()
}

/// `ext["org.openvtc"].lifecycle` of `room`, as `get/0.4` answers it.
async fn lifecycle_of(fix: &Fixture, room: &str) -> Value {
    let got = call_as(fix, &fix.admin, GET_V4, json!({ "roomId": room })).await;
    got["payload"]["ext"]["org.openvtc"]["lifecycle"].clone()
}

/// The log served at `path`, if one is.
async fn served_log(fix: &Fixture, path: &str) -> Option<String> {
    let res = fix
        .vtc
        .router
        .clone()
        .oneshot(Request::get(path).body(Body::empty()).unwrap())
        .await
        .unwrap();
    if res.status() != StatusCode::OK {
        return None;
    }
    let body = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    Some(String::from_utf8(body.to_vec()).unwrap())
}

fn retired(lifecycle: &Value) -> bool {
    lifecycle["didRetirement"]
        .as_str()
        .is_some_and(|n| n.starts_with("retired"))
        && lifecycle.get("didRetirementPending").is_none()
}

/// A serverless room is retired through `rooms/owner/retire` while its log is still served
/// and its host record still held — before the content goes — and its log goes on being
/// served afterwards, with the deactivating entry appended (VTI-KEY-064, VTI-VTA-021).
#[tokio::test]
async fn a_room_is_retired_while_its_log_is_still_served_and_the_log_stays() {
    let mut c = config();
    c.webvh_server = None;
    let mut fix = fixture_with(Some(c), true, Some("{\"versionId\":\"1-Qm\"}")).await;
    let room = create_room(&mut fix, "open").await;
    let url = fix.vta.calls()[0].1["url"].as_str().unwrap().to_string();
    let path = url.strip_prefix(RP_ORIGIN).unwrap().to_string();
    let served = serve_real_log(&fix, &room, &path).await;
    fix.vta.0.lock().unwrap().log_probe = Some((fix.vtc.router.clone(), path.clone()));
    remove_now(&mut fix, &room).await;
    fix.vta.clear_calls();
    worker(&fix, Duration::ZERO).await;

    {
        let st = fix.vta.0.lock().unwrap();
        assert_eq!(
            st.log_served_at_retire,
            vec![true],
            "asked once, with the log still served"
        );
        assert_eq!(
            st.host_held_at_retire,
            vec![true],
            "asked before the content goes"
        );
    }
    let asked = fix
        .vta
        .calls()
        .into_iter()
        .find(|(t, _)| t == OWNER_RETIRE)
        .expect("rooms/owner/retire asked")
        .1;
    assert_eq!(asked["roomId"], room);
    assert_eq!(asked["hosts"], json!([TEST_VTC_DID]));
    assert_eq!(asked["signingKeyId"], format!("{room}#key-1"));
    assert!(
        !fix.vta
            .types_called()
            .iter()
            .any(|t| t.contains("dids/delete")),
        "the DID is never deleted"
    );
    assert_eq!(status_of(&fix, &room).await["state"], "removed");
    let lc = lifecycle_of(&fix, &room).await;
    assert!(retired(&lc), "{lc}");
    let version = lc["roomRetired"]["deactivationVersionId"]
        .as_str()
        .unwrap_or_else(|| panic!("{lc}"))
        .to_string();
    assert!(version.starts_with("2-"), "{lc}");
    assert_eq!(lc["roomRetired"]["serverless"], true);
    assert_eq!(lc["roomRetired"]["published"], true, "served here: {lc}");
    assert!(lc["roomRetired"]["head"]["sequence"].is_u64(), "{lc}");
    let now_served = served_log(&fix, &path).await.expect("still served");
    let appended = now_served
        .strip_prefix(&served)
        .unwrap_or_else(|| panic!("the served log is extended, never rewritten: {now_served}"));
    let entry: Value = serde_json::from_str(appended.trim_end()).unwrap();
    assert_eq!(entry["versionId"], version.as_str());
    assert_eq!(entry["parameters"]["deactivated"], true);
    assert!(appended.ends_with('\n') && appended.matches('\n').count() == 1);
    assert!(retirement_items(&fix, "waitingForMe").await.is_empty());
    let audit = audit_rows(&fix).await;
    assert!(audit.contains("roomRetired") && audit.contains(&version));
    assert!(
        !audit.contains("the community removed the room"),
        "the reason is never audited"
    );
}

/// A repeat after a lost answer is answered from the VTA's record with the same entry,
/// which is appended once.
#[tokio::test]
async fn a_repeat_after_a_lost_answer_appends_the_entry_once() {
    let mut c = config();
    c.webvh_server = None;
    let mut fix = fixture_with(Some(c), true, Some("{\"versionId\":\"1-Qm\"}")).await;
    let room = create_room(&mut fix, "open").await;
    let url = fix.vta.calls()[0].1["url"].as_str().unwrap().to_string();
    let path = url.strip_prefix(RP_ORIGIN).unwrap().to_string();
    let served = serve_real_log(&fix, &room, &path).await;
    remove_now(&mut fix, &room).await;
    fix.vta.script(OWNER_RETIRE, Script::ServeThenSilent);
    worker(&fix, Duration::ZERO).await;
    assert_eq!(status_of(&fix, &room).await["state"], "removed");
    let lc = lifecycle_of(&fix, &room).await;
    assert!(lc["didRetirementPending"].is_object(), "{lc}");
    assert_eq!(
        served_log(&fix, &path).await.as_deref(),
        Some(served.as_str()),
        "the live log stays served while the outcome is unknown"
    );

    // Asked again: answered from the VTA's record, appended once.
    worker(&fix, A_DAY_AND_MORE).await;
    let lc = lifecycle_of(&fix, &room).await;
    assert!(retired(&lc), "{lc}");
    let version = lc["roomRetired"]["deactivationVersionId"]
        .as_str()
        .unwrap()
        .to_string();
    let log = served_log(&fix, &path).await.unwrap();
    assert_eq!(log.matches(&version).count(), 1, "{log}");
    // And once more, as a repeat whose answer was lost after the append.
    let cr = &fix.vtc.state.community_rooms;
    let mut stored = cr.room(&room).await.unwrap().unwrap();
    stored.status.did_retirement = Some("not retired: no answer".into());
    stored.status.did_retirement_pending = None;
    cr.put_room(&stored).await.unwrap();
    worker(&fix, Duration::ZERO).await;
    let lc = lifecycle_of(&fix, &room).await;
    assert!(retired(&lc), "{lc}");
    assert_eq!(
        lc["roomRetired"]["published"], true,
        "already the last line: {lc}"
    );
    let log = served_log(&fix, &path).await.unwrap();
    assert_eq!(log.matches(&version).count(), 1, "{log}");
}

/// A deactivating entry that does not verify as the next entry of the served log — signed,
/// but over another identity's chain, or signed by nobody — is never appended: the log stays
/// served as it was, the retirement stays pending, and the item says why (review finding,
/// VTI-KEY-064: the community serves the room's log only as the room signed it).
#[tokio::test]
async fn a_deactivating_entry_that_does_not_verify_is_never_appended() {
    for forged in [true, false] {
        let mut c = config();
        c.webvh_server = None;
        let mut fix = fixture_with(Some(c), true, Some("{\"versionId\":\"1-Qm\"}")).await;
        let room = create_room(&mut fix, "open").await;
        let url = fix.vta.calls()[0].1["url"].as_str().unwrap().to_string();
        let path = url.strip_prefix(RP_ORIGIN).unwrap().to_string();
        let served = serve_real_log(&fix, &room, &path).await;
        if forged {
            // Another identity's real deactivation: signed, not chained to this log.
            fix.vta.0.lock().unwrap().forge_deactivation = true;
        } else {
            // The unsigned, unchained line.
            fix.vta.0.lock().unwrap().room_logs.remove(&room);
        }
        remove_now(&mut fix, &room).await;
        worker(&fix, Duration::ZERO).await;

        assert_eq!(status_of(&fix, &room).await["state"], "removed");
        assert_eq!(
            served_log(&fix, &path).await.as_deref(),
            Some(served.as_str()),
            "nothing appended (forged: {forged})"
        );
        let lc = lifecycle_of(&fix, &room).await;
        assert!(!retired(&lc), "{lc}");
        assert_eq!(
            lc["didRetirementPending"]["refusal"]["code"], "deactivationUnverified",
            "{lc}"
        );
        assert!(lc.get("roomRetired").is_none(), "{lc}");
        let items = retirement_items(&fix, "waitingForMe").await;
        assert_eq!(items.len(), 1, "{items:?}");
        let how = items[0]["payload"]["instructions"].as_str().unwrap();
        assert!(how.contains("does not verify"), "{how}");
    }
}

/// A serverless room whose log this community no longer keeps is retired serving nothing:
/// recorded `published: false`, and the note says no deactivated log is served.
#[tokio::test]
async fn a_room_with_no_log_left_is_retired_serving_nothing() {
    let mut c = config();
    c.webvh_server = None;
    let mut fix = fixture_with(Some(c), true, Some("{\"versionId\":\"1-Qm\"}")).await;
    let room = create_room(&mut fix, "open").await;
    let url = fix.vta.calls()[0].1["url"].as_str().unwrap().to_string();
    let path = url.strip_prefix(RP_ORIGIN).unwrap().to_string();
    let id = path
        .strip_prefix("/room-dids/")
        .and_then(|p| p.strip_suffix("/did.jsonl"))
        .unwrap()
        .to_string();
    fix.vtc
        .state
        .community_rooms
        .remove_did_log(&id)
        .await
        .unwrap();
    remove_now(&mut fix, &room).await;
    worker(&fix, Duration::ZERO).await;
    let lc = lifecycle_of(&fix, &room).await;
    assert!(retired(&lc), "{lc}");
    assert_eq!(lc["roomRetired"]["serverless"], true, "{lc}");
    assert_eq!(lc["roomRetired"]["published"], false, "{lc}");
    assert!(
        lc["didRetirement"]
            .as_str()
            .unwrap()
            .contains("no deactivated log"),
        "{lc}"
    );
    assert_eq!(served_log(&fix, &path).await, None);
}

/// A hosted room's deactivation is the VTA's to publish: the community records whether it
/// was, and appends nothing.
#[tokio::test]
async fn a_hosted_room_records_whether_its_deactivation_was_published() {
    let mut fix = fixture().await;
    let room = create_room(&mut fix, "open").await;
    remove_now(&mut fix, &room).await;
    fix.vta.0.lock().unwrap().retire_unpublished = true;
    worker(&fix, Duration::ZERO).await;
    let lc = lifecycle_of(&fix, &room).await;
    assert!(retired(&lc), "{lc}");
    assert_eq!(lc["roomRetired"]["serverless"], false, "{lc}");
    assert_eq!(lc["roomRetired"]["published"], false, "{lc}");
    assert!(lc["roomRetired"].get("deactivationVersionId").is_none());
    assert!(
        lc["didRetirement"]
            .as_str()
            .unwrap()
            .contains("keeps publishing"),
        "{lc}"
    );
}

/// A refusal never holds the purge: the room is removed, the retirement recorded pending, and
/// one item raised for the room managers telling them what to have done. Approving asks again
/// — open still on a second refusal, closed once the VTA retires it.
#[tokio::test]
async fn a_refused_retirement_raises_an_item_with_instructions_and_approving_retries() {
    let mut fix = fixture().await;
    let room = create_room(&mut fix, "open").await;
    remove_now(&mut fix, &room).await;
    fix.vta
        .script(OWNER_RETIRE, Script::Refuse(RETIRE_NO_AUTHORITY));
    worker(&fix, Duration::ZERO).await;

    assert_eq!(status_of(&fix, &room).await["state"], "removed");
    let lc = lifecycle_of(&fix, &room).await;
    let pending = &lc["didRetirementPending"];
    assert_eq!(pending["did"], room, "{lc}");
    assert_eq!(pending["refusal"]["code"], RETIRE_NO_AUTHORITY);
    assert_eq!(pending["attempts"], 1);
    assert!(
        lc["didRetirement"]
            .as_str()
            .unwrap()
            .starts_with("not retired")
    );

    let items = retirement_items(&fix, "waitingForMe").await;
    assert_eq!(items.len(), 1, "one item per room: {items:?}");
    let item = &items[0];
    assert_eq!(item["category"], "queue");
    let p = &item["payload"];
    assert_eq!(p["roomId"], room);
    assert_eq!(p["label"], "Board pack");
    assert_eq!(p["code"], RETIRE_NO_AUTHORITY);
    assert_eq!(p["message"], "refused by the stand-in");
    assert_eq!(
        p["command"],
        format!("pnm rooms retire {room} --signing-key {room}#key-1 --host {TEST_VTC_DID} --yes"),
        "{p}"
    );
    let how = p["instructions"].as_str().unwrap();
    assert!(
        how.contains("lapsed") && how.contains("renewed") && how.contains("approve this item"),
        "{how}"
    );
    assert!(!how.contains("dids delete"), "{how}");
    let id = item["actionId"].as_str().unwrap().to_string();

    // A second pass before the day is up asks nothing and raises nothing more.
    fix.vta.clear_calls();
    worker(&fix, Duration::from_secs(3600)).await;
    assert!(!fix.vta.types_called().contains(&OWNER_RETIRE.to_string()));
    vtc_service::admin_actions::sweep_once(&fix.vtc.state)
        .await
        .unwrap();
    assert_eq!(retirement_items(&fix, "waitingForMe").await.len(), 1);

    // Approving asks again; refused again, the item stays open.
    fix.vta
        .script(OWNER_RETIRE, Script::Refuse(RETIRE_NO_AUTHORITY));
    let (_, ack) = crate::common::second_party::decide(&fix.vtc, &fix.admin, &id, "approve").await;
    assert_ne!(ack["payload"]["status"], "granted", "{ack}");
    let open = retirement_items(&fix, "waitingForMe").await;
    assert_eq!(open.len(), 1, "{ack}");
    assert_eq!(open[0]["actionId"], id);

    // The VTA now retires it: approving closes the item and clears the pending retirement.
    let (status, ack) =
        crate::common::second_party::decide(&fix.vtc, &fix.admin, &id, "approve").await;
    assert_eq!(status, StatusCode::OK, "{ack}");
    assert_eq!(ack["payload"]["status"], "granted", "{ack}");
    assert!(retirement_items(&fix, "waitingForMe").await.is_empty());
    assert!(retired(&lifecycle_of(&fix, &room).await));
}

/// A VTA that does not serve `rooms/owner/retire` is not worked around by deleting the DID:
/// the retirement stays pending, retried daily, and the item says to upgrade the VTA. The
/// content is still purged and the live log stays served.
#[tokio::test]
async fn a_vta_without_room_retirement_keeps_the_retirement_pending_and_says_to_upgrade() {
    for code in ["unsupportedType", "unsupportedVersion"] {
        let mut c = config();
        c.webvh_server = None;
        let mut fix = fixture_with(Some(c), true, Some("{\"versionId\":\"1-Qm\"}")).await;
        let room = create_room(&mut fix, "open").await;
        let url = fix.vta.calls()[0].1["url"].as_str().unwrap().to_string();
        let path = url.strip_prefix(RP_ORIGIN).unwrap().to_string();
        remove_now(&mut fix, &room).await;
        fix.vta.clear_calls();
        fix.vta.script(OWNER_RETIRE, Script::Refuse(code));
        worker(&fix, Duration::ZERO).await;

        assert_eq!(status_of(&fix, &room).await["state"], "removed");
        assert!(
            vti_rooms::storage::get_room(&fix.vtc.state.rooms_ks, &room)
                .await
                .is_err(),
            "the content is purged"
        );
        assert!(
            !fix.vta
                .types_called()
                .iter()
                .any(|t| t.contains("dids/delete")),
            "no fallback to deleting the DID"
        );
        let lc = lifecycle_of(&fix, &room).await;
        assert_eq!(lc["didRetirementPending"]["refusal"]["code"], code, "{lc}");
        let at = |k: &str| {
            affinidi_time::parse_rfc3339(lc["didRetirementPending"][k].as_str().unwrap()).unwrap()
        };
        assert_eq!(
            at("nextAttemptAt")
                .duration_since(at("lastAttemptAt"))
                .unwrap(),
            Duration::from_secs(86_400),
            "retried daily: {lc}"
        );
        assert_eq!(
            served_log(&fix, &path).await.as_deref(),
            Some("{\"versionId\":\"1-Qm\"}"),
            "the live log stays served"
        );
        let items = retirement_items(&fix, "waitingForMe").await;
        assert_eq!(items.len(), 1, "{items:?}");
        let how = items[0]["payload"]["instructions"].as_str().unwrap();
        assert!(how.contains("upgrade"), "{how}");
    }
}

/// `notDeactivatable` (a room removed before retirement existed may be one) keeps the
/// retirement pending and explains the owner's manual path.
#[tokio::test]
async fn a_room_the_vta_cannot_deactivate_stays_pending_with_the_manual_path() {
    let mut fix = fixture().await;
    let room = create_room(&mut fix, "open").await;
    remove_now(&mut fix, &room).await;
    fix.vta
        .script(OWNER_RETIRE, Script::Refuse(RETIRE_NOT_DEACTIVATABLE));
    worker(&fix, Duration::ZERO).await;
    let lc = lifecycle_of(&fix, &room).await;
    assert_eq!(
        lc["didRetirementPending"]["refusal"]["code"], RETIRE_NOT_DEACTIVATABLE,
        "{lc}"
    );
    let items = retirement_items(&fix, "waitingForMe").await;
    assert_eq!(items.len(), 1, "{items:?}");
    let how = items[0]["payload"]["instructions"].as_str().unwrap();
    assert!(
        how.contains("cannot deactivate") && how.contains("pnm rooms retire"),
        "{how}"
    );
}

/// The worker's own retry closes the item when the VTA finally retires the room, and audits it.
#[tokio::test]
async fn a_background_retirement_closes_the_item_and_clears_the_pending_record() {
    let mut fix = fixture().await;
    let room = create_room(&mut fix, "open").await;
    remove_now(&mut fix, &room).await;
    fix.vta
        .script(OWNER_RETIRE, Script::Refuse(RETIRE_NO_AUTHORITY));
    worker(&fix, Duration::ZERO).await;
    assert_eq!(retirement_items(&fix, "waitingForMe").await.len(), 1);

    // A day on, the refusal is retried and the VTA deletes it.
    fix.vta.clear_calls();
    worker(&fix, A_DAY_AND_MORE).await;
    assert!(fix.vta.types_called().contains(&OWNER_RETIRE.to_string()));
    assert!(retired(&lifecycle_of(&fix, &room).await));
    assert!(retirement_items(&fix, "waitingForMe").await.is_empty());
    let history = retirement_items(&fix, "history").await;
    assert_eq!(history.len(), 1, "{history:?}");
    assert_eq!(history[0]["status"], "completed");
    assert!(audit_rows(&fix).await.contains("roomRetired"));

    // Nothing further is asked.
    fix.vta.clear_calls();
    worker(&fix, A_DAY_AND_MORE * 2).await;
    assert!(!fix.vta.types_called().contains(&OWNER_RETIRE.to_string()));
}

/// Declining dismisses the item for good: the community keeps asking by itself, and never
/// raises it again for that DID.
#[tokio::test]
async fn declining_dismisses_the_item_and_it_is_not_raised_again() {
    let mut fix = fixture().await;
    let room = create_room(&mut fix, "open").await;
    remove_now(&mut fix, &room).await;
    fix.vta
        .script(OWNER_RETIRE, Script::Refuse(RETIRE_NO_AUTHORITY));
    worker(&fix, Duration::ZERO).await;
    let id = retirement_items(&fix, "waitingForMe").await[0]["actionId"]
        .as_str()
        .unwrap()
        .to_string();
    let (status, ack) =
        crate::common::second_party::decide(&fix.vtc, &fix.admin, &id, "deny").await;
    assert_eq!(status, StatusCode::OK, "{ack}");
    assert_eq!(ack["payload"]["status"], "denied", "{ack}");

    fix.vta.clear_calls();
    fix.vta
        .script(OWNER_RETIRE, Script::Refuse(RETIRE_NO_AUTHORITY));
    worker(&fix, A_DAY_AND_MORE).await;
    assert!(
        fix.vta.types_called().contains(&OWNER_RETIRE.to_string()),
        "still retried in the background"
    );
    vtc_service::admin_actions::sweep_once(&fix.vtc.state)
        .await
        .unwrap();
    assert!(retirement_items(&fix, "waitingForMe").await.is_empty());
    assert!(
        lifecycle_of(&fix, &room).await["didRetirementPending"]["refusal"]["code"]
            == RETIRE_NO_AUTHORITY
    );
}

/// A VTA that cannot be asked is retried quietly; after a day without an answer, the room
/// managers are asked to look.
#[tokio::test]
async fn an_unreachable_vta_for_a_day_raises_the_item() {
    let mut fix = fixture().await;
    let room = create_room(&mut fix, "open").await;
    remove_now(&mut fix, &room).await;
    fix.vta.script(OWNER_RETIRE, Script::Silent);
    worker(&fix, Duration::ZERO).await;
    assert_eq!(status_of(&fix, &room).await["state"], "removed");
    let lc = lifecycle_of(&fix, &room).await;
    assert!(lc["didRetirementPending"].get("refusal").is_none(), "{lc}");
    assert!(retirement_items(&fix, "waitingForMe").await.is_empty());

    fix.vta.script(OWNER_RETIRE, Script::Silent);
    worker(&fix, A_DAY_AND_MORE).await;
    let items = retirement_items(&fix, "waitingForMe").await;
    assert_eq!(items.len(), 1, "{items:?}");
    assert!(items[0]["payload"].get("code").is_none());
    assert!(
        items[0]["payload"]["outcome"]
            .as_str()
            .unwrap()
            .contains("could not be reached")
    );
}

/// A room removed before retirements were retried, whose note says its DID was not retired,
/// is given a pending retirement once: a recorded refusal raises the item at once, and the
/// next success closes it.
#[tokio::test]
async fn rooms_removed_earlier_with_their_did_left_are_backfilled() {
    let mut fix = fixture().await;
    let room = create_room(&mut fix, "open").await;
    remove_now(&mut fix, &room).await;
    worker(&fix, Duration::ZERO).await;
    // As an earlier build left it: removed, the DID refused, nothing pending.
    let cr = &fix.vtc.state.community_rooms;
    let mut stored = cr.room(&room).await.unwrap().unwrap();
    stored.status.did_retirement =
        Some("not retired: the VTA refused: permissionDenied refused at the time".into());
    stored.status.did_retirement_pending = None;
    cr.put_room(&stored).await.unwrap();

    fix.vta.clear_calls();
    fix.vta
        .script(OWNER_RETIRE, Script::Refuse(RETIRE_NO_AUTHORITY));
    worker(&fix, Duration::ZERO).await;
    assert!(fix.vta.types_called().contains(&OWNER_RETIRE.to_string()));
    assert_eq!(retirement_items(&fix, "waitingForMe").await.len(), 1);
    let pending = &lifecycle_of(&fix, &room).await["didRetirementPending"];
    assert_eq!(pending["attempts"], 1, "backfilled once: {pending}");

    worker(&fix, A_DAY_AND_MORE).await;
    assert!(retired(&lifecycle_of(&fix, &room).await));
    assert!(retirement_items(&fix, "waitingForMe").await.is_empty());
}

/// The lifecycle tasks' remaining declared refusals.
#[tokio::test]
async fn vtc_rooms_community_lifecycle_tasks_refuse_with_their_declared_codes() {
    let mut fix = fixture().await;
    let nobody = json!({ "roomId": "did:key:z6MkNobody", "reason": "r" });
    let (_, r) = admin_call(
        &mut fix,
        ARCHIVE,
        json!({ "roomId": "did:key:z6MkNobody", "access": "readOnly", "reason": "r" }),
    )
    .await;
    assert_eq!(tt_error_code(&r), Some(ARCHIVE_NOT_FOUND), "{r}");
    let (_, r) = admin_call(&mut fix, UNARCHIVE, nobody.clone()).await;
    assert_eq!(tt_error_code(&r), Some(UNARCHIVE_NOT_FOUND), "{r}");
    let (_, r) = admin_call(&mut fix, REMOVE_ROOM, nobody.clone()).await;
    assert_eq!(tt_error_code(&r), Some(REMOVE_ROOM_NOT_FOUND), "{r}");
    let r = call_as(&fix, &fix.admin, CANCEL_REMOVAL, nobody.clone()).await;
    assert_eq!(tt_error_code(&r), Some(REMOVAL_CANCEL_NOT_FOUND), "{r}");
    let r = call_as(
        &fix,
        &fix.admin,
        GET_V4,
        json!({ "roomId": "did:key:z6MkNobody" }),
    )
    .await;
    assert_eq!(tt_error_code(&r), Some(GET_V4_NOT_FOUND), "{r}");
    let r = call_as(
        &fix,
        &fix.admin,
        MEMBERS_V2,
        json!({ "roomId": "did:key:z6MkNobody" }),
    )
    .await;
    assert_eq!(tt_error_code(&r), Some(MEMBERS_LIST_V2_NOT_FOUND), "{r}");
    let stranger = Party::new();
    let r = call_as(&fix, &stranger, MEMBERSHIPS_V2, json!({})).await;
    assert_eq!(
        tt_error_code(&r),
        Some(MEMBERSHIPS_LIST_V2_NOT_A_MEMBER),
        "{r}"
    );

    // The VTA refuses the reset outright: nothing is pending.
    let room = create_room(&mut fix, "open").await;
    fix.vta.script(
        OWNER_REVOKE,
        Script::Refuse("rooms/owner/revoke:noAuthority"),
    );
    let (_, r) = admin_call(
        &mut fix,
        ARCHIVE,
        json!({ "roomId": room, "access": "noAccess", "reason": "r" }),
    )
    .await;
    assert_eq!(tt_error_code(&r), Some(ARCHIVE_KEY_HOLDER_REFUSED), "{r}");
    assert!(status_of(&fix, &room).await.get("pendingChange").is_none());

    // Removal from read-only resets the room: refused and unanswered alike.
    admin_call(
        &mut fix,
        ARCHIVE,
        json!({ "roomId": room, "access": "readOnly", "reason": "r" }),
    )
    .await;
    fix.vta.script(
        OWNER_REVOKE,
        Script::Refuse("rooms/owner/revoke:noAuthority"),
    );
    let (_, r) = admin_call(
        &mut fix,
        REMOVE_ROOM,
        json!({ "roomId": room, "reason": "r" }),
    )
    .await;
    assert_eq!(
        tt_error_code(&r),
        Some(REMOVE_ROOM_KEY_HOLDER_REFUSED),
        "{r}"
    );
    fix.vta.script(OWNER_REVOKE, Script::Silent);
    let (_, r) = admin_call(
        &mut fix,
        REMOVE_ROOM,
        json!({ "roomId": room, "reason": "r2" }),
    )
    .await;
    assert_eq!(
        tt_error_code(&r),
        Some(REMOVE_ROOM_KEY_HOLDER_UNAVAILABLE),
        "{r}"
    );
    // Pending now; an unarchive finishes it first, and cannot while the VTA does not answer.
    assert_eq!(
        status_of(&fix, &room).await["pendingChange"]["state"],
        "removalScheduled"
    );
    fix.vta.script(OWNER_REVOKE, Script::Silent);
    let (_, r) = admin_call(
        &mut fix,
        UNARCHIVE,
        json!({ "roomId": room, "reason": "r3" }),
    )
    .await;
    assert_eq!(
        tt_error_code(&r),
        Some(UNARCHIVE_KEY_HOLDER_UNAVAILABLE),
        "{r}"
    );
    fix.vta.script(
        OWNER_REVOKE,
        Script::Refuse("rooms/owner/revoke:noAuthority"),
    );
    let (_, r) = admin_call(
        &mut fix,
        UNARCHIVE,
        json!({ "roomId": room, "reason": "r4" }),
    )
    .await;
    assert_eq!(tt_error_code(&r), Some(UNARCHIVE_KEY_HOLDER_REFUSED), "{r}");
    // Archive while pending is refused too, both ways.
    fix.vta.script(OWNER_REVOKE, Script::Silent);
    let (_, r) = admin_call(
        &mut fix,
        ARCHIVE,
        json!({ "roomId": room, "access": "noAccess", "reason": "r5" }),
    )
    .await;
    assert_eq!(
        tt_error_code(&r),
        Some(ARCHIVE_KEY_HOLDER_UNAVAILABLE),
        "{r}"
    );
}

/// `vtc/rooms/community/create/0.6` item 12, `update/0.5` items 3, 4, 10 and 15 and
/// `get/0.6` item 6: an administrator sets the record members a community room's profile
/// lists — at creation and later — and they replace the read-back's only when a request
/// sets them; a set compares as a set; `removeRecordMembers` lists none; a value the
/// community does not know is kept; and `get/0.6` answers what the last write listed,
/// never a pending request's set.
#[tokio::test]
async fn vtc_rooms_community_record_members_are_set_at_create_read_and_changed() {
    let mut fix = fixture().await;
    let chat_set = json!(["kind", "inReplyTo", "writtenAt"]);

    // Create 0.6 with record members: written into the profile, echoed, audited.
    let (status, reply) = admin_call(
        &mut fix,
        CREATE_V6,
        json!({
            "label": "Board chat", "visibility": "attributed",
            "recordMembers": ["kind", "inReplyTo", "writtenAt"],
            "reason": "the board talks here",
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    assert_eq!(reply["payload"]["recordMembers"], chat_set, "{reply}");
    assert_eq!(reply["payload"]["roomProfile"], "written", "{reply}");
    let chat = reply["payload"]["room"]["room"]["roomId"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(fix.vta.profile(&chat).unwrap()["recordMembers"], chat_set);
    let created = audit_rows(&fix).await;
    assert!(
        created.contains("\"recordMembers\"") && created.contains("inReplyTo"),
        "the record members are audited with the create: {created}"
    );

    // Get 0.6 reads them; get 0.5 does not carry them.
    let got = call_as(&fix, &fix.admin, GET_V6, json!({ "roomId": chat })).await;
    assert_eq!(got["payload"]["recordMembers"], chat_set, "{got}");
    let got = call_as(&fix, &fix.admin, GET_V5, json!({ "roomId": chat })).await;
    assert!(got["payload"].get("recordMembers").is_none(), "{got}");

    // Create 0.6 without them: none, as 0.5.
    let (_, reply) = admin_call(
        &mut fix,
        CREATE_V6,
        json!({ "label": "Board pack", "visibility": "attributed", "reason": "the papers" }),
    )
    .await;
    assert!(reply["payload"].get("recordMembers").is_none(), "{reply}");
    let pack = reply["payload"]["room"]["room"]["roomId"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(
        fix.vta
            .profile(&pack)
            .unwrap()
            .get("recordMembers")
            .is_none()
    );
    let got = call_as(&fix, &fix.admin, GET_V6, json!({ "roomId": pack })).await;
    assert!(got["payload"].get("recordMembers").is_none(), "{got}");

    // Update 0.5: the record members alone are a change that writes the profile, keeps
    // what else a curator set, and is audited. A value this community does not know is
    // kept (item 15).
    fix.vta.set_profile(
        &pack,
        json!({ "name": "Board pack", "emoji": "📋", "recordMembers": ["editedAt"] }),
    );
    let before = details_rows(&fix).await.len();
    let r = call_as(
        &fix,
        &fix.admin,
        UPDATE_V5,
        json!({
            "roomId": pack, "recordMembers": ["kind", "inReplyTo", "writtenAt", "mood"],
            "reason": "the board wants to reply",
        }),
    )
    .await;
    assert_eq!(r["payload"]["changed"], true, "{r}");
    assert_eq!(r["payload"]["roomProfile"], "written", "{r}");
    assert_eq!(
        fix.vta.profile(&pack).unwrap(),
        json!({ "name": "Board pack", "emoji": "📋",
                "recordMembers": ["kind", "inReplyTo", "writtenAt", "mood"] })
    );
    let rows = details_rows(&fix).await;
    assert_eq!(rows.len(), before + 1, "{rows:?}");
    assert_eq!(
        row_details(rows.last().unwrap())["details"][0]["field"],
        "recordMembers"
    );

    // The same set in another order changes nothing and writes nothing.
    fix.vta.clear_calls();
    let r = call_as(
        &fix,
        &fix.admin,
        UPDATE_V5,
        json!({
            "roomId": pack, "recordMembers": ["mood", "writtenAt", "inReplyTo", "kind"],
            "reason": "again",
        }),
    )
    .await;
    assert_eq!(r["payload"]["changed"], false, "{r}");
    assert_eq!(r["payload"]["roomProfile"], "unchanged", "{r}");
    assert!(profile_writes(&fix).is_empty());

    // A rename carries the record members over, as every version does.
    let r = call_as(
        &fix,
        &fix.admin,
        UPDATE_V5,
        json!({ "roomId": pack, "label": "Board papers", "reason": "renamed" }),
    )
    .await;
    assert_eq!(r["payload"]["roomProfile"], "written", "{r}");
    assert_eq!(
        fix.vta.profile(&pack).unwrap()["recordMembers"],
        json!(["kind", "inReplyTo", "writtenAt", "mood"])
    );

    // A set the VTA has not written yet is pending, and get answers the profile's: the
    // last write's set, never the request's. The next write carries the request's.
    fix.vta.script(
        PROFILE_WRITE,
        Script::Refuse("rooms/keys/profile/write:contended"),
    );
    let r = call_as(
        &fix,
        &fix.admin,
        UPDATE_V5,
        json!({ "roomId": pack, "recordMembers": ["kind"], "reason": "fewer" }),
    )
    .await;
    assert_eq!(r["payload"]["changed"], true, "{r}");
    assert_eq!(r["payload"]["roomProfile"], "pending", "{r}");
    let got = call_as(&fix, &fix.admin, GET_V6, json!({ "roomId": pack })).await;
    assert_eq!(
        got["payload"]["recordMembers"],
        json!(["kind", "inReplyTo", "writtenAt", "mood"]),
        "{got}"
    );
    let r = call_as(
        &fix,
        &fix.admin,
        UPDATE_V5,
        json!({ "roomId": pack, "tags": ["papers"], "reason": "filed" }),
    )
    .await;
    assert_eq!(r["payload"]["roomProfile"], "written", "{r}");
    assert_eq!(
        fix.vta.profile(&pack).unwrap()["recordMembers"],
        json!(["kind"])
    );
    let got = call_as(&fix, &fix.admin, GET_V6, json!({ "roomId": pack })).await;
    assert_eq!(got["payload"]["recordMembers"], json!(["kind"]), "{got}");

    // `removeRecordMembers` lists none; asked again, it changes nothing.
    let r = call_as(
        &fix,
        &fix.admin,
        UPDATE_V5,
        json!({ "roomId": pack, "removeRecordMembers": true, "reason": "no replies" }),
    )
    .await;
    assert_eq!(r["payload"]["changed"], true, "{r}");
    assert_eq!(r["payload"]["roomProfile"], "written", "{r}");
    let written = fix.vta.profile(&pack).unwrap();
    assert!(written.get("recordMembers").is_none(), "{written}");
    assert_eq!(written["emoji"], "📋", "{written}");
    let got = call_as(&fix, &fix.admin, GET_V6, json!({ "roomId": pack })).await;
    assert!(got["payload"].get("recordMembers").is_none(), "{got}");
    let r = call_as(
        &fix,
        &fix.admin,
        UPDATE_V5,
        json!({ "roomId": pack, "removeRecordMembers": true, "reason": "again" }),
    )
    .await;
    assert_eq!(r["payload"]["changed"], false, "{r}");

    // Both at once is outside the schema.
    let r = call_as(
        &fix,
        &fix.admin,
        UPDATE_V5,
        json!({
            "roomId": pack, "recordMembers": ["kind"], "removeRecordMembers": true,
            "reason": "both",
        }),
    )
    .await;
    assert_eq!(tt_error_code(&r), Some("malformedRequest"), "{r}");
}

/// An open item is brought up to date when what it tells the administrator no longer
/// applies — a new refusal, or an item stored before an upgrade changed the instructions
/// (review finding: items raised before #3179's retirement said to delete the DID). One
/// item still, its instructions and code those of the latest answer, and approvable.
#[tokio::test]
async fn an_open_retirement_item_is_refreshed_when_its_instructions_go_stale() {
    let mut fix = fixture().await;
    let room = create_room(&mut fix, "open").await;
    remove_now(&mut fix, &room).await;
    fix.vta
        .script(OWNER_RETIRE, Script::Refuse(RETIRE_NO_AUTHORITY));
    worker(&fix, Duration::ZERO).await;
    let items = retirement_items(&fix, "waitingForMe").await;
    assert_eq!(items.len(), 1, "{items:?}");
    let id = items[0]["actionId"].as_str().unwrap().to_string();
    assert_eq!(items[0]["payload"]["code"], RETIRE_NO_AUTHORITY);

    // A day on, the VTA refuses for another reason: the same item now says so.
    fix.vta
        .script(OWNER_RETIRE, Script::Refuse(RETIRE_NOT_DEACTIVATABLE));
    worker(&fix, A_DAY_AND_MORE).await;
    vtc_service::admin_actions::sweep_once(&fix.vtc.state)
        .await
        .unwrap();
    let items = retirement_items(&fix, "waitingForMe").await;
    assert_eq!(items.len(), 1, "still one item: {items:?}");
    assert_eq!(
        items[0]["actionId"],
        id.as_str(),
        "the same item, refreshed"
    );
    let p = &items[0]["payload"];
    assert_eq!(p["code"], RETIRE_NOT_DEACTIVATABLE, "{p}");
    let how = p["instructions"].as_str().unwrap();
    assert!(
        how.contains("cannot deactivate") && !how.contains("lapsed"),
        "{how}"
    );

    // Still approvable after the refresh: the VTA now retires it.
    let (status, ack) =
        crate::common::second_party::decide(&fix.vtc, &fix.admin, &id, "approve").await;
    assert_eq!(status, StatusCode::OK, "{ack}");
    assert_eq!(ack["payload"]["status"], "granted", "{ack}");
    assert!(retired(&lifecycle_of(&fix, &room).await));
}

// ─── removal under the community's stated minimum (VTI-APV-025, remove/0.2) ───

const REMOVE_V2: &str = "https://trusttasks.org/spec/vtc/rooms/community/remove/0.2";
const CANCEL_V2: &str = "https://trusttasks.org/spec/vtc/rooms/community/removal/cancel/0.2";
const GET_V7: &str = "https://trusttasks.org/spec/vtc/rooms/community/get/0.7";
const LIST_V5: &str = "https://trusttasks.org/spec/vtc/rooms/community/list/0.5";
const SETTINGS_SHOW: &str =
    "https://trusttasks.org/spec/vtc/rooms/community/removal/settings/show/0.1";
const SETTINGS_UPDATE: &str =
    "https://trusttasks.org/spec/vtc/rooms/community/removal/settings/update/0.1";

fn copy_party(p: &Party) -> Party {
    Party {
        did: p.did.clone(),
        secret_multibase: p.secret_multibase.clone(),
        secret: p.secret.clone(),
    }
}

/// A community whose stated minimum is `days`.
async fn fixture_with_minimum(days: u32) -> Fixture {
    let mut c = config();
    c.removal_minimum_grace_days = Some(days);
    fixture_with(Some(c), true, None).await
}

/// The room, archived with no access.
async fn archived(fix: &mut Fixture) -> String {
    let room = create_room(fix, "open").await;
    let (_, r) = admin_call(
        fix,
        ARCHIVE,
        json!({ "roomId": room, "access": "noAccess", "reason": "closed" }),
    )
    .await;
    assert_eq!(r["payload"]["room"]["status"]["state"], "archived", "{r}");
    room
}

/// The room's `RoomStatusV2`, as `get/0.7` answers it (and checked against its schema).
async fn status_v2(fix: &Fixture, room: &str) -> Value {
    let got = call_as(fix, &fix.admin, GET_V7, json!({ "roomId": room })).await;
    got["payload"]["room"]["status"].clone()
}

/// Send `doc` as `who` through every step-up it asks for, and answer the reply that is
/// not a step-up: an answer, a refusal, or the action it was parked as.
async fn through_step_up(fix: &mut Fixture, who: &Party, uri: &str, payload: Value) -> Value {
    let doc = signed(who, uri, payload).await;
    for _ in 0..4 {
        let (_, reply) = post(&fix.vtc, &doc).await;
        if crate::common::second_party::step_up_request(&reply).is_some() {
            fix.gesturer.gesture(&fix.vtc, who, &reply).await;
            continue;
        }
        return reply;
    }
    panic!("the step-up never settled for {doc}");
}

async fn action_of(fix: &Fixture, who: &Party, id: &str) -> Value {
    let (_, shown) = crate::common::second_party::show_action(&fix.vtc, who, id).await;
    shown["payload"]["action"].clone()
}

/// A removal asking for less than the minimum, with nobody else holding
/// `vtc.rooms.manage` to agree and outside single-administrator mode, is refused
/// `graceBelowMinimum` and changes nothing; at or after the minimum it is scheduled, and a
/// reschedule keeps its first request's minimum (remove/0.2 items 5, 6).
#[tokio::test]
async fn an_expedited_removal_nobody_else_could_agree_to_is_refused() {
    let mut fix = fixture_with_minimum(7).await;
    let room = archived(&mut fix).await;
    let r = call_as(
        &fix,
        &fix.admin,
        REMOVE_V2,
        json!({ "roomId": room, "graceDays": 0, "reason": "now" }),
    )
    .await;
    assert_eq!(
        tt_error_code(&r),
        Some(REMOVE_ROOM_GRACE_BELOW_MINIMUM),
        "{r}"
    );
    assert_eq!(r["payload"]["details"]["minimumGraceDays"], 7, "{r}");
    assert!(r["payload"]["details"]["minimumPurgeAt"].is_string());
    assert_eq!(status_v2(&fix, &room).await["state"], "archived");
    // 0.1 holds to the same minimum, and points at 0.2.
    let (_, r) = admin_call(
        &mut fix,
        REMOVE_ROOM,
        json!({ "roomId": room, "graceDays": 0, "reason": "now" }),
    )
    .await;
    assert_eq!(tt_error_code(&r), Some("permissionDenied"), "{r}");
    assert!(r.to_string().contains("remove/0.2"), "{r}");

    let (_, r) = admin_call(
        &mut fix,
        REMOVE_V2,
        json!({ "roomId": room, "graceDays": 7, "reason": "done" }),
    )
    .await;
    let st = &r["payload"]["room"]["status"];
    assert_eq!(st["state"], "removalScheduled", "{r}");
    assert_eq!(st["removal"]["minimumGraceDays"], 7);
    assert_eq!(st["removal"]["requestedBy"], fix.admin.did);
    let requested_at = st["removal"]["requestedAt"].clone();
    // Nobody else to tell: no notice.
    assert!(st["removal"]["noticeActionId"].is_null(), "{r}");

    // Earlier than the minimum: refused; later: moved, the minimum kept.
    let r = call_as(
        &fix,
        &fix.admin,
        REMOVE_V2,
        json!({ "roomId": room, "graceDays": 3, "reason": "sooner" }),
    )
    .await;
    assert_eq!(
        tt_error_code(&r),
        Some(REMOVE_ROOM_GRACE_BELOW_MINIMUM),
        "{r}"
    );
    let (_, r) = admin_call(
        &mut fix,
        REMOVE_V2,
        json!({ "roomId": room, "graceDays": 30, "reason": "later" }),
    )
    .await;
    let st = &r["payload"]["room"]["status"];
    assert_eq!(st["removal"]["requestedAt"], requested_at, "{r}");
    let purge_at = affinidi_time::parse_rfc3339(st["purgeAt"].as_str().unwrap()).unwrap();
    assert!(purge_at > SystemTime::now() + vtc_service::clock::days(29));
}

/// An expedited removal is scheduled at the minimum and held for another holder of
/// `vtc.rooms.manage`; their approval brings the purge forward exactly once, recorded
/// `expedited` under `agreement`. A decline leaves the schedule as it was (items 6, 7).
#[tokio::test]
async fn an_expedited_removal_waits_for_another_administrators_agreement() {
    let mut fix = fixture_with_minimum(7).await;
    let second = crate::common::signed::admin(&fix.vtc).await;
    let admin = copy_party(&fix.admin);

    // Declined: the removal stays scheduled at the minimum.
    let kept = archived(&mut fix).await;
    let reply = through_step_up(
        &mut fix,
        &admin,
        REMOVE_V2,
        json!({ "roomId": kept, "graceDays": 0, "reason": "now" }),
    )
    .await;
    let id = crate::common::second_party::parked_action(&reply).expect("held for agreement");
    let st = status_v2(&fix, &kept).await;
    assert_eq!(st["state"], "removalScheduled", "{st}");
    assert_eq!(st["purgeAt"], st["removal"]["minimumPurgeAt"], "{st}");
    assert_eq!(st["removal"]["expediteActionId"], id.as_str());
    assert!(st["removal"]["requestedPurgeAt"].is_string());
    // Item 8: scheduled at the minimum, the removal is told to the other administrator,
    // who may cancel it, as any removal scheduled is.
    let notice = st["removal"]["noticeActionId"]
        .as_str()
        .expect("a removal notice")
        .to_string();
    let told = action_of(&fix, &second, &notice).await;
    assert_eq!(told["kind"], "rooms.community.removal", "{told}");
    assert_eq!(told["status"], "open", "{told}");
    assert!(waiting_notices(&fix, &second).await.contains(&notice));
    let action = action_of(&fix, &second, &id).await;
    assert_eq!(
        action["kind"], "rooms.community.removal.expedite",
        "{action}"
    );
    let (status, _) = crate::common::second_party::decide(&fix.vtc, &second, &id, "deny").await;
    assert_eq!(status, StatusCode::OK);
    let st = status_v2(&fix, &kept).await;
    assert_eq!(st["state"], "removalScheduled", "{st}");
    assert_eq!(st["purgeAt"], st["removal"]["minimumPurgeAt"]);

    // Approved: the purge is brought forward and begins.
    let room = archived(&mut fix).await;
    let reply = through_step_up(
        &mut fix,
        &admin,
        REMOVE_V2,
        json!({ "roomId": room, "graceDays": 0, "reason": "unlawful content" }),
    )
    .await;
    let id = crate::common::second_party::parked_action(&reply).expect("held for agreement");
    let held_notice = status_v2(&fix, &room).await["removal"]["noticeActionId"]
        .as_str()
        .expect("a removal notice")
        .to_string();
    let (status, ack) =
        crate::common::second_party::decide(&fix.vtc, &second, &id, "approve").await;
    assert_eq!(status, StatusCode::OK, "{ack}");
    let st = status_v2(&fix, &room).await;
    assert!(
        matches!(st["state"].as_str(), Some("purging" | "removed")),
        "{st}"
    );
    // The purge began at once: the schedule's notice is closed (item 9), and the other
    // administrator is told the expedited purge began (VTI-APV-025).
    assert_ne!(
        action_of(&fix, &second, &held_notice).await["status"],
        "open"
    );
    let waiting = waiting_notices(&fix, &second).await;
    assert!(
        waiting.iter().any(|n| *n != held_notice && *n != notice),
        "{waiting:?}"
    );
    assert_eq!(st["removal"]["expedited"], true, "{st}");
    assert_eq!(st["removal"]["expeditedUnder"], "agreement");
    assert!(st["removal"]["expediteActionId"].is_null(), "{st}");
    let action = action_of(&fix, &admin, &id).await;
    assert_eq!(action["status"], "completed", "{action}");
    worker(&fix, Duration::from_secs(1)).await;
    let st = status_v2(&fix, &room).await;
    assert_eq!(st["state"], "removed", "{st}");
    assert_eq!(st["retirement"]["state"], "retired", "{st}");
    assert!(audit_rows(&fix).await.contains("removalExpedited"));
}

/// The open removal notices (`rooms.community.removal`) waiting for `who`.
async fn waiting_notices(fix: &Fixture, who: &Party) -> Vec<String> {
    let r = call_as(fix, who, ACTIONS_LIST, json!({ "view": "waitingForMe" })).await;
    r["payload"]["actions"]
        .as_array()
        .unwrap_or_else(|| panic!("{r}"))
        .iter()
        .filter(|a| a["kind"] == "rooms.community.removal")
        .filter_map(|a| a["actionId"].as_str().map(str::to_string))
        .collect()
}

/// In single-administrator mode the requester's step-up bound to the request stands in for
/// another administrator's agreement (VTI-APV-022, VTI-APV-025 item 4); without it nothing
/// changes.
#[tokio::test]
async fn single_admin_mode_brings_an_expedited_removal_forward_on_step_up() {
    let mut fix = fixture_with_minimum(7).await;
    fix.vtc.state.config.write().await.acl.single_admin_mode = true;
    let room = archived(&mut fix).await;
    let (_, r) = post(
        &fix.vtc,
        &signed(
            &fix.admin,
            REMOVE_V2,
            json!({ "roomId": room, "graceDays": 0, "reason": "now" }),
        )
        .await,
    )
    .await;
    assert!(
        crate::common::second_party::step_up_request(&r).is_some(),
        "{r}"
    );
    assert_eq!(status_v2(&fix, &room).await["state"], "archived");

    let (_, r) = admin_call(
        &mut fix,
        REMOVE_V2,
        json!({ "roomId": room, "graceDays": 0, "reason": "now" }),
    )
    .await;
    let st = &r["payload"]["room"]["status"];
    assert_eq!(st["state"], "purging", "{r}");
    assert_eq!(st["removal"]["expedited"], true);
    assert_eq!(st["removal"]["expeditedUnder"], "singleAdministratorMode");
    let audit = audit_rows(&fix).await;
    assert!(audit.contains("singleAdministratorMode"), "{audit}");
    // Audited as brought forward, as an agreed expedite is (VTI-APV-025).
    assert!(audit.contains("removalExpedited"), "{audit}");
}

/// The `removalExpedited` audit rows, as stored.
async fn expedited_rows(fix: &Fixture) -> Vec<Value> {
    let mut out = Vec::new();
    for (_, raw) in fix
        .vtc
        .state
        .audit_ks
        .prefix_iter_raw(Vec::new())
        .await
        .unwrap()
    {
        let Ok(v) = serde_json::from_slice::<Value>(&raw) else {
            continue;
        };
        if v.to_string().contains("\"event\":\"removalExpedited\"") {
            out.push(v);
        }
    }
    out
}

/// A schedules a removal at 30 days; B brings it forward. The expedite is B's: the audit
/// row names B, the purge-began report reaches A (and the approver), and B is not told of
/// their own act — whatever the removal's record keeps as its first requester
/// (VTI-APV-025; remove/0.2 items 7, 8).
#[tokio::test]
async fn an_expedite_on_agreement_is_credited_to_its_own_requester() {
    let mut fix = fixture_with_minimum(7).await;
    let a = copy_party(&fix.admin);
    let b = crate::common::signed::admin(&fix.vtc).await;
    let c = crate::common::signed::admin(&fix.vtc).await;
    fix.gesturer.enrol(&fix.vtc, &b.did).await;
    let room = archived(&mut fix).await;
    let (_, r) = admin_call(
        &mut fix,
        REMOVE_V2,
        json!({ "roomId": room, "graceDays": 30, "reason": "done" }),
    )
    .await;
    assert_eq!(
        r["payload"]["room"]["status"]["state"], "removalScheduled",
        "{r}"
    );

    let reply = through_step_up(
        &mut fix,
        &b,
        REMOVE_V2,
        json!({ "roomId": room, "graceDays": 0, "reason": "unlawful content" }),
    )
    .await;
    let id = crate::common::second_party::parked_action(&reply).expect("held for agreement");
    let st = status_v2(&fix, &room).await;
    assert_eq!(
        st["removal"]["requestedBy"], a.did,
        "the first requester is kept: {st}"
    );
    // Held: A and C are told of the expedite B asked for; B is not.
    let held = st["removal"]["noticeActionId"]
        .as_str()
        .expect("a notice")
        .to_string();
    assert!(waiting_notices(&fix, &a).await.contains(&held));
    assert!(!waiting_notices(&fix, &b).await.contains(&held));

    let (status, ack) = crate::common::second_party::decide(&fix.vtc, &c, &id, "approve").await;
    assert_eq!(status, StatusCode::OK, "{ack}");
    let st = status_v2(&fix, &room).await;
    assert!(
        matches!(st["state"].as_str(), Some("purging" | "removed")),
        "{st}"
    );
    // The purge began: A is told, B is not.
    let for_a = waiting_notices(&fix, &a).await;
    assert!(for_a.iter().any(|n| *n != held), "{for_a:?}");
    assert!(waiting_notices(&fix, &b).await.is_empty());
    let rows = expedited_rows(&fix).await;
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0]["actor_did_plain"], b.did, "{}", rows[0]);
}

/// The same in single-administrator mode: B's bound step-up brings A's removal forward,
/// and the expedite is B's (VTI-APV-022, VTI-APV-025).
#[tokio::test]
async fn an_expedite_alone_is_credited_to_its_own_requester() {
    let mut fix = fixture_with_minimum(7).await;
    fix.vtc.state.config.write().await.acl.single_admin_mode = true;
    let a = copy_party(&fix.admin);
    let b = crate::common::signed::admin(&fix.vtc).await;
    fix.gesturer.enrol(&fix.vtc, &b.did).await;
    let room = archived(&mut fix).await;
    let (_, r) = admin_call(
        &mut fix,
        REMOVE_V2,
        json!({ "roomId": room, "graceDays": 30, "reason": "done" }),
    )
    .await;
    assert_eq!(
        r["payload"]["room"]["status"]["state"], "removalScheduled",
        "{r}"
    );

    let r = through_step_up(
        &mut fix,
        &b,
        REMOVE_V2,
        json!({ "roomId": room, "graceDays": 0, "reason": "unlawful content" }),
    )
    .await;
    let st = &r["payload"]["room"]["status"];
    assert_eq!(st["state"], "purging", "{r}");
    assert_eq!(st["removal"]["requestedBy"], a.did, "{r}");
    assert_eq!(st["removal"]["expeditedUnder"], "singleAdministratorMode");
    assert!(!waiting_notices(&fix, &a).await.is_empty());
    assert!(waiting_notices(&fix, &b).await.is_empty());
    let rows = expedited_rows(&fix).await;
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0]["actor_did_plain"], b.did, "{}", rows[0]);
}

/// Put the closed action `id` back open, as if closing it had failed (the community closes
/// a superseded or cancelled expedite best-effort).
async fn reopen_action(fix: &Fixture, id: &str) {
    let ks = &fix.vtc.state.admin_actions_ks;
    let key = format!("action:{id}");
    let mut rec: Value = ks.get(key.clone()).await.unwrap().expect("the action");
    rec["status"] = json!("open");
    for k in ["closedAt", "closedReason", "closedMessage", "closedBy"] {
        rec.as_object_mut().unwrap().remove(k);
    }
    ks.insert(key, &rec).await.unwrap();
}

/// B's expedite is held as X; A cancels the removal and closing X fails; A later schedules a
/// new removal. C approving the stale X must not purge the new removal, and X does not
/// complete (remove/0.2 item 7, VTI-APV-025).
#[tokio::test]
async fn a_stale_expedite_approved_after_a_cancel_never_purges_a_later_removal() {
    let mut fix = fixture_with_minimum(7).await;
    let b = crate::common::signed::admin(&fix.vtc).await;
    let c = crate::common::signed::admin(&fix.vtc).await;
    fix.gesturer.enrol(&fix.vtc, &b.did).await;
    let room = archived(&mut fix).await;
    let reply = through_step_up(
        &mut fix,
        &b,
        REMOVE_V2,
        json!({ "roomId": room, "graceDays": 0, "reason": "now" }),
    )
    .await;
    let x = crate::common::second_party::parked_action(&reply).expect("held for agreement");
    let cancelled = call_as(
        &fix,
        &fix.admin,
        CANCEL_V2,
        json!({ "roomId": room, "reason": "keep it" }),
    )
    .await;
    assert_eq!(
        cancelled["payload"]["room"]["status"]["state"], "archived",
        "{cancelled}"
    );
    reopen_action(&fix, &x).await;
    let (_, r) = admin_call(
        &mut fix,
        REMOVE_V2,
        json!({ "roomId": room, "graceDays": 30, "reason": "later" }),
    )
    .await;
    assert_eq!(
        r["payload"]["room"]["status"]["state"], "removalScheduled",
        "{r}"
    );

    // The action's state pin (the removal's `requestedAt` when X was held) already closes
    // X once anyone reads it; approve it if it is still offered.
    if action_of(&fix, &c, &x).await["challenge"].is_string() {
        let _ = crate::common::second_party::decide(&fix.vtc, &c, &x, "approve").await;
    }
    let st = status_v2(&fix, &room).await;
    assert_eq!(st["state"], "removalScheduled", "{st}");
    assert_ne!(st["removal"]["expedited"], true, "{st}");
    let purge_at = affinidi_time::parse_rfc3339(st["purgeAt"].as_str().unwrap()).unwrap();
    assert!(
        purge_at > SystemTime::now() + vtc_service::clock::days(29),
        "{st}"
    );
    let action = action_of(&fix, &c, &x).await;
    assert!(
        !matches!(action["status"].as_str(), Some("open" | "completed")),
        "{action}"
    );
}

/// An expedite superseded by a later one of the same removal — closing it having failed —
/// and approved afterwards does not run: the removal holds the later one (remove/0.2
/// item 7).
#[tokio::test]
async fn a_superseded_expedite_approved_afterwards_does_not_run() {
    let mut fix = fixture_with_minimum(7).await;
    let b = crate::common::signed::admin(&fix.vtc).await;
    let c = crate::common::signed::admin(&fix.vtc).await;
    fix.gesturer.enrol(&fix.vtc, &b.did).await;
    let room = archived(&mut fix).await;
    let reply = through_step_up(
        &mut fix,
        &b,
        REMOVE_V2,
        json!({ "roomId": room, "graceDays": 0, "reason": "now" }),
    )
    .await;
    let first = crate::common::second_party::parked_action(&reply).expect("held for agreement");
    let reply = through_step_up(
        &mut fix,
        &b,
        REMOVE_V2,
        json!({ "roomId": room, "graceDays": 1, "reason": "tomorrow" }),
    )
    .await;
    let later = crate::common::second_party::parked_action(&reply).expect("held for agreement");
    assert_ne!(first, later);
    reopen_action(&fix, &first).await;
    let st = status_v2(&fix, &room).await;
    assert_eq!(st["removal"]["expediteActionId"], later.as_str(), "{st}");
    let minimum = st["removal"]["minimumPurgeAt"].clone();

    let _ = crate::common::second_party::decide(&fix.vtc, &c, &first, "approve").await;
    let st = status_v2(&fix, &room).await;
    assert_eq!(st["state"], "removalScheduled", "{st}");
    assert_eq!(st["purgeAt"], minimum, "{st}");
    assert_eq!(st["removal"]["expediteActionId"], later.as_str(), "{st}");
    let action = action_of(&fix, &c, &first).await;
    assert!(
        !matches!(action["status"].as_str(), Some("open" | "completed")),
        "{action}"
    );
}

/// Every live, unsuspended holder of `vtc.rooms.manage` is told of a removal — any of them
/// may cancel it — including one holding no approve authority (VTI-APV-025, remove/0.2
/// item 8).
#[tokio::test]
async fn a_removal_tells_a_holder_without_approve_authority() {
    let mut fix = fixture().await;
    let holder = Party::new();
    let mut authority = AdminAuthority::community_admin();
    authority.approve = vtc_service::acl::VtcActScope::None;
    authority.approve_capabilities = vtc_service::acl::CapabilityScope::None;
    let row = vtc_service::acl::VtcAclEntry {
        did: holder.did.clone(),
        role: VtcRole::Admin,
        label: None,
        admin: authority,
        delegated_by: None,
        created_at: 0,
        created_by: "did:key:vtc-install".into(),
        updated_at: None,
        updated_by: None,
        expires_at: None,
        resource_grants: Vec::new(),
        group_grants: Vec::new(),
        label_set_by_subject: false,
        lineage: Default::default(),
        suspension: None,
    };
    vtc_service::acl::store_acl_entry(&fix.vtc.state.acl_ks, &row)
        .await
        .unwrap();
    let room = archived(&mut fix).await;
    let (_, r) = admin_call(
        &mut fix,
        REMOVE_V2,
        json!({ "roomId": room, "graceDays": 30, "reason": "done" }),
    )
    .await;
    let notice = r["payload"]["room"]["status"]["removal"]["noticeActionId"]
        .as_str()
        .unwrap_or_else(|| panic!("a notice for the holder: {r}"))
        .to_string();
    assert!(waiting_notices(&fix, &holder).await.contains(&notice));
    // And they may cancel it.
    let cancelled = call_as(
        &fix,
        &holder,
        CANCEL_V2,
        json!({ "roomId": room, "reason": "keep it" }),
    )
    .await;
    assert_eq!(
        cancelled["payload"]["room"]["status"]["state"], "archived",
        "{cancelled}"
    );
}

/// A settings change is written only against the minimum it was judged on: a request
/// judged a raise or no change, made stale by a concurrent raise, is refused as a conflict
/// rather than lowering the minimum with nobody's agreement (VTI-APV-025).
#[tokio::test]
async fn a_settings_change_judged_on_a_stale_minimum_never_lowers_it() {
    use vtc_service::rooms::community_removal::{self as rules, Takes};
    let fix = fixture_with_minimum(7).await;
    let state = &fix.vtc.state;
    let admin = fix.admin.did.clone();
    // A raise to 14, judged against 7.
    let (_, after) = rules::write(
        state,
        &admin,
        7,
        14,
        30,
        Takes::Now,
        "more care",
        "raise".into(),
        None,
    )
    .await
    .unwrap();
    assert_eq!(after.minimum_grace_days, 14);
    // A "keep 7" judged against 7 before the raise landed: no longer a no-change.
    let stale = rules::write(
        state,
        &admin,
        7,
        7,
        30,
        Takes::Now,
        "keep",
        "keep".into(),
        None,
    )
    .await;
    assert!(
        matches!(stale, Err(vti_common::error::AppError::Conflict(_))),
        "{stale:?}"
    );
    assert_eq!(rules::load(state).await.unwrap().minimum_grace_days, 14);
}

/// Every other holder of `vtc.rooms.manage` is told of a removal with an acknowledge item;
/// a reschedule revises it, and a cancellation by any of them closes it (items 8, 9;
/// removal/cancel/0.2).
#[tokio::test]
async fn a_removal_tells_the_other_administrators_and_a_cancel_closes_the_notice() {
    let mut fix = fixture().await;
    let second = crate::common::signed::admin(&fix.vtc).await;
    let room = archived(&mut fix).await;
    let (_, r) = admin_call(
        &mut fix,
        REMOVE_V2,
        json!({ "roomId": room, "graceDays": 30, "reason": "done" }),
    )
    .await;
    let first = r["payload"]["room"]["status"]["removal"]["noticeActionId"]
        .as_str()
        .expect("a notice")
        .to_string();
    let notice = action_of(&fix, &second, &first).await;
    assert_eq!(notice["kind"], "rooms.community.removal", "{notice}");
    assert_eq!(notice["status"], "open");

    let (_, r) = admin_call(
        &mut fix,
        REMOVE_V2,
        json!({ "roomId": room, "graceDays": 40, "reason": "later" }),
    )
    .await;
    let revised = r["payload"]["room"]["status"]["removal"]["noticeActionId"]
        .as_str()
        .expect("a revised notice")
        .to_string();
    assert_ne!(revised, first);
    assert_ne!(action_of(&fix, &second, &first).await["status"], "open");

    let cancelled = call_as(
        &fix,
        &second,
        CANCEL_V2,
        json!({ "roomId": room, "reason": "keep it" }),
    )
    .await;
    let st = &cancelled["payload"]["room"]["status"];
    assert_eq!(st["state"], "archived", "{cancelled}");
    assert!(st["removal"].is_null(), "{cancelled}");
    assert_ne!(action_of(&fix, &second, &revised).await["status"], "open");
    let again = call_as(
        &fix,
        &second,
        CANCEL_V2,
        json!({ "roomId": room, "reason": "again" }),
    )
    .await;
    assert_eq!(tt_error_code(&again), Some(REMOVAL_CANCEL_WRONG_STATE));
    assert_eq!(again["payload"]["details"]["state"], "archived");
}

/// `get/0.7` and `list/0.5` answer a removed room's removal and retirement, each checked
/// against its schema.
#[tokio::test]
async fn get_and_list_answer_a_rooms_removal_and_retirement() {
    let mut fix = fixture().await;
    let room = create_room(&mut fix, "open").await;
    remove_now(&mut fix, &room).await;
    worker(&fix, Duration::from_secs(1)).await;
    let st = status_v2(&fix, &room).await;
    assert_eq!(st["state"], "removed", "{st}");
    assert_eq!(st["removal"]["minimumGraceDays"], 0, "{st}");
    assert_eq!(st["retirement"]["state"], "retired", "{st}");
    assert_eq!(st["retirement"]["deactivated"], true);
    let listed = call_as(&fix, &fix.admin, LIST_V5, json!({ "states": ["removed"] })).await;
    assert_eq!(
        listed["payload"]["items"][0]["status"]["retirement"]["state"], "retired",
        "{listed}"
    );
}

/// The settings are shown to a holder of `vtc.rooms.manage`, raised at once on the
/// requester's step-up, and a default below the minimum asked for is refused
/// (removal/settings/{show,update}/0.1).
#[tokio::test]
async fn removal_settings_are_shown_raised_and_a_default_below_the_minimum_refused() {
    let mut fix = fixture().await;
    let shown = call_as(&fix, &fix.admin, SETTINGS_SHOW, json!({})).await;
    assert_eq!(
        shown["payload"]["settings"]["minimumGraceDays"], 0,
        "{shown}"
    );
    assert_eq!(shown["payload"]["settings"]["defaultGraceDays"], 30);
    assert!(shown["payload"]["singleAdministratorMode"].is_null());

    let r = call_as(
        &fix,
        &fix.admin,
        SETTINGS_UPDATE,
        json!({ "minimumGraceDays": 3, "defaultGraceDays": 1, "reason": "x" }),
    )
    .await;
    assert_eq!(
        tt_error_code(&r),
        Some(SETTINGS_DEFAULT_BELOW_MINIMUM),
        "{r}"
    );
    assert_eq!(r["payload"]["details"]["minimumGraceDays"], 3);

    let (_, r) = admin_call(
        &mut fix,
        SETTINGS_UPDATE,
        json!({ "minimumGraceDays": 14, "defaultGraceDays": 30, "reason": "more care" }),
    )
    .await;
    assert_eq!(r["payload"]["settings"]["minimumGraceDays"], 14, "{r}");
    assert_eq!(r["payload"]["settings"]["updatedBy"], fix.admin.did);
    let shown = call_as(&fix, &fix.admin, SETTINGS_SHOW, json!({})).await;
    assert_eq!(shown["payload"]["settings"]["minimumGraceDays"], 14);
    // A removal requested now is held to it.
    let room = archived(&mut fix).await;
    let (_, r) = admin_call(
        &mut fix,
        REMOVE_V2,
        json!({ "roomId": room, "reason": "default" }),
    )
    .await;
    let st = &r["payload"]["room"]["status"];
    assert_eq!(st["state"], "removalScheduled", "{r}");
    assert_eq!(st["removal"]["minimumGraceDays"], 14, "{r}");
}

/// Lowering the minimum: alone, outside single-administrator mode, it waits out the
/// minimum it replaces (`pendingMinimum`); with another holder it takes their agreement;
/// in single-administrator mode the step-up brings it in at once (VTI-APV-025).
#[tokio::test]
async fn lowering_the_minimum_takes_agreement_or_waits_out_the_minimum() {
    let mut fix = fixture_with_minimum(7).await;
    let admin = copy_party(&fix.admin);
    let r = through_step_up(
        &mut fix,
        &admin,
        SETTINGS_UPDATE,
        json!({ "minimumGraceDays": 0, "defaultGraceDays": 30, "reason": "lower" }),
    )
    .await;
    let s = &r["payload"]["settings"];
    assert_eq!(s["minimumGraceDays"], 7, "{r}");
    assert_eq!(s["pendingMinimum"]["minimumGraceDays"], 0, "{r}");
    let at =
        affinidi_time::parse_rfc3339(s["pendingMinimum"]["effectiveAt"].as_str().unwrap()).unwrap();
    assert!(at > SystemTime::now() + vtc_service::clock::days(6));

    // With a second holder: held for their agreement, in force once given.
    let second = crate::common::signed::admin(&fix.vtc).await;
    let reply = through_step_up(
        &mut fix,
        &admin,
        SETTINGS_UPDATE,
        json!({ "minimumGraceDays": 2, "defaultGraceDays": 30, "reason": "agreed" }),
    )
    .await;
    let id = crate::common::second_party::parked_action(&reply).expect("held for agreement");
    assert_eq!(
        action_of(&fix, &second, &id).await["kind"],
        "rooms.community.removal.settings"
    );
    let (status, ack) =
        crate::common::second_party::decide(&fix.vtc, &second, &id, "approve").await;
    assert_eq!(status, StatusCode::OK, "{ack}");
    let shown = call_as(&fix, &admin, SETTINGS_SHOW, json!({})).await;
    assert_eq!(
        shown["payload"]["settings"]["minimumGraceDays"], 2,
        "{shown}"
    );
    assert!(shown["payload"]["settings"]["pendingMinimum"].is_null());

    // Single-administrator mode: at once, on the step-up.
    fix.vtc.state.config.write().await.acl.single_admin_mode = true;
    let (_, r) = admin_call(
        &mut fix,
        SETTINGS_UPDATE,
        json!({ "minimumGraceDays": 0, "defaultGraceDays": 0, "reason": "liability" }),
    )
    .await;
    assert_eq!(r["payload"]["settings"]["minimumGraceDays"], 0, "{r}");
    let shown = call_as(&fix, &admin, SETTINGS_SHOW, json!({})).await;
    assert_eq!(shown["payload"]["singleAdministratorMode"], true);
}

/// The settings a community without a stored record reads — a fresh install, or a backup
/// taken before the settings existed and restored — come from host configuration (minimum
/// default 7, the default clamped up to it); a stored record (backed up with the
/// `community_rooms` keyspace) wins over it, and a pending lowering past its `effectiveAt`
/// takes effect when next read (VTI-APV-025).
#[tokio::test]
async fn removal_settings_default_from_configuration_and_a_due_lowering_applies() {
    use vtc_service::rooms::community_removal as rules;
    let fix = fixture_with(None, false, None).await;
    let s = rules::load(&fix.vtc.state).await.unwrap();
    assert_eq!((s.minimum_grace_days, s.default_grace_days), (7, 30));

    let mut c = config();
    c.removal_minimum_grace_days = Some(10);
    c.removal_grace_days = Some(3);
    let fix = fixture_with(Some(c), true, None).await;
    let s = rules::load(&fix.vtc.state).await.unwrap();
    assert_eq!((s.minimum_grace_days, s.default_grace_days), (10, 10));

    // A record as a restore brings it back: a lowering already due.
    fix.vtc
        .state
        .community_rooms
        .keyspace()
        .insert(
            "removal-settings",
            &json!({
                "minimumGraceDays": 10, "defaultGraceDays": 10,
                "pendingMinimum": { "minimumGraceDays": 1,
                    "effectiveAt": "2020-01-01T00:00:00Z", "requestedBy": "did:key:z6MkAdmin" },
            }),
        )
        .await
        .unwrap();
    let s = rules::load(&fix.vtc.state).await.unwrap();
    assert_eq!(s.minimum_grace_days, 1);
    assert!(s.pending_minimum.is_none());
    assert_eq!(s.updated_by.as_deref(), Some("did:key:z6MkAdmin"));
    assert!(audit_rows(&fix).await.contains("removalSettingsChanged"));
}
