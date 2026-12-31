//! Room files on this host: its limits, and the tests of the `rooms/blobs/*`, `rooms/info`
//! and `rooms/records/{put,get,list}` tasks served through it.
//!
//! What each task does is [`vti_rooms_host`], shared with the VTC so the two hosts cannot
//! answer one task two ways; this host stores committed blobs in one storage config.

#[cfg(test)]
pub(crate) use crate::now;
#[cfg(test)]
pub(crate) use vti_rooms::blob_tasks::{
    BLOB_GET_V2_TYPE, DOWNLOAD_CHUNK_TYPE, GET_V2_TYPE, GET_V3_TYPE, PUT_V3_TYPE, PUT_V4_TYPE,
    PUT_V5_TYPE, UPLOAD_ABORT_V2_TYPE, UPLOAD_BEGIN_V2_TYPE, UPLOAD_CHUNK_V2_TYPE,
    UPLOAD_COMMIT_V2_TYPE, USAGE_TYPE,
};
#[cfg(test)]
pub(crate) use vti_rooms::storage;

/// The limits this host advertises in `rooms/info/0.5` (trust-tasks-tf #1289).
///
/// - **No per-record limit of its own.** The HTTP door's body limit is axum's 2 MiB
///   (2,097,152 bytes) — exactly the bound `rooms/records/put/0.6` declares — and nothing in
///   the dispatch refuses a smaller record, so `maxRecordDocumentBytes` is absent and the
///   declared bound governs.
/// - **Every chunk at its own size.** A chunk document is admitted at its task's declared
///   `maxDocumentBytes` and charged to nothing stricter, so `maxChunkSize` is the transfer
///   ceiling.
pub(crate) const HOST_LIMITS: vti_rooms::signal_delay::HostLimits =
    vti_rooms::signal_delay::HostLimits {
        max_record_document_bytes: None,
        max_chunk_size: Some(vti_rooms::signal_delay::MAX_CHUNK_SIZE),
    };

#[cfg(test)]
mod tests {
    use base64::Engine as _;
    use std::sync::Arc;

    use axum::Router;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use serde_json::{Value, json};
    use sha2::{Digest, Sha256};
    use tower::ServiceExt;
    use vti_common::blob_store::{blob_ref_of_manifest, sha256_digest_multibase};
    use vti_rooms::Visibility;
    use vti_rooms::blobs::{HostLimits, ScopeLimits};
    use vti_rooms_dtg::test_support::{Party, RoomFixture};

    use super::*;
    use crate::{FilesConfig, HostState, open_state_with_files, router};

    // ─── rooms/records/put/0.5, list/0.6, get/0.3 (trust-tasks-tf #1027) ─────

    async fn put_v5(h: &Host, f: &RoomFixture, key: &str, cleartext: Value) -> (StatusCode, Value) {
        call(
            &h.app,
            PUT_V5_TYPE,
            json!({ "roomId": f.room.room_id, "key": key, "presentation": f.as_owner(),
                    "cleartext": cleartext }),
            &f.owner,
        )
        .await
    }

    async fn read(h: &Host, f: &RoomFixture, uri: &str, key: Option<&str>) -> Value {
        let mut payload = json!({ "roomId": f.room.room_id, "presentation": f.as_owner() });
        if let Some(k) = key {
            payload["key"] = json!(k);
        }
        let (status, out) = call(&h.app, uri, payload, &f.owner).await;
        assert_eq!(status, StatusCode::OK, "{uri}: {out}");
        out
    }

    /// put/0.5 stores an open record's kind, reply and times as received; list/0.6 serves
    /// the `kind` and the host's `createdAt`, `createdBy` and `bodyStoredAt`, get/0.3 the
    /// times, and the older versions none of it.
    #[tokio::test]
    async fn put_0_5_is_stored_as_received_and_served_by_list_0_6_and_get_0_3() {
        let h = host(eager());
        let f = room(&h).await;
        let cleartext = json!({
            "body": "see you there",
            "kind": "message",
            "inReplyTo": { "key": "m0" },
            "writtenAt": "2026-11-05T10:00:00Z",
        });
        let (status, out) = put_v5(&h, &f, "m1", cleartext.clone()).await;
        assert_eq!(status, StatusCode::OK, "{out}");

        let listing = read(&h, &f, vti_rooms::wire::ROOMS_RECORDS_LIST_V6_TYPE, None).await;
        let row = &listing["records"][0];
        assert_eq!(row["kind"], "message", "{listing}");
        assert_eq!(row["createdBy"], f.owner.did.as_str());
        assert!(row["createdAt"].is_string() && row["createdAt"] == row["bodyStoredAt"]);

        let got = read(&h, &f, GET_V3_TYPE, Some("m1")).await;
        assert_eq!(
            got["cleartext"], cleartext,
            "stored exactly as received: {got}"
        );
        assert_eq!(got["createdAt"], row["createdAt"]);
        assert_eq!(got["createdBy"], row["createdBy"]);
        assert_eq!(got["bodyStoredAt"], row["bodyStoredAt"]);

        let old_list = read(&h, &f, vti_rooms::record_tasks::LIST_V5_TYPE, None).await;
        let old_get = read(&h, &f, GET_V2_TYPE, Some("m1")).await;
        for m in ["kind", "createdAt", "createdBy", "bodyStoredAt"] {
            assert!(old_list["records"][0].get(m).is_none(), "{m} on list/0.5");
            assert!(old_get.get(m).is_none(), "{m} on get/0.2");
        }
    }

    /// `rooms/records/list/0.7` (trust-tasks-tf #1088): `newestFirst` serves the head first
    /// and pages downward; a cursor is refused with the declared `invalidCursor` under the
    /// other order; 0.6 is still served, oldest first.
    #[tokio::test]
    async fn list_0_7_serves_newest_first_and_binds_its_cursor_to_the_order() {
        let h = host(eager());
        let f = room(&h).await;
        for i in 0..3 {
            let (status, out) = put_v5(&h, &f, &format!("m{i}"), json!({ "body": "hi" })).await;
            assert_eq!(status, StatusCode::OK, "{out}");
        }
        let list = |extra: Value| {
            let mut payload = json!({ "roomId": f.room.room_id, "presentation": f.as_owner() });
            for (k, v) in extra.as_object().unwrap() {
                payload[k] = v.clone();
            }
            call(
                &h.app,
                vti_rooms::record_tasks::LIST_V7_TYPE,
                payload,
                &f.owner,
            )
        };
        let keys = |out: &Value| -> Vec<String> {
            out["records"]
                .as_array()
                .unwrap()
                .iter()
                .map(|r| r["key"].as_str().unwrap().to_string())
                .collect()
        };

        let (status, head) = list(json!({ "order": "newestFirst", "limit": 2 })).await;
        assert_eq!(status, StatusCode::OK, "{head}");
        assert_eq!(keys(&head), ["m2", "m1"], "{head}");
        assert!(head["dataCommitment"].is_string() && head["recordCount"] == 3);
        let down = head["nextCursor"].as_str().unwrap().to_string();
        let (_, rest) = list(json!({ "order": "newestFirst", "limit": 2, "cursor": down })).await;
        assert_eq!(keys(&rest), ["m0"], "{rest}");
        assert!(rest.get("nextCursor").is_none(), "{rest}");

        // Under the other order — or none, which is oldest first — the cursor is refused.
        for other in [
            json!({ "cursor": down }),
            json!({ "order": "oldestFirst", "cursor": down }),
        ] {
            let (status, out) = list(other).await;
            assert_ne!(status, StatusCode::OK, "{out}");
            assert_eq!(
                out["code"],
                vti_specs::rooms::records::list::v0_7::error_codes::INVALID_CURSOR.to_string(),
                "{out}"
            );
        }
        let (_, up) = list(json!({ "limit": 2 })).await;
        assert_eq!(keys(&up), ["m0", "m1"], "oldest first by default: {up}");

        #[allow(deprecated)] // still served beside 0.7
        let old = read(&h, &f, vti_rooms::wire::ROOMS_RECORDS_LIST_V6_TYPE, None).await;
        assert_eq!(keys(&old), ["m0", "m1", "m2"]);
    }

    /// `rooms/records/list/0.8` (trust-tasks-tf #1289): `beforeVersion` loads older from a
    /// version under either order, an empty band is an empty page, and a cursor is refused
    /// with `invalidCursor` under another `sinceVersion` or `beforeVersion`.
    #[tokio::test]
    async fn list_0_8_loads_older_by_version_and_binds_its_cursor_to_the_bounds() {
        let h = host(eager());
        let f = room(&h).await;
        for i in 0..5 {
            let (status, out) = put_v5(&h, &f, &format!("m{i}"), json!({ "body": "hi" })).await;
            assert_eq!(status, StatusCode::OK, "{out}");
        }
        let list = |extra: Value| {
            let mut payload = json!({ "roomId": f.room.room_id, "presentation": f.as_owner() });
            for (k, v) in extra.as_object().unwrap() {
                payload[k] = v.clone();
            }
            call(
                &h.app,
                vti_rooms::record_tasks::LIST_V8_TYPE,
                payload,
                &f.owner,
            )
        };
        let versions = |out: &Value| -> Vec<u64> {
            out["records"]
                .as_array()
                .unwrap()
                .iter()
                .map(|r| r["version"].as_u64().unwrap())
                .collect()
        };

        let (status, head) = list(json!({ "order": "newestFirst", "limit": 2 })).await;
        assert_eq!(status, StatusCode::OK, "{head}");
        let top = versions(&head);
        assert_eq!(top.len(), 2, "{head}");
        let lowest = *top.iter().min().unwrap();

        // Load older from the lowest version held, with no cursor kept.
        let (status, older) = list(json!({
            "order": "newestFirst", "limit": 2, "beforeVersion": lowest
        }))
        .await;
        assert_eq!(status, StatusCode::OK, "{older}");
        assert!(versions(&older).iter().all(|v| *v < lowest), "{older}");
        assert_eq!(versions(&older).len(), 2, "{older}");
        let cursor = older["nextCursor"]
            .as_str()
            .expect("one remains")
            .to_string();
        assert!(
            older["dataCommitment"].is_string() && older["recordCount"] == 5,
            "the head is the whole room's: {older}"
        );

        // The cursor continues only under the bounds it was issued for.
        let (_, rest) = list(json!({
            "order": "newestFirst", "limit": 2, "beforeVersion": lowest, "cursor": cursor
        }))
        .await;
        assert_eq!(versions(&rest).len(), 1, "{rest}");
        for other in [
            json!({ "order": "newestFirst", "cursor": cursor }),
            json!({ "order": "newestFirst", "beforeVersion": lowest + 1, "cursor": cursor }),
            json!({ "order": "newestFirst", "beforeVersion": lowest, "sinceVersion": 0, "cursor": cursor }),
        ] {
            let (status, out) = list(other).await;
            assert_ne!(status, StatusCode::OK, "{out}");
            assert_eq!(
                out["code"],
                vti_specs::rooms::records::list::v0_8::error_codes::INVALID_CURSOR.to_string(),
                "{out}"
            );
        }

        // Oldest first, bounded above; and an empty band.
        let (_, up) = list(json!({ "beforeVersion": lowest })).await;
        assert!(versions(&up).windows(2).all(|w| w[0] < w[1]), "{up}");
        assert!(versions(&up).iter().all(|v| *v < lowest), "{up}");
        let (status, empty) = list(json!({ "sinceVersion": 2, "beforeVersion": 3 })).await;
        assert_eq!(status, StatusCode::OK, "{empty}");
        assert!(versions(&empty).is_empty(), "{empty}");
    }

    /// `rooms/info/0.5` (trust-tasks-tf #1289): 0.4's answer and this host's limits — no
    /// per-record limit of its own, every chunk admitted at the transfer ceiling.
    #[tokio::test]
    async fn info_0_5_states_this_hosts_limits() {
        let h = host(eager());
        let f = room(&h).await;
        let (status, info) = call(
            &h.app,
            vti_rooms::signal_delay::INFO_V5_TYPE,
            json!({ "roomId": f.room.room_id, "presentation": f.as_owner() }),
            &f.owner,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{info}");
        assert_eq!(info["maxChunkSize"], 262_144, "{info}");
        assert!(info.get("maxRecordDocumentBytes").is_none(), "{info}");
        assert_eq!(
            info["signalDelay"], "randomised",
            "0.4's members stand: {info}"
        );
    }

    /// Records every `rooms/changed` signal; reaches every address.
    #[derive(Default)]
    struct Signals(std::sync::Mutex<Vec<(String, Value)>>);

    #[async_trait::async_trait]
    impl vti_rooms::watch::Signals for Signals {
        async fn reachable(&self, _address: &str) -> bool {
            true
        }
        async fn send_changed(&self, address: &str, payload: Value) -> Result<(), String> {
            self.0.lock().unwrap().push((address.into(), payload));
            Ok(())
        }
    }

    /// `rooms/watch/0.1` end to end: refused `addressUnreachable` by a host with no
    /// outbound transport; once it has one, armed as a listing is authorized, and one put
    /// fires one content-free signal and disarms the watch (Host items 2, 4, 6).
    #[tokio::test]
    async fn a_watch_is_signalled_once_when_a_put_moves_the_room() {
        let h = host(eager());
        let f = room(&h).await;
        let watch = |extra: Value| {
            let mut p = json!({ "roomId": f.room.room_id, "presentation": f.as_owner(),
                                "address": "did:key:z6MkWatchAddress", "sinceVersion": 0 });
            for (k, v) in extra.as_object().unwrap() {
                p[k] = v.clone();
            }
            p
        };
        let (status, out) = call(
            &h.app,
            vti_rooms::watch::WATCH_TYPE,
            watch(json!({})),
            &f.owner,
        )
        .await;
        assert_ne!(status, StatusCode::OK, "{out}");
        assert!(out.to_string().contains("addressUnreachable"), "{out}");

        let signals = Arc::new(Signals::default());
        h.state.set_signals(signals.clone());
        h.state.watches.set_signal_delay_ms(10, 20);
        let (status, out) = call(
            &h.app,
            vti_rooms::watch::WATCH_TYPE,
            watch(json!({})),
            &f.owner,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{out}");
        assert_eq!(out["armed"], true, "{out}");

        let (status, out) = put_v5(&h, &f, "n1", json!({ "body": "hello" })).await;
        assert_eq!(status, StatusCode::OK, "{out}");
        let (status, out) = put_v5(&h, &f, "n2", json!({ "body": "again" })).await;
        assert_eq!(status, StatusCode::OK, "{out}");
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        let sent = signals.0.lock().unwrap().clone();
        assert_eq!(sent.len(), 1, "one signal per arming: {sent:?}");
        assert_eq!(sent[0].1["roomId"], f.room.room_id.as_str());
        assert!(sent[0].1["latestVersion"].as_u64().unwrap() >= 1);
        assert_eq!(sent[0].1.as_object().unwrap().len(), 2, "nothing else");

        let (status, out) = call(
            &h.app,
            vti_rooms::watch::WATCH_TYPE,
            watch(json!({ "cancel": true })),
            &f.owner,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{out}");
        assert_eq!(out["armed"], false);
    }

    /// A member put/0.5 holds to its schema is refused as malformed, and nothing is stored.
    #[tokio::test]
    async fn put_0_5_refuses_a_member_in_a_shape_the_schema_refuses() {
        let h = host(eager());
        let f = room(&h).await;
        for (why, cleartext) in [
            ("kind", json!({ "body": "", "kind": "Message" })),
            (
                "inReplyTo",
                json!({ "body": "", "inReplyTo": { "version": 1 } }),
            ),
            (
                "writtenAt",
                json!({ "body": "", "writtenAt": "2026-11-05T10:00:00+01:00" }),
            ),
        ] {
            let (status, out) = put_v5(&h, &f, "m1", cleartext).await;
            assert_ne!(status, StatusCode::OK, "{why}: {out}");
            assert_eq!(out["code"], "malformedRequest", "{why}: {out}");
        }
        let listing = read(&h, &f, vti_rooms::wire::ROOMS_RECORDS_LIST_V6_TYPE, None).await;
        assert_eq!(listing["records"], json!([]), "{listing}");
    }

    /// Host item 15, on by default: a new version of an open room's message by anyone but
    /// its original author is `permissionDenied`, and nothing changes; the author's own
    /// rewrite is accepted; turned off, the other member's is too.
    #[tokio::test]
    async fn a_message_is_rewritten_only_by_its_original_author_unless_turned_off() {
        let h = host(eager());
        let f = room(&h).await;
        assert!(h.state.refuses_rewrites_by_others(), "on by default");
        let (status, out) = put_v5(&h, &f, "m1", json!({ "body": "hi", "kind": "message" })).await;
        assert_eq!(status, StatusCode::OK, "{out}");
        // The author's own edit.
        let (status, out) = put_v5(&h, &f, "m1", json!({ "body": "hi!", "kind": "message" })).await;
        assert_eq!(status, StatusCode::OK, "{out}");

        // Make the record someone else's first: the fixture has one writer, so the original
        // author is changed where the host keeps it.
        let mut stored = storage::get_record(h.state.records(), &f.room.room_id, "m1")
            .await
            .unwrap();
        stored.created_by = Some("did:key:z6MkSomeoneElse".into());
        h.state
            .records()
            .insert(
                vti_rooms::storage::record_storage_key(&f.room.room_id, "m1"),
                &stored,
            )
            .await
            .unwrap();

        let (status, out) = put_v5(&h, &f, "m1", json!({ "body": "", "kind": "message" })).await;
        assert_ne!(status, StatusCode::OK, "{out}");
        assert_eq!(out["code"], "permissionDenied", "{out}");
        let kept = read(&h, &f, GET_V3_TYPE, Some("m1")).await;
        assert_eq!(kept["cleartext"]["body"], "hi!", "nothing changed: {kept}");
        // Nor through an older put version.
        let (status, _) = call(
            &h.app,
            PUT_V4_TYPE,
            json!({ "roomId": f.room.room_id, "key": "m1", "presentation": f.as_owner(),
                    "cleartext": { "body": "" } }),
            &f.owner,
        )
        .await;
        assert_ne!(status, StatusCode::OK);

        h.state.set_refuse_rewrites_by_others(false);
        let (status, out) = put_v5(&h, &f, "m1", json!({ "body": "", "kind": "message" })).await;
        assert_eq!(status, StatusCode::OK, "{out}");
        let got = read(&h, &f, GET_V3_TYPE, Some("m1")).await;
        assert_eq!(got["createdBy"], "did:key:z6MkSomeoneElse", "{got}");
    }

    const CHUNK: usize = 16_384;

    struct Host {
        _dir: tempfile::TempDir,
        state: Arc<HostState>,
        app: Router,
    }

    fn host(limits: HostLimits) -> Host {
        let dir = tempfile::tempdir().unwrap();
        let state = open_state_with_files(
            dir.path(),
            vti_common::auth::TrustTaskVmResolver::did_key_only(),
            FilesConfig {
                limits,
                ..Default::default()
            },
        )
        .unwrap();
        state.set_room_creation(crate::creation::RoomCreation::any_creator());
        let app = router(state.clone());
        Host {
            _dir: dir,
            state,
            app,
        }
    }

    /// No grace, so a collection pass collects at once.
    fn eager() -> HostLimits {
        HostLimits {
            orphan_grace_secs: 0,
            ..Default::default()
        }
    }

    async fn call(
        app: &Router,
        type_uri: &str,
        payload: Value,
        signer: &Party,
    ) -> (StatusCode, Value) {
        let doc = vta_sdk::trust_task_sign::build_signed(
            type_uri,
            payload,
            &signer.did,
            &signer.secret_multibase,
            "did:key:zHost",
        )
        .await
        .expect("sign the request");
        let resp = app
            .clone()
            .oneshot(
                Request::post("/trust-tasks")
                    .header("content-type", "application/json")
                    .body(Body::from(doc))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let doc: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, doc["payload"].clone())
    }

    async fn room(h: &Host) -> RoomFixture {
        let f = RoomFixture::new(Visibility::Open).await;
        let (status, body) = call(
            &h.app,
            vti_rooms::wire::ROOMS_CREATE_V2_TYPE,
            json!({ "roomId": f.room.room_id, "ownerDid": f.room.owner_did, "visibility": "open" }),
            &f.owner,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        f
    }

    /// A file's ciphertext as an uploader would hold it: the bytes, its
    /// manifest and the BlobRef the host will name it by.
    struct Blob {
        bytes: Vec<u8>,
        manifest: Value,
        blob_ref: String,
    }

    fn blob(len: usize, seed: u8) -> Blob {
        let bytes: Vec<u8> = (0..len)
            .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
            .collect();
        let digests: Vec<String> = bytes
            .chunks(CHUNK)
            .map(|c| sha256_digest_multibase(&Sha256::digest(c).into()))
            .collect();
        let manifest = json!({
            "size": len,
            "chunks": { "chunkSize": CHUNK, "chunkCount": digests.len(), "chunkDigests": digests },
            "digest": sha256_digest_multibase(&Sha256::digest(&bytes).into()),
        });
        let blob_ref = blob_ref_of_manifest(&manifest).unwrap();
        Blob {
            bytes,
            manifest,
            blob_ref,
        }
    }

    fn chunk_doc(upload_id: &str, b: &Blob, index: usize) -> Value {
        let data = &b.bytes[index * CHUNK..((index + 1) * CHUNK).min(b.bytes.len())];
        json!({
            "uploadId": upload_id,
            "index": index,
            "digestMultibase": sha256_digest_multibase(&Sha256::digest(data).into()),
            "data": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(data),
        })
    }

    /// Begin a proxied upload (`rooms/blobs/upload/begin/0.2`), naming a key generated for
    /// it alone: the answer, and the key that sends its chunks, commit and abort.
    async fn begin(h: &Host, f: &RoomFixture, b: &Blob) -> (StatusCode, Value, Party) {
        let key = Party::new();
        let (status, out) = call(
            &h.app,
            UPLOAD_BEGIN_V2_TYPE,
            json!({ "roomId": f.room.room_id, "presentation": f.as_owner(), "manifest": b.manifest,
                    "uploadKey": key.did }),
            &f.owner,
        )
        .await;
        (status, out, key)
    }

    /// Begin, send every chunk, commit. Returns the BlobRef.
    async fn upload(h: &Host, f: &RoomFixture, b: &Blob) -> String {
        let (status, begun, key) = begin(h, f, b).await;
        assert_eq!(status, StatusCode::OK, "{begun}");
        let id = begun["uploadId"].as_str().unwrap().to_string();
        for i in begun["missing"].as_array().unwrap() {
            let i = i.as_u64().unwrap() as usize;
            let (status, out) =
                call(&h.app, UPLOAD_CHUNK_V2_TYPE, chunk_doc(&id, b, i), &key).await;
            assert_eq!(status, StatusCode::OK, "{out}");
        }
        let (status, out) = call(
            &h.app,
            UPLOAD_COMMIT_V2_TYPE,
            json!({ "uploadId": id }),
            &key,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{out}");
        out["blobRef"].as_str().unwrap().to_string()
    }

    async fn put_record(
        h: &Host,
        f: &RoomFixture,
        key: &str,
        blobs: &[&str],
    ) -> (StatusCode, Value) {
        call(
            &h.app,
            PUT_V3_TYPE,
            json!({
                "roomId": f.room.room_id,
                "key": key,
                "presentation": f.as_owner(),
                "cleartext": { "body": "a file" },
                "blobs": blobs,
            }),
            &f.owner,
        )
        .await
    }

    async fn deliver(h: &Host, f: &RoomFixture, list: Value) -> (StatusCode, Value) {
        call(
            &h.app,
            vti_rooms::revocation_tasks::PUT_TYPE,
            json!({ "roomId": f.room.room_id, "presentation": f.as_owner(), "list": list }),
            &f.owner,
        )
        .await
    }

    /// `rooms/revocations/put` items 4–5 and `get` item 2, over the wire: the room's list is
    /// held, answered with its head, and served back exactly as the room signed it.
    #[tokio::test]
    async fn a_room_signed_list_is_held_and_served_back_unaltered() {
        let h = host(eager());
        let f = room(&h).await;
        let list = f
            .revocation_list(1, vec![RoomFixture::withdraw_subject("did:key:z6MkGone")])
            .await;
        let (status, out) = deliver(&h, &f, list.clone()).await;
        assert_eq!(status, StatusCode::OK, "{out}");
        assert_eq!(out["head"]["sequence"], 1);
        assert_eq!(
            out["head"]["digest"],
            vti_rooms::revocation::digest_multibase(&list)
        );

        let (status, got) = call(
            &h.app,
            vti_rooms::revocation_tasks::GET_TYPE,
            json!({ "roomId": f.room.room_id, "presentation": f.as_owner() }),
            &f.owner,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{got}");
        assert_eq!(got["list"], list, "unaltered, proof included");
        assert_eq!(got["inForceAt"], out["inForceAt"]);
    }

    /// Item 2: a list signed by anyone but the room is `listInvalid`.
    #[tokio::test]
    async fn a_list_not_signed_by_the_room_is_refused_list_invalid() {
        let h = host(eager());
        let f = room(&h).await;
        let mut forged = f.revocation_list(1, vec![]).await;
        forged.as_object_mut().unwrap().remove("proof");
        let forged = vti_rooms_dtg::test_support::sign_as(&f.owner, forged).await;
        let (status, out) = deliver(&h, &f, forged).await;
        assert_ne!(status, StatusCode::OK);
        assert_eq!(out["code"], "rooms/revocations/put:listInvalid", "{out}");
    }

    /// *Enforcement* items 1–3: once the owner is withdrawn, every task they present for is
    /// refused with the standard `permissionDenied`, and an upload they began before the
    /// list — whose chunks and commit present nothing — can neither continue nor commit.
    #[tokio::test]
    async fn a_withdrawal_reaches_an_upload_already_begun_and_every_presenting_task() {
        let h = host(eager());
        let f = room(&h).await;
        let b = blob(CHUNK + 10, 3);
        let (status, begun, key) = begin(&h, &f, &b).await;
        assert_eq!(status, StatusCode::OK, "{begun}");
        let id = begun["uploadId"].as_str().unwrap().to_string();
        let (status, out) = call(&h.app, UPLOAD_CHUNK_V2_TYPE, chunk_doc(&id, &b, 0), &key).await;
        assert_eq!(status, StatusCode::OK, "{out}");

        let list = f
            .revocation_list(1, vec![RoomFixture::withdraw_subject(&f.owner.did)])
            .await;
        let (status, out) = deliver(&h, &f, list).await;
        assert_eq!(status, StatusCode::OK, "{out}");

        let (status, out) = call(&h.app, UPLOAD_CHUNK_V2_TYPE, chunk_doc(&id, &b, 1), &key).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{out}");
        assert_eq!(out["code"], "permissionDenied");
        let (status, out) = call(
            &h.app,
            UPLOAD_COMMIT_V2_TYPE,
            json!({ "uploadId": id }),
            &key,
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{out}");
        let (status, out) = call(
            &h.app,
            vti_rooms::record_tasks::INFO_V3_TYPE,
            json!({ "roomId": f.room.room_id, "presentation": f.as_owner() }),
            &f.owner,
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{out}");
        let (status, _) = put_record(&h, &f, "after", &[]).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        // The withdrawn administrator cannot deliver or read the list either.
        let (status, _) = call(
            &h.app,
            vti_rooms::revocation_tasks::GET_TYPE,
            json!({ "roomId": f.room.room_id, "presentation": f.as_owner() }),
            &f.owner,
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }

    async fn info(h: &Host, f: &RoomFixture) -> Value {
        let (status, out) = call(
            &h.app,
            vti_rooms::record_tasks::INFO_V3_TYPE,
            json!({ "roomId": f.room.room_id, "presentation": f.as_owner() }),
            &f.owner,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{out}");
        out
    }

    fn code(out: &Value) -> String {
        out["code"].as_str().unwrap_or_default().to_string()
    }

    // ─── 0.2: the single-use upload key, and direct reads ──────────────────

    fn begin_v2_doc(f: &RoomFixture, b: &Blob, upload_key_did: Option<&str>) -> Value {
        let mut p = json!({
            "roomId": f.room.room_id,
            "presentation": f.as_owner(),
            "manifest": b.manifest,
        });
        if let Some(k) = upload_key_did {
            p["uploadKey"] = json!(k);
        }
        p
    }

    fn whole_part_plan(b: &Blob) -> Value {
        json!({
            "partSize": b.bytes.len(),
            "partCount": 1,
            "partDigests": [b.manifest["digest"]],
        })
    }

    /// A proxied 0.2 upload: the member begins, naming a single-use key; only that key
    /// sends the chunks and commits. The member signing as itself is `notFound`, and the
    /// blob is the member's — the upload key
    /// is charged, recorded and reported nowhere (begin/0.2 items 14–15).
    #[tokio::test]
    async fn a_proxied_upload_is_sent_by_its_upload_key_and_charged_to_the_member() {
        let h = host(Default::default());
        let f = room(&h).await;
        let b = blob(CHUNK + 100, 1);
        let key = Party::new();
        let (status, begun) = call(
            &h.app,
            UPLOAD_BEGIN_V2_TYPE,
            begin_v2_doc(&f, &b, Some(&key.did)),
            &f.owner,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{begun}");
        assert_eq!(begun["mode"], "proxied");
        assert!(begun.get("targets").is_none());
        let id = begun["uploadId"].as_str().unwrap().to_string();

        // The owner does not send the transfer it named a key for.
        let (_, out) = call(
            &h.app,
            UPLOAD_CHUNK_V2_TYPE,
            chunk_doc(&id, &b, 0),
            &f.owner,
        )
        .await;
        assert_eq!(code(&out), "rooms/blobs/upload/chunk:notFound");

        for i in 0..2 {
            let (status, out) =
                call(&h.app, UPLOAD_CHUNK_V2_TYPE, chunk_doc(&id, &b, i), &key).await;
            assert_eq!(status, StatusCode::OK, "{out}");
        }
        let (_, out) = call(
            &h.app,
            UPLOAD_COMMIT_V2_TYPE,
            json!({ "uploadId": id }),
            &f.owner,
        )
        .await;
        assert_eq!(code(&out), "rooms/blobs/upload/commit:notFound");
        let (status, out) = call(
            &h.app,
            UPLOAD_COMMIT_V2_TYPE,
            json!({ "uploadId": id }),
            &key,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{out}");
        assert_eq!(out["blobRef"], b.blob_ref);
        // An idempotent repeat of the commit that ended it is the only thing the key
        // may still do.
        let (status, again) = call(
            &h.app,
            UPLOAD_COMMIT_V2_TYPE,
            json!({ "uploadId": id }),
            &key,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{again}");
        let (_, out) = call(&h.app, UPLOAD_CHUNK_V2_TYPE, chunk_doc(&id, &b, 0), &key).await;
        assert_eq!(code(&out), "rooms/blobs/upload/chunk:notFound");

        let entry = h
            .state
            .files
            .blob(&f.room.room_id, &b.blob_ref)
            .await
            .unwrap()
            .expect("committed");
        assert_eq!(entry.charged_to.as_deref(), Some(f.room.owner_did.as_str()));
        let member = h
            .state
            .files
            .member_usage(&f.room.room_id, &f.room.owner_did)
            .await
            .unwrap();
        assert_eq!(member.files, 1);
        let key_usage = h
            .state
            .files
            .member_usage(&f.room.room_id, &key.did)
            .await
            .unwrap();
        assert_eq!(key_usage.files + key_usage.reserved_files, 0);
        let raw = serde_json::to_string(&entry).unwrap();
        assert!(
            !raw.contains(&key.did),
            "the upload key is recorded nowhere"
        );
    }

    /// Resume rebinds the slot to the key the new begin names, so a client that lost its
    /// key can finish; the old key is refused from then on, and the reservation is not
    /// taken twice (begin/0.2 item 8). A key bound to another open upload is refused.
    #[tokio::test]
    async fn resume_rebinds_the_upload_key_and_refuses_the_old_one() {
        let h = host(Default::default());
        let f = room(&h).await;
        let b = blob(CHUNK * 2, 2);
        let (old, new) = (Party::new(), Party::new());
        let (_, first) = call(
            &h.app,
            UPLOAD_BEGIN_V2_TYPE,
            begin_v2_doc(&f, &b, Some(&old.did)),
            &f.owner,
        )
        .await;
        let id = first["uploadId"].as_str().unwrap().to_string();
        let (status, _) = call(&h.app, UPLOAD_CHUNK_V2_TYPE, chunk_doc(&id, &b, 0), &old).await;
        assert_eq!(status, StatusCode::OK);
        let reserved = info(&h, &f).await["usage"]["room"]["reservedBytes"].clone();

        // Another upload may not take a key that is bound to an open one.
        let other = blob(CHUNK, 3);
        let (_, out) = call(
            &h.app,
            UPLOAD_BEGIN_V2_TYPE,
            begin_v2_doc(&f, &other, Some(&old.did)),
            &f.owner,
        )
        .await;
        assert_eq!(code(&out), "rooms/blobs/upload/begin:uploadKeyInUse");

        let (status, resumed) = call(
            &h.app,
            UPLOAD_BEGIN_V2_TYPE,
            begin_v2_doc(&f, &b, Some(&new.did)),
            &f.owner,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{resumed}");
        assert_eq!(resumed["uploadId"], id.as_str());
        assert_eq!(resumed["missing"], json!([1]));
        assert_eq!(
            info(&h, &f).await["usage"]["room"]["reservedBytes"],
            reserved
        );

        let (_, out) = call(&h.app, UPLOAD_CHUNK_V2_TYPE, chunk_doc(&id, &b, 1), &old).await;
        assert_eq!(code(&out), "rooms/blobs/upload/chunk:notFound");
        let (status, _) = call(&h.app, UPLOAD_CHUNK_V2_TYPE, chunk_doc(&id, &b, 1), &new).await;
        assert_eq!(status, StatusCode::OK);
        let (_, out) = call(
            &h.app,
            UPLOAD_ABORT_V2_TYPE,
            json!({ "uploadId": id }),
            &old,
        )
        .await;
        assert_eq!(code(&out), "rooms/blobs/upload/abort:notFound");
        let (status, out) = call(
            &h.app,
            UPLOAD_ABORT_V2_TYPE,
            json!({ "uploadId": id }),
            &new,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{out}");
        assert_eq!(out["aborted"], true);
        assert_eq!(info(&h, &f).await["usage"]["room"]["reservedBytes"], 0);
    }

    /// Local storage issues no URLs, so a producer that offers only a part plan has no
    /// mode in common with this host; an inconsistent plan is refused as such.
    #[tokio::test]
    async fn direct_only_is_no_transfer_mode_on_storage_that_cannot_presign() {
        let h = host(Default::default());
        let f = room(&h).await;
        let b = blob(CHUNK, 4);
        let mut p = begin_v2_doc(&f, &b, None);
        p["directParts"] = whole_part_plan(&b);
        let (_, out) = call(&h.app, UPLOAD_BEGIN_V2_TYPE, p.clone(), &f.owner).await;
        assert_eq!(
            code(&out),
            "rooms/blobs/upload/begin:noTransferMode",
            "{out}"
        );
        assert_eq!(out["details"]["modes"], json!(["proxied"]));
        assert_eq!(info(&h, &f).await["usage"]["room"]["reservedBytes"], 0);

        // Offering a key as well, it is proxied.
        let key = Party::new();
        p["uploadKey"] = json!(key.did);
        let (status, begun) = call(&h.app, UPLOAD_BEGIN_V2_TYPE, p.clone(), &f.owner).await;
        assert_eq!(status, StatusCode::OK, "{begun}");
        assert_eq!(begun["mode"], "proxied");

        p["directParts"]["partCount"] = json!(2);
        p["directParts"]["partDigests"] = json!([b.manifest["digest"], b.manifest["digest"]]);
        let (_, out) = call(&h.app, UPLOAD_BEGIN_V2_TYPE, p, &f.owner).await;
        assert_eq!(code(&out), "rooms/blobs/upload/begin:invalidParts", "{out}");
    }

    /// Local storage, wrapped so it presigns reads: what a store reached through
    /// presigned requests answers [`BlobStore::read_target`] with.
    struct Presigning {
        inner: vti_common::blob_store::local::LocalDirStore,
        lifetime: std::time::Duration,
    }

    #[async_trait::async_trait]
    impl vti_common::blob_store::BlobStore for Presigning {
        fn kind(&self) -> &'static str {
            self.inner.kind()
        }
        async fn put(
            &self,
            key: &vti_common::blob_store::BlobKey,
            staged: &std::path::Path,
            size: u64,
        ) -> Result<vti_common::blob_store::BackendRef, vti_common::error::AppError> {
            self.inner.put(key, staged, size).await
        }
        async fn get_range(
            &self,
            at: &vti_common::blob_store::BackendRef,
            start: u64,
            end: u64,
        ) -> Result<Vec<u8>, vti_common::error::AppError> {
            self.inner.get_range(at, start, end).await
        }
        async fn delete(
            &self,
            at: &vti_common::blob_store::BackendRef,
        ) -> Result<vti_common::blob_store::Deletion, vti_common::error::AppError> {
            self.inner.delete(at).await
        }
        async fn health(&self) -> vti_common::blob_store::Health {
            self.inner.health().await
        }
        async fn read_target(
            &self,
            at: &vti_common::blob_store::BackendRef,
        ) -> Result<Option<vti_common::blob_store::PresignedRequest>, vti_common::error::AppError>
        {
            Ok(Some(vti_common::blob_store::PresignedRequest {
                method: "GET".into(),
                url: format!(
                    "https://bucket.example/{}?X-Amz-Signature=secret",
                    at.key.as_str()
                ),
                headers: Default::default(),
                expires_at: vti_rooms::clock::add(vti_rooms::clock::now(), self.lifetime),
            }))
        }
    }

    fn presigning_host(lifetime: std::time::Duration) -> Host {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Presigning {
            inner: vti_common::blob_store::local::LocalDirStore::new(dir.path().join("b")),
            lifetime,
        });
        let state = open_state_with_files(
            dir.path(),
            vti_common::auth::TrustTaskVmResolver::did_key_only(),
            FilesConfig {
                store: Some(store),
                ..Default::default()
            },
        )
        .unwrap();
        state.set_room_creation(crate::creation::RoomCreation::any_creator());
        let app = router(state.clone());
        Host {
            _dir: dir,
            state,
            app,
        }
    }

    async fn get_v2(h: &Host, f: &RoomFixture, blob_ref: &str, direct: bool) -> Value {
        let (status, out) = call(
            &h.app,
            BLOB_GET_V2_TYPE,
            json!({
                "roomId": f.room.room_id,
                "presentation": f.as_owner(),
                "blobRef": blob_ref,
                "direct": direct,
            }),
            &f.owner,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{out}");
        out
    }

    /// A reader who accepts a storage URL, on storage that issues one, gets a GET for
    /// the one object, expiring within five minutes; the download is counted when it is
    /// issued, at the blob's size, since its bytes never pass through the host.
    #[tokio::test]
    async fn get_v2_is_direct_where_storage_presigns_and_counts_the_download() {
        let h = presigning_host(std::time::Duration::from_secs(5 * 60));
        let f = room(&h).await;
        let b = blob(CHUNK + 7, 5);
        let blob_ref = upload(&h, &f, &b).await;

        let out = get_v2(&h, &f, &blob_ref, true).await;
        assert_eq!(out["mode"], "direct", "{out}");
        assert_eq!(out["manifest"], b.manifest);
        assert!(out.get("downloadId").is_none());
        assert_eq!(out["target"]["method"], "GET");
        assert_eq!(out["target"]["index"], 0);
        assert!(
            out["target"]["url"]
                .as_str()
                .unwrap()
                .starts_with("https://")
        );
        let expires = vti_rooms::clock::parse_rfc3339(out["expiresAt"].as_str().unwrap()).unwrap();
        assert!(
            expires
                <= vti_rooms::clock::add(
                    vti_rooms::clock::now(),
                    std::time::Duration::from_secs(301)
                )
        );
        assert_eq!(out["expiresAt"], out["target"]["expiresAt"]);

        let today = vti_rooms::clock::Day::today();
        let a = h
            .state
            .files
            .room_activity(&f.room.room_id, today, today)
            .await
            .unwrap();
        assert_eq!(a.downloads, 1);
        assert_eq!(a.egress_bytes, b.bytes.len() as u64);

        // Not asked for: proxied, with a download handle.
        let out = get_v2(&h, &f, &blob_ref, false).await;
        assert_eq!(out["mode"], "proxied");
        assert!(out["downloadId"].is_string() && out.get("target").is_none());
    }

    /// A target that would outlive five minutes is never handed out: the host answers
    /// through itself instead.
    #[tokio::test]
    async fn a_long_lived_read_target_is_never_issued() {
        let h = presigning_host(std::time::Duration::from_secs(3600));
        let f = room(&h).await;
        let b = blob(CHUNK, 6);
        let blob_ref = upload(&h, &f, &b).await;
        let out = get_v2(&h, &f, &blob_ref, true).await;
        assert_eq!(out["mode"], "proxied", "{out}");
    }

    /// Local storage issues no URLs: a 0.2 read there is proxied and its chunks come
    /// through the host as for 0.1.
    #[tokio::test]
    async fn get_v2_on_local_storage_is_proxied() {
        let h = host(Default::default());
        let f = room(&h).await;
        let b = blob(CHUNK, 7);
        let blob_ref = upload(&h, &f, &b).await;
        let out = get_v2(&h, &f, &blob_ref, true).await;
        assert_eq!(out["mode"], "proxied");
        let (status, c) = call(
            &h.app,
            DOWNLOAD_CHUNK_TYPE,
            json!({ "downloadId": out["downloadId"], "index": 0 }),
            &f.owner,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{c}");
    }

    /// The client's 0.2 path: the member begins and reads, a fresh upload key sends and
    /// commits, and the bytes come back through the host where storage cannot presign.
    #[tokio::test]
    async fn a_file_round_trips_through_the_client_at_0_2() {
        use vtc_client::VtcClient;
        use vtc_client::rooms::RoomSession;
        use vti_rooms::files::{self, FileBinding, Padding};

        let h = host(eager());
        let f = room(&h).await;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let app = h.app.clone();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        // The client believes only an answer signed by the host it was told of.
        let host_key = crate::test_signer::DidKeySigner::from_seed(0x51);
        let client = VtcClient::anonymous(&url, host_key.did());
        h.state.set_answer_signer(host_key.shared());
        let owner = f.as_owner();
        let session =
            RoomSession::new(&f.room.room_id, &owner.membership, owner.authority.clone()).unwrap();
        let (did, secret) = (f.owner.did.as_str(), f.owner.secret_multibase.as_str());
        let plaintext: Vec<u8> = (0..30_000u32).map(|i| (i % 249) as u8).collect();
        let sealed = files::seal_file(
            &[3u8; 32],
            FileBinding {
                room_id: f.room.room_id.clone(),
                file_id: files::new_file_id(),
                epoch: 1,
                segment_size: 16_384 - files::TAG_LEN,
            },
            "notes.txt",
            None,
            &plaintext,
            Padding::None,
        )
        .unwrap();

        let key = Party::new();
        let begun = client
            .begin_upload_v2::<_, Value>(&session, &sealed.blob, Some(&key.did), None, did, secret)
            .await
            .expect("begin");
        assert_eq!(begun.mode.to_string(), "proxied");
        let upload_id = begun.upload_id.to_string();
        for index in &begun.missing {
            let i = index.0 as usize;
            client
                .upload_chunk_v2(
                    &upload_id,
                    i as u64,
                    &sealed.chunks[i],
                    &key.did,
                    &key.secret_multibase,
                )
                .await
                .expect("chunk, signed by the upload key");
        }
        let committed = client
            .commit_upload_v2(&upload_id, &key.did, &key.secret_multibase)
            .await
            .expect("commit, signed by the upload key");
        let blob_ref = committed.blob_ref.to_string();
        assert!(files::same_digest(&blob_ref, &sealed.file.blob_ref));

        let got = client
            .get_blob_v2(&session, &blob_ref, true, did, secret)
            .await
            .expect("get");
        assert_eq!(got.mode.to_string(), "proxied");
        let download_id = got.download_id.expect("a handle").to_string();
        for (i, expected) in sealed.chunks.iter().enumerate() {
            let chunk = client
                .download_chunk(&download_id, i as u64, did, secret)
                .await
                .unwrap();
            assert_eq!(&chunk, expected);
        }
    }

    // ─── 0.2 direct uploads, against an S3-shaped store ────────────────────

    const PART: usize = vti_common::blob_store::MIN_MULTIPART_PART_BYTES as usize;

    fn direct_host(s3: &vti_common::blob_store::mock_s3::MockS3) -> Host {
        let dir = tempfile::tempdir().unwrap();
        let store = vti_common::blob_store::presigned::PresignedBlobs::new(
            "s3",
            s3.presigner(),
            Some("community/"),
        )
        .unwrap()
        .with_plain_http();
        let state = open_state_with_files(
            dir.path(),
            vti_common::auth::TrustTaskVmResolver::did_key_only(),
            FilesConfig {
                store: Some(Arc::new(store)),
                config_id: Some("s3".into()),
                ..Default::default()
            },
        )
        .unwrap();
        state.set_room_creation(crate::creation::RoomCreation::any_creator());
        let app = router(state.clone());
        Host {
            _dir: dir,
            state,
            app,
        }
    }

    fn part_plan(b: &Blob, part: usize) -> Value {
        let digests: Vec<String> = b
            .bytes
            .chunks(part)
            .map(|c| sha256_digest_multibase(&Sha256::digest(c).into()))
            .collect();
        json!({ "partSize": part, "partCount": digests.len(), "partDigests": digests })
    }

    async fn begin_direct(h: &Host, f: &RoomFixture, b: &Blob, part: usize) -> (StatusCode, Value) {
        call(
            &h.app,
            UPLOAD_BEGIN_V2_TYPE,
            json!({
                "roomId": f.room.room_id,
                "presentation": f.as_owner(),
                "manifest": b.manifest,
                "directParts": part_plan(b, part),
            }),
            &f.owner,
        )
        .await
    }

    /// What a member's client does with a target: exactly its method and headers.
    async fn put_target(target: &Value, bytes: &[u8]) -> reqwest::StatusCode {
        let url = target["url"]
            .as_str()
            .unwrap()
            .replacen("https://", "http://", 1);
        let mut req = reqwest::Client::new().put(url);
        for (k, v) in target["headers"].as_object().unwrap() {
            req = req.header(k, v.as_str().unwrap());
        }
        req.body(bytes.to_vec()).send().await.unwrap().status()
    }

    /// Begin → write each part to its bound target → commit (verified at storage)
    /// → a record names the blob → read it back direct. Charged to the member at
    /// commit; no byte passed through the host.
    #[tokio::test]
    async fn a_direct_upload_is_verified_at_storage_before_it_is_recorded() {
        let s3 = vti_common::blob_store::mock_s3::MockS3::start(true).await;
        let h = direct_host(&s3);
        let f = room(&h).await;
        let b = blob(PART + 300_000, 11);
        let (status, begun) = begin_direct(&h, &f, &b, PART).await;
        assert_eq!(status, StatusCode::OK, "{begun}");
        assert_eq!(begun["mode"], "direct");
        assert_eq!(begun["missing"], json!([0, 1]));
        let targets = begun["targets"].as_array().unwrap().clone();
        assert_eq!(targets.len(), 2);
        for t in &targets {
            assert_eq!(t["method"], "PUT");
            assert!(t["url"].as_str().unwrap().starts_with("https://"));
            assert!(t["headers"]["x-amz-checksum-sha256"].is_string());
            assert!(t["headers"]["Content-Length"].is_string());
            let exp = vti_rooms::clock::parse_rfc3339(t["expiresAt"].as_str().unwrap()).unwrap();
            assert!(
                exp <= vti_rooms::clock::add(
                    vti_rooms::clock::now(),
                    std::time::Duration::from_secs(301)
                )
            );
        }
        let id = begun["uploadId"].as_str().unwrap().to_string();
        // Storage refuses bytes other than the part's.
        assert_eq!(
            put_target(&targets[0], &b.bytes[1..PART + 1]).await,
            reqwest::StatusCode::BAD_REQUEST
        );
        assert!(put_target(&targets[0], &b.bytes[..PART]).await.is_success());

        // One part is missing: `incomplete`, and a re-begin answers only it.
        let (_, out) = call(
            &h.app,
            UPLOAD_COMMIT_V2_TYPE,
            json!({ "uploadId": id }),
            &f.owner,
        )
        .await;
        assert_eq!(code(&out), "rooms/blobs/upload/commit:incomplete", "{out}");
        let (_, again) = begin_direct(&h, &f, &b, PART).await;
        assert_eq!(again["uploadId"], id.as_str());
        assert_eq!(again["missing"], json!([1]));
        assert!(
            put_target(&again["targets"][0], &b.bytes[PART..])
                .await
                .is_success()
        );

        // Only the owner commits a direct upload.
        let (_, out) = call(
            &h.app,
            UPLOAD_COMMIT_V2_TYPE,
            json!({ "uploadId": id }),
            &Party::new(),
        )
        .await;
        assert_eq!(code(&out), "rooms/blobs/upload/commit:notFound");
        let (status, out) = call(
            &h.app,
            UPLOAD_COMMIT_V2_TYPE,
            json!({ "uploadId": id }),
            &f.owner,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{out}");
        assert_eq!(out["blobRef"], b.blob_ref);
        assert_eq!(s3.open_uploads(), 0);
        assert_eq!(info(&h, &f).await["usage"]["room"]["files"], 1);
        assert_eq!(info(&h, &f).await["usage"]["room"]["reservedBytes"], 0);

        let (status, out) = put_record(&h, &f, "giXFLTGBdnnQJRoIsktuIg", &[&b.blob_ref]).await;
        assert_eq!(status, StatusCode::OK, "{out}");
        let got = get_v2(&h, &f, &b.blob_ref, false).await;
        assert_eq!(got["mode"], "proxied");
        let (status, c) = call(
            &h.app,
            DOWNLOAD_CHUNK_TYPE,
            json!({ "downloadId": got["downloadId"], "index": 0 }),
            &f.owner,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{c}");
    }

    /// Storage that does not enforce the signed checksum accepts other bytes; the
    /// commit catches them at storage, deletes what is there and refuses.
    #[tokio::test]
    async fn a_tampered_direct_upload_is_refused_and_deleted() {
        let s3 = vti_common::blob_store::mock_s3::MockS3::start(false).await;
        let h = direct_host(&s3);
        let f = room(&h).await;
        let b = blob(PART + 1000, 12);
        let (_, begun) = begin_direct(&h, &f, &b, PART).await;
        let id = begun["uploadId"].as_str().unwrap().to_string();
        let mut forged = b.bytes[..PART].to_vec();
        forged[7] ^= 0xff;
        assert!(put_target(&begun["targets"][0], &forged).await.is_success());
        assert!(
            put_target(&begun["targets"][1], &b.bytes[PART..])
                .await
                .is_success()
        );
        let (_, out) = call(
            &h.app,
            UPLOAD_COMMIT_V2_TYPE,
            json!({ "uploadId": id }),
            &f.owner,
        )
        .await;
        assert_eq!(
            code(&out),
            "rooms/blobs/upload/commit:digestMismatch",
            "{out}"
        );
        assert_eq!(s3.open_uploads(), 0);
        assert!(s3.objects().is_empty());
        assert_eq!(info(&h, &f).await["usage"]["room"]["reservedBytes"], 0);
        assert!(
            h.state
                .files
                .blob(&f.room.room_id, &b.blob_ref)
                .await
                .unwrap()
                .is_none()
        );
    }

    /// Abort takes the parts storage holds, and a lapsed upload's are taken by the
    /// sweep; either way the reservation comes back.
    #[tokio::test]
    async fn abort_and_the_sweep_reclaim_a_direct_upload_at_storage() {
        let s3 = vti_common::blob_store::mock_s3::MockS3::start(true).await;
        let h = direct_host(&s3);
        let f = room(&h).await;
        let b = blob(PART + 10, 13);
        let (_, begun) = begin_direct(&h, &f, &b, PART).await;
        let id = begun["uploadId"].as_str().unwrap().to_string();
        assert!(
            put_target(&begun["targets"][0], &b.bytes[..PART])
                .await
                .is_success()
        );
        let (status, out) = call(
            &h.app,
            UPLOAD_ABORT_V2_TYPE,
            json!({ "uploadId": id }),
            &f.owner,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{out}");
        assert_eq!(out["aborted"], true);
        assert_eq!(s3.open_uploads(), 0);
        assert_eq!(info(&h, &f).await["usage"]["room"]["reservedBytes"], 0);

        let other = blob(PART + 20, 14);
        let (_, begun) = begin_direct(&h, &f, &other, PART).await;
        assert!(
            put_target(&begun["targets"][0], &other.bytes[..PART])
                .await
                .is_success()
        );
        assert_eq!(s3.open_uploads(), 1);
        h.state.files.lapse_direct_uploads().await.unwrap();
        let stats = h.state.files.sweep().await.unwrap();
        assert_eq!(stats.released, 1);
        assert_eq!(
            s3.open_uploads(),
            0,
            "the sweep aborts the multipart upload"
        );
        assert_eq!(info(&h, &f).await["usage"]["room"]["reservedBytes"], 0);
    }

    /// One part is one bound PUT; a plan whose parts storage could not take, from a
    /// producer with no upload key, is no mode at all — naming both the host has.
    #[tokio::test]
    async fn a_single_part_plan_is_one_put_and_an_unsuitable_plan_has_no_mode() {
        let s3 = vti_common::blob_store::mock_s3::MockS3::start(true).await;
        let h = direct_host(&s3);
        let f = room(&h).await;
        let b = blob(40_000, 15);
        let (_, begun) = begin_direct(&h, &f, &b, b.bytes.len()).await;
        assert_eq!(begun["mode"], "direct", "{begun}");
        assert!(
            put_target(&begun["targets"][0], &b.bytes)
                .await
                .is_success()
        );
        let (status, out) = call(
            &h.app,
            UPLOAD_COMMIT_V2_TYPE,
            json!({ "uploadId": begun["uploadId"] }),
            &f.owner,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{out}");

        let small = blob(40_000, 16);
        let (_, out) = begin_direct(&h, &f, &small, 16_384).await;
        assert_eq!(
            code(&out),
            "rooms/blobs/upload/begin:noTransferMode",
            "{out}"
        );
        assert_eq!(out["details"]["modes"], json!(["direct", "proxied"]));
    }

    /// The owner's read of who is using the room: one entry per member who has
    /// stored something, under the member at the root of their chain.
    #[tokio::test]
    async fn the_owner_sees_usage_by_member() {
        let h = host(HostLimits::default());
        let f = room(&h).await;
        let b = blob(1000, 1);
        upload(&h, &f, &b).await;
        let (status, out) = call(
            &h.app,
            USAGE_TYPE,
            json!({ "roomId": f.room.room_id, "presentation": f.as_owner() }),
            &f.owner,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{out}");
        let members = out["members"].as_array().expect("members");
        assert_eq!(members.len(), 1, "{out}");
        assert_eq!(members[0]["usage"]["files"], 1);
        assert_eq!(members[0]["usage"]["bytes"], 1000);
        assert!(members[0]["lastUploadAt"].is_string(), "{out}");
    }

    /// The whole life of a file: an interrupted upload resumed, committed,
    /// downloaded byte-identical, named by a record, retracted, and collected.
    #[tokio::test]
    async fn a_file_from_upload_to_collection() {
        let h = host(eager());
        let f = room(&h).await;
        let b = blob(3 * CHUNK + 100, 1);

        let (_, begun, key) = begin(&h, &f, &b).await;
        let id = begun["uploadId"].as_str().unwrap().to_string();
        assert_eq!(begun["missing"], json!([0, 1, 2, 3]));
        call(&h.app, UPLOAD_CHUNK_V2_TYPE, chunk_doc(&id, &b, 0), &key).await;

        // Resumed: the same slot, only what is left, and no second reservation.
        let (_, again, key) = begin(&h, &f, &b).await;
        assert_eq!(again["uploadId"], json!(id));
        assert_eq!(again["missing"], json!([1, 2, 3]));
        assert_eq!(
            info(&h, &f).await["usage"]["room"]["reservedFiles"],
            json!(1)
        );

        // An identical re-send is a success that stores nothing.
        let (status, out) = call(&h.app, UPLOAD_CHUNK_V2_TYPE, chunk_doc(&id, &b, 0), &key).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(out["stored"], json!(false));

        // Not committable until complete.
        let (_, out) = call(
            &h.app,
            UPLOAD_COMMIT_V2_TYPE,
            json!({ "uploadId": id }),
            &key,
        )
        .await;
        assert_eq!(code(&out), "rooms/blobs/upload/commit:incomplete");
        assert_eq!(out["details"]["remainingCount"], json!(3));
        for i in 1..4 {
            call(&h.app, UPLOAD_CHUNK_V2_TYPE, chunk_doc(&id, &b, i), &key).await;
        }
        let (status, out) = call(
            &h.app,
            UPLOAD_COMMIT_V2_TYPE,
            json!({ "uploadId": id }),
            &key,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{out}");
        assert_eq!(
            out["blobRef"],
            json!(b.blob_ref),
            "the host names it by the manifest's digest"
        );
        assert_eq!(out["size"], json!(b.bytes.len()));

        // A repeated commit answers the same, charging nothing twice.
        let (_, again) = call(
            &h.app,
            UPLOAD_COMMIT_V2_TYPE,
            json!({ "uploadId": id }),
            &key,
        )
        .await;
        assert_eq!(again, out);
        let usage = info(&h, &f).await["usage"].clone();
        assert_eq!(usage["room"]["files"], json!(1));
        assert_eq!(usage["room"]["bytes"], json!(b.bytes.len()));
        assert_eq!(usage["room"]["reservedBytes"], json!(0));
        assert_eq!(
            usage["member"]["usage"]["files"],
            json!(1),
            "charged to the member"
        );

        // Downloaded, byte for byte.
        let (status, got) = call(
            &h.app,
            BLOB_GET_V2_TYPE,
            json!({ "roomId": f.room.room_id, "presentation": f.as_owner(), "blobRef": b.blob_ref }),
            &f.owner,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{got}");
        assert_eq!(
            got["manifest"], b.manifest,
            "the manifest exactly as committed"
        );
        assert_eq!(blob_ref_of_manifest(&got["manifest"]).unwrap(), b.blob_ref);
        let download = got["downloadId"].as_str().unwrap();
        let mut fetched = Vec::new();
        for i in 0..4 {
            let (status, c) = call(
                &h.app,
                DOWNLOAD_CHUNK_TYPE,
                json!({ "downloadId": download, "index": i }),
                &f.owner,
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{c}");
            fetched.extend(
                base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(c["data"].as_str().unwrap())
                    .unwrap(),
            );
        }
        assert_eq!(fetched, b.bytes);
        let (_, c) = call(
            &h.app,
            DOWNLOAD_CHUNK_TYPE,
            json!({ "downloadId": download, "index": 4 }),
            &f.owner,
        )
        .await;
        assert_eq!(code(&c), "rooms/blobs/chunk:chunkOutOfRange");

        // Named by a record, then retracted: the room has the space back at once.
        let (status, out) = put_record(&h, &f, "files/term-sheet", &[&b.blob_ref]).await;
        assert_eq!(status, StatusCode::OK, "{out}");
        let (status, out) = call(
            &h.app,
            vti_rooms::wire::ROOMS_RECORDS_CURATE_TYPE,
            json!({
                "roomId": f.room.room_id,
                "key": "files/term-sheet",
                "presentation": f.as_owner(),
                "status": "retracted",
            }),
            &f.owner,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{out}");
        let usage = info(&h, &f).await["usage"].clone();
        assert_eq!(
            usage["room"]["files"],
            json!(0),
            "orphaned: no longer counted"
        );
        assert_eq!(usage["member"]["usage"]["bytes"], json!(0));

        // Collected: gone from the store, and no longer downloadable.
        let stats = h.state.files().sweep().await.unwrap();
        assert_eq!(stats.collected, 1);
        let (_, got) = call(
            &h.app,
            BLOB_GET_V2_TYPE,
            json!({ "roomId": f.room.room_id, "presentation": f.as_owner(), "blobRef": b.blob_ref }),
            &f.owner,
        )
        .await;
        assert_eq!(code(&got), "rooms/blobs/get:notFound");
        let (_, out) = put_record(&h, &f, "files/again", &[&b.blob_ref]).await;
        assert_eq!(code(&out), "rooms/records/put:blobNotFound");
    }

    /// Rewriting a record without its file releases the file; rewriting it
    /// with the file again, before collection, takes it back.
    #[tokio::test]
    async fn a_rewrite_releases_and_restores_a_file() {
        let h = host(HostLimits::default());
        let f = room(&h).await;
        let b = blob(CHUNK, 2);
        let blob_ref = upload(&h, &f, &b).await;
        put_record(&h, &f, "doc", &[&blob_ref]).await;

        // A 0.1 write names no blobs.
        let (status, out) = call(
            &h.app,
            vti_rooms::wire::ROOMS_RECORDS_PUT_V3_TYPE,
            json!({
                "roomId": f.room.room_id,
                "key": "doc",
                "presentation": f.as_owner(),
                "cleartext": { "body": "no file now" },
            }),
            &f.owner,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{out}");
        assert_eq!(info(&h, &f).await["usage"]["room"]["files"], json!(0));

        let (status, out) = put_record(&h, &f, "doc", &[&blob_ref]).await;
        assert_eq!(status, StatusCode::OK, "{out}");
        assert_eq!(info(&h, &f).await["usage"]["room"]["files"], json!(1));

        // Two records may share a blob; it is orphaned only when the last lets go.
        put_record(&h, &f, "copy", &[&blob_ref]).await;
        put_record(&h, &f, "doc", &[]).await;
        assert_eq!(info(&h, &f).await["usage"]["room"]["files"], json!(1));
    }

    /// Uploading the same file twice stores and charges it once: begin says
    /// it is already there, reserves nothing, and commit answers with it.
    #[tokio::test]
    async fn a_second_upload_of_a_committed_blob_is_not_stored_twice() {
        let h = host(HostLimits::default());
        let f = room(&h).await;
        let b = blob(CHUNK + 1, 3);
        upload(&h, &f, &b).await;
        let (status, begun, _key) = begin(&h, &f, &b).await;
        assert_eq!(status, StatusCode::OK, "{begun}");
        assert_eq!(begun["alreadyCommitted"], json!(true));
        assert_eq!(begun["missing"], json!([]));
        assert_eq!(
            info(&h, &f).await["usage"]["room"]["reservedFiles"],
            json!(0)
        );
        let again = upload(&h, &f, &b).await;
        assert_eq!(again, b.blob_ref);
        let usage = info(&h, &f).await["usage"]["room"].clone();
        assert_eq!(usage["files"], json!(1));
        assert_eq!(usage["reservedFiles"], json!(0));
    }

    #[tokio::test]
    async fn limits_refuse_at_the_narrowest_scope_with_their_numbers() {
        // Member: one file each.
        let h = host(HostLimits {
            member: ScopeLimits {
                max_files: Some(1),
                ..Default::default()
            },
            ..Default::default()
        });
        let f = room(&h).await;
        upload(&h, &f, &blob(CHUNK, 4)).await;
        let (_, out, _key) = begin(&h, &f, &blob(CHUNK, 5)).await;
        assert_eq!(code(&out), "rooms/blobs/upload/begin:limitExceeded");
        assert_eq!(
            out["details"],
            json!({ "scope": "member", "measure": "maxFiles", "limit": 1, "used": 1, "requested": 1 })
        );

        // Room: bytes.
        let h = host(HostLimits {
            room: ScopeLimits {
                max_bytes: Some(CHUNK as u64 * 2),
                ..Default::default()
            },
            ..Default::default()
        });
        let f = room(&h).await;
        let (_, out, _key) = begin(&h, &f, &blob(CHUNK * 2 + 1, 6)).await;
        assert_eq!(out["details"]["scope"], json!("room"));
        assert_eq!(out["details"]["measure"], json!("maxBytes"));

        // The host's ceiling on one file.
        let h = host(HostLimits {
            max_file_bytes: CHUNK as u64,
            ..Default::default()
        });
        let f = room(&h).await;
        let (_, out, _key) = begin(&h, &f, &blob(CHUNK + 1, 7)).await;
        assert_eq!(out["details"]["scope"], json!("host"));
        assert_eq!(out["details"]["measure"], json!("maxFileBytes"));

        // The storage's capacity.
        let h = host(HostLimits {
            storage_capacity_bytes: Some(CHUNK as u64),
            ..Default::default()
        });
        let f = room(&h).await;
        let (_, out, _key) = begin(&h, &f, &blob(CHUNK + 1, 8)).await;
        assert_eq!(out["details"]["scope"], json!("storage"));

        // Files off.
        let h = host(HostLimits {
            files_enabled: false,
            ..Default::default()
        });
        let f = room(&h).await;
        let (_, out, _key) = begin(&h, &f, &blob(CHUNK, 9)).await;
        assert_eq!(code(&out), "rooms/blobs/upload/begin:filesDisabled");
    }

    /// Two uploads racing for room under a limit only one of them fits: one is
    /// reserved, the other refused — never both.
    #[tokio::test]
    async fn concurrent_uploads_cannot_both_squeeze_under_a_limit() {
        let h = host(HostLimits {
            room: ScopeLimits {
                max_bytes: Some(CHUNK as u64 * 3),
                ..Default::default()
            },
            ..Default::default()
        });
        let f = room(&h).await;
        let (a, b) = (blob(CHUNK * 2, 10), blob(CHUNK * 2, 11));
        let ((sa, _, _), (sb, _, _)) = tokio::join!(begin(&h, &f, &a), begin(&h, &f, &b));
        let oks = [sa, sb].iter().filter(|s| **s == StatusCode::OK).count();
        assert_eq!(oks, 1, "exactly one reservation fits");
        assert_eq!(
            info(&h, &f).await["usage"]["room"]["reservedBytes"],
            json!(CHUNK * 2)
        );
    }

    /// A transfer belongs to whoever opened it: another member, with a valid
    /// chain of their own, cannot write to it, commit it, abort it, or read
    /// through somebody else's download.
    #[tokio::test]
    async fn a_transfer_answers_only_its_opener() {
        let h = host(HostLimits::default());
        let f = room(&h).await;
        let b = blob(CHUNK * 2, 12);
        let (_, begun, key) = begin(&h, &f, &b).await;
        let id = begun["uploadId"].as_str().unwrap().to_string();

        let (_, out) = call(
            &h.app,
            UPLOAD_CHUNK_V2_TYPE,
            chunk_doc(&id, &b, 0),
            &f.successor,
        )
        .await;
        assert_eq!(code(&out), "rooms/blobs/upload/chunk:notFound");
        let (_, out) = call(
            &h.app,
            UPLOAD_COMMIT_V2_TYPE,
            json!({ "uploadId": id }),
            &f.successor,
        )
        .await;
        assert_eq!(code(&out), "rooms/blobs/upload/commit:notFound");
        let (_, out) = call(
            &h.app,
            UPLOAD_ABORT_V2_TYPE,
            json!({ "uploadId": id }),
            &f.successor,
        )
        .await;
        assert_eq!(code(&out), "rooms/blobs/upload/abort:notFound");

        // The successor holds `read` only, so it cannot begin at all.
        let (_, out) = call(
            &h.app,
            UPLOAD_BEGIN_V2_TYPE,
            json!({ "roomId": f.room.room_id, "presentation": f.as_successor(), "manifest": b.manifest,
                    "uploadKey": Party::new().did }),
            &f.successor,
        )
        .await;
        assert_eq!(
            code(&out),
            "permissionDenied",
            "the standard code, not a shadow"
        );

        for i in 0..2 {
            call(&h.app, UPLOAD_CHUNK_V2_TYPE, chunk_doc(&id, &b, i), &key).await;
        }
        call(
            &h.app,
            UPLOAD_COMMIT_V2_TYPE,
            json!({ "uploadId": id }),
            &key,
        )
        .await;
        let (_, got) = call(
            &h.app,
            BLOB_GET_V2_TYPE,
            json!({ "roomId": f.room.room_id, "presentation": f.as_owner(), "blobRef": b.blob_ref }),
            &f.owner,
        )
        .await;
        let (_, out) = call(
            &h.app,
            DOWNLOAD_CHUNK_TYPE,
            json!({ "downloadId": got["downloadId"], "index": 0 }),
            &f.successor,
        )
        .await;
        assert_eq!(code(&out), "rooms/blobs/chunk:notFound");
    }

    #[tokio::test]
    async fn a_chunk_that_is_not_the_committed_one_is_refused() {
        let h = host(HostLimits::default());
        let f = room(&h).await;
        let b = blob(CHUNK * 2, 13);
        let (_, begun, key) = begin(&h, &f, &b).await;
        let id = begun["uploadId"].as_str().unwrap();
        let mut doc = chunk_doc(id, &b, 0);
        doc["data"] =
            json!(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(vec![0u8; CHUNK]));
        let (_, out) = call(&h.app, UPLOAD_CHUNK_V2_TYPE, doc, &key).await;
        assert_eq!(code(&out), "rooms/blobs/upload/chunk:chunkMismatch");
        let mut doc = chunk_doc(id, &b, 0);
        doc["index"] = json!(5);
        let (_, out) = call(&h.app, UPLOAD_CHUNK_V2_TYPE, doc, &key).await;
        assert_eq!(code(&out), "rooms/blobs/upload/chunk:chunkOutOfRange");
    }

    /// Every chunk right, the commitment wrong: discarded, reservation back.
    #[tokio::test]
    async fn a_wrong_whole_digest_discards_the_upload() {
        let h = host(HostLimits::default());
        let f = room(&h).await;
        let mut b = blob(CHUNK * 2, 14);
        b.manifest["digest"] = json!(sha256_digest_multibase(&[0u8; 32]));
        let (_, begun, key) = begin(&h, &f, &b).await;
        let id = begun["uploadId"].as_str().unwrap().to_string();
        for i in 0..2 {
            call(&h.app, UPLOAD_CHUNK_V2_TYPE, chunk_doc(&id, &b, i), &key).await;
        }
        let (_, out) = call(
            &h.app,
            UPLOAD_COMMIT_V2_TYPE,
            json!({ "uploadId": id }),
            &key,
        )
        .await;
        assert_eq!(code(&out), "rooms/blobs/upload/commit:digestMismatch");
        assert_eq!(
            info(&h, &f).await["usage"]["room"]["reservedBytes"],
            json!(0)
        );
    }

    #[tokio::test]
    async fn an_abort_gives_the_reservation_back_once() {
        let h = host(HostLimits::default());
        let f = room(&h).await;
        let b = blob(CHUNK, 15);
        let (_, begun, key) = begin(&h, &f, &b).await;
        let id = begun["uploadId"].as_str().unwrap();
        let (_, out) = call(
            &h.app,
            UPLOAD_ABORT_V2_TYPE,
            json!({ "uploadId": id }),
            &key,
        )
        .await;
        assert_eq!(out["aborted"], json!(true));
        let (_, out) = call(
            &h.app,
            UPLOAD_ABORT_V2_TYPE,
            json!({ "uploadId": id }),
            &key,
        )
        .await;
        assert_eq!(out["aborted"], json!(false));
        let (_, out) = call(
            &h.app,
            UPLOAD_COMMIT_V2_TYPE,
            json!({ "uploadId": id }),
            &key,
        )
        .await;
        assert_eq!(code(&out), "rooms/blobs/upload/commit:notFound");
        assert_eq!(
            info(&h, &f).await["usage"]["room"]["reservedFiles"],
            json!(0)
        );
    }

    /// A blob committed in one room is never another room's.
    #[tokio::test]
    async fn a_blob_from_another_room_is_not_found() {
        let h = host(HostLimits::default());
        let a = room(&h).await;
        let other = room(&h).await;
        let b = blob(CHUNK, 16);
        upload(&h, &a, &b).await;

        let (_, out) = put_record(&h, &other, "stolen", &[&b.blob_ref]).await;
        assert_eq!(code(&out), "rooms/records/put:blobNotFound");
        let (_, out) = call(
            &h.app,
            BLOB_GET_V2_TYPE,
            json!({ "roomId": other.room.room_id, "presentation": other.as_owner(), "blobRef": b.blob_ref }),
            &other.owner,
        )
        .await;
        assert_eq!(code(&out), "rooms/blobs/get:notFound");
    }

    /// Committed and never named by a record: collected after the grace window.
    #[tokio::test]
    async fn an_abandoned_commit_is_collected() {
        let h = host(eager());
        let f = room(&h).await;
        upload(&h, &f, &blob(CHUNK, 17)).await;
        assert_eq!(h.state.files().sweep().await.unwrap().collected, 1);
        assert_eq!(info(&h, &f).await["usage"]["room"]["files"], json!(0));
    }

    /// In another room, the same BlobRef is uploaded again: another room's
    /// copy is never reported.
    #[tokio::test]
    async fn another_rooms_copy_is_never_reported() {
        let h = host(HostLimits::default());
        let (a, other) = (room(&h).await, room(&h).await);
        let b = blob(CHUNK, 20);
        upload(&h, &a, &b).await;
        let (_, begun, _key) = begin(&h, &other, &b).await;
        assert!(begun.get("alreadyCommitted").is_none(), "{begun}");
        assert_eq!(begun["missing"], json!([0]));
    }

    #[tokio::test]
    async fn too_many_open_uploads_is_its_own_retryable_refusal() {
        let h = host(HostLimits::default());
        let f = room(&h).await;
        for seed in 0..3 {
            let (status, out, _key) = begin(&h, &f, &blob(CHUNK, 30 + seed)).await;
            assert_eq!(status, StatusCode::OK, "{out}");
        }
        let (_, out, _key) = begin(&h, &f, &blob(CHUNK, 40)).await;
        assert_eq!(code(&out), "rooms/blobs/upload/begin:tooManyUploads");
        assert_eq!(out["retryable"], json!(true));
        assert_eq!(out["details"]["maxOpen"], json!(3));
    }

    /// For `maxFileBytes` the refusal names where the smallest limit was set,
    /// not merely the narrowest scope that has one.
    #[tokio::test]
    async fn the_smallest_file_limit_is_the_one_named() {
        let h = host(HostLimits {
            member: ScopeLimits {
                max_file_bytes: Some(CHUNK as u64 * 4),
                ..Default::default()
            },
            room: ScopeLimits {
                max_file_bytes: Some(CHUNK as u64),
                ..Default::default()
            },
            ..Default::default()
        });
        let f = room(&h).await;
        let (_, out, _key) = begin(&h, &f, &blob(CHUNK * 5, 41)).await;
        assert_eq!(out["details"]["scope"], json!("room"));
        assert_eq!(out["details"]["limit"], json!(CHUNK));
    }

    /// Reviving an orphan charges it again and is checked against limits.
    #[tokio::test]
    async fn re_referencing_an_orphan_is_charged_and_checked() {
        let h = host(HostLimits {
            member: ScopeLimits {
                max_files: Some(1),
                ..Default::default()
            },
            ..Default::default()
        });
        let f = room(&h).await;
        let (a, b) = (blob(CHUNK, 50), blob(CHUNK, 51));
        let ra = upload(&h, &f, &a).await;
        put_record(&h, &f, "a", &[&ra]).await;
        put_record(&h, &f, "a", &[]).await; // orphaned: the member has room again
        let rb = upload(&h, &f, &b).await;
        put_record(&h, &f, "b", &[&rb]).await;

        let (_, out) = put_record(&h, &f, "a", &[&ra]).await;
        assert_eq!(code(&out), "rooms/records/put:limitExceeded", "{out}");
        assert_eq!(out["details"]["scope"], json!("member"));
        assert_eq!(
            info(&h, &f).await["usage"]["member"]["usage"]["files"],
            json!(1)
        );

        // Room made: the revival is charged.
        put_record(&h, &f, "b", &[]).await;
        let (status, out) = put_record(&h, &f, "a", &[&ra]).await;
        assert_eq!(status, StatusCode::OK, "{out}");
        assert_eq!(
            info(&h, &f).await["usage"]["member"]["usage"]["files"],
            json!(1)
        );
    }

    /// get and list 0.2 name the blobs a record keeps alive; 0.1 cannot.
    #[tokio::test]
    async fn reads_at_0_2_name_the_records_blobs() {
        let h = host(HostLimits::default());
        let f = room(&h).await;
        let b = blob(CHUNK, 60);
        let r = upload(&h, &f, &b).await;
        put_record(&h, &f, "with-file", &[&r]).await;
        put_record(&h, &f, "without", &[]).await;

        let (status, got) = call(
            &h.app,
            GET_V2_TYPE,
            json!({ "roomId": f.room.room_id, "key": "with-file", "presentation": f.as_owner() }),
            &f.owner,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{got}");
        assert_eq!(got["blobs"], json!([r]));

        let (status, listed) = call(
            &h.app,
            vti_rooms::record_tasks::LIST_V5_TYPE,
            json!({ "roomId": f.room.room_id, "presentation": f.as_owner() }),
            &f.owner,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{listed}");
        let rows = listed["records"].as_array().unwrap();
        let row = |k: &str| rows.iter().find(|r| r["key"] == json!(k)).unwrap().clone();
        assert_eq!(row("with-file")["blobs"], json!([r]));
        assert!(row("without").get("blobs").is_none());
    }

    /// A document larger than its specification bounds is refused before it
    /// is acted on.
    #[tokio::test]
    async fn an_oversized_document_is_refused_at_its_bound() {
        let h = host(HostLimits::default());
        let f = room(&h).await;
        let (_, out) = call(
            &h.app,
            UPLOAD_BEGIN_V2_TYPE,
            json!({
                "roomId": f.room.room_id,
                "presentation": f.as_owner(),
                "manifest": blob(CHUNK, 70).manifest,
                "uploadKey": Party::new().did,
                "padding": "x".repeat(400_000),
            }),
            &f.owner,
        )
        .await;
        assert_eq!(code(&out), "malformedRequest");
        assert!(out["message"].as_str().unwrap().contains("393216"), "{out}");
    }

    /// A 0.2 read never pairs one version's record with another's `blobs`:
    /// writes flip a record between two files while reads run beside them,
    /// and every read must see a title and a blob from the same write.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn reads_at_0_2_never_mix_versions_under_concurrent_writes() {
        let h = Arc::new(host(HostLimits::default()));
        let f = Arc::new(room(&h).await);
        let ra = upload(&h, &f, &blob(CHUNK, 80)).await;
        let rb = upload(&h, &f, &blob(CHUNK, 81)).await;
        let expected = |title: &str| if title == "A" { ra.clone() } else { rb.clone() };

        let writer = {
            let (h, f, ra, rb) = (h.clone(), f.clone(), ra.clone(), rb.clone());
            tokio::spawn(async move {
                for i in 0..40 {
                    let (title, b) = if i % 2 == 0 { ("A", &ra) } else { ("B", &rb) };
                    let (status, out) = call(
                        &h.app,
                        PUT_V3_TYPE,
                        json!({
                            "roomId": f.room.room_id,
                            "key": "flip",
                            "presentation": f.as_owner(),
                            "cleartext": { "title": title, "body": title },
                            "blobs": [b],
                        }),
                        &f.owner,
                    )
                    .await;
                    assert_eq!(status, StatusCode::OK, "{out}");
                }
            })
        };
        let mut reads = 0;
        while !writer.is_finished() {
            let (status, got) = call(
                &h.app,
                GET_V2_TYPE,
                json!({ "roomId": f.room.room_id, "key": "flip", "presentation": f.as_owner() }),
                &f.owner,
            )
            .await;
            if status == StatusCode::OK {
                let title = got["record"]["cleartext"]["title"]
                    .as_str()
                    .or_else(|| got["cleartext"]["title"].as_str())
                    .unwrap_or_default()
                    .to_string();
                assert_eq!(
                    got["blobs"],
                    json!([expected(&title)]),
                    "get mixed versions: {got}"
                );
                reads += 1;
            }
            let (status, listed) = call(
                &h.app,
                vti_rooms::record_tasks::LIST_V5_TYPE,
                json!({ "roomId": f.room.room_id, "prefix": "flip", "presentation": f.as_owner() }),
                &f.owner,
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{listed}");
            if let Some(row) = listed["records"].as_array().and_then(|r| r.first()) {
                let title = row["title"].as_str().unwrap_or_default().to_string();
                assert_eq!(
                    row["blobs"],
                    json!([expected(&title)]),
                    "list mixed versions: {row}"
                );
            }
        }
        writer.await.unwrap();
        assert!(reads > 0, "the reads ran beside the writes");
    }

    /// A member's whole file path through the real client, against this host served on a
    /// socket: seal a file, upload its ciphertext, write a record whose signed body names
    /// it, then read the record, verify the body, download and check every chunk, and open
    /// the file. Only the VTA is absent: the file key and the record's seal are local here,
    /// which the host cannot tell apart, since it never holds either.
    #[tokio::test]
    #[allow(deprecated)] // the client writes a sealed file with records/put/0.3
    async fn a_file_round_trips_through_the_client_with_a_signed_body() {
        use vtc_client::VtcClient;
        use vtc_client::rooms::RoomSession;
        use vtc_client::rooms::SealedContent;
        use vtc_client::rooms::body::{RecordLocation, SealedRecordBody, verify_record_body};
        use vti_rooms::files::{self, BlobManifest, FileBinding, Padding};

        let h = host(eager());
        let f = RoomFixture::new(Visibility::Attributed).await;
        let (status, body) = call(
            &h.app,
            vti_rooms::wire::ROOMS_CREATE_V2_TYPE,
            json!({ "roomId": f.room.room_id, "ownerDid": f.room.owner_did, "visibility": "attributed" }),
            &f.owner,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let app = h.app.clone();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        // The client believes only an answer signed by the host it was told of.
        let host_key = crate::test_signer::DidKeySigner::from_seed(0x51);
        let client = VtcClient::anonymous(&url, host_key.did());
        h.state.set_answer_signer(host_key.shared());
        let owner = f.as_owner();
        let session =
            RoomSession::new(&f.room.room_id, &owner.membership, owner.authority.clone()).unwrap();
        let (did, secret) = (f.owner.did.as_str(), f.owner.secret_multibase.as_str());
        let room_id = f.room.room_id.as_str();

        // Seal: three segments' worth, so the chunks are checked in order.
        let plaintext: Vec<u8> = (0..40_000u32).map(|i| (i % 251) as u8).collect();
        let key = [7u8; 32];
        let sealed = files::seal_file(
            &key,
            FileBinding {
                room_id: room_id.to_string(),
                file_id: files::new_file_id(),
                epoch: 1,
                segment_size: 16_384 - files::TAG_LEN,
            },
            "term sheet.pdf",
            Some("application/pdf"),
            &plaintext,
            Padding::None,
        )
        .unwrap();

        // Upload, proxied: the member begins, naming a key generated for this upload alone,
        // and that key sends the chunks and commits (begin/0.2 producer item 3).
        let upload_key = Party::new();
        let begun = client
            .begin_upload_v2::<_, Value>(
                &session,
                &sealed.blob,
                Some(&upload_key.did),
                None,
                did,
                secret,
            )
            .await
            .expect("begin");
        assert_eq!(
            begun.missing.len(),
            sealed.chunks.len(),
            "a new upload needs every chunk"
        );
        let upload_id = serde_json::to_value(&begun.upload_id).unwrap();
        let upload_id = upload_id.as_str().unwrap();
        for index in &begun.missing {
            let i = index.0 as usize;
            client
                .upload_chunk_v2(
                    upload_id,
                    i as u64,
                    &sealed.chunks[i],
                    &upload_key.did,
                    &upload_key.secret_multibase,
                )
                .await
                .expect("chunk");
        }
        let committed = client
            .commit_upload_v2(upload_id, &upload_key.did, &upload_key.secret_multibase)
            .await
            .expect("commit");
        let blob_ref = serde_json::to_value(&committed.blob_ref)
            .unwrap()
            .as_str()
            .unwrap()
            .to_string();
        assert!(files::same_digest(&blob_ref, &sealed.file.blob_ref));

        // Write the record: a signed body naming the file, sealed (here, only encoded: the
        // host cannot tell), naming the blob in the clear.
        let record_key = "giXFLTGBdnnQJRoIsktuIg";
        let holder = vta_sdk::trust_task_sign::HolderKey::from_did_key(did, secret).unwrap();
        let mut content = SealedRecordBody::new(
            RecordLocation {
                room_id,
                key: record_key,
                version: 1,
            },
            did,
        );
        content.title = Some("Term sheet v3".into());
        content.file = Some(sealed.file.clone());
        let signed = content.sign(&holder).await.unwrap();
        let b64 = |b: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b);
        let put = client
            .put_sealed_record_with_blobs(
                &session,
                record_key,
                SealedContent {
                    ciphertext: b64(&signed),
                    nonce: b64(&[0u8; 12]),
                    epoch: 1,
                    version: None,
                },
                std::slice::from_ref(&blob_ref),
                Some(0),
                did,
                secret,
            )
            .await
            .expect("put");
        assert_eq!(
            put.version.get(),
            1,
            "the first record in a room takes version 1"
        );

        // Read it back and verify the body against where it was read.
        let record = client
            .get_record_v2(&session, record_key, did, secret)
            .await
            .expect("get");
        let names: Vec<String> = record
            .blobs
            .iter()
            .flatten()
            .map(|b| {
                serde_json::to_value(b)
                    .unwrap()
                    .as_str()
                    .unwrap()
                    .to_string()
            })
            .collect();
        assert_eq!(names, vec![blob_ref.clone()], "the record names its blob");
        let opened = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(&record.sealed.as_ref().unwrap().ciphertext)
            .unwrap();
        let verified = verify_record_body(
            &opened,
            RecordLocation {
                room_id,
                key: record_key,
                version: record.version.get(),
            },
            record.author.as_deref(),
            &vta_sdk::trust_task_proof::TrustTaskVmResolver::did_key_only(),
        )
        .await
        .expect("the body verifies where it was read, for the author the host recorded");
        let file = verified.body().file.clone().unwrap();

        // Download, check, open.
        let started = client
            .get_blob_v2(&session, &file.blob_ref, false, did, secret)
            .await
            .expect("get blob");
        let blob: BlobManifest =
            serde_json::from_value(serde_json::to_value(&started.manifest).unwrap()).unwrap();
        file.check_blob(&blob)
            .expect("the host's manifest is the author's blob");
        let download_id = serde_json::to_value(&started.download_id).unwrap();
        let mut chunks = Vec::new();
        for (i, expected) in blob.chunks.chunk_digests.iter().enumerate() {
            let chunk = client
                .download_chunk(download_id.as_str().unwrap(), i as u64, did, secret)
                .await
                .expect("chunk");
            assert!(files::same_digest(
                &files::digest_multibase(&chunk),
                expected
            ));
            chunks.push(chunk);
        }
        let back = files::open_file(&key, room_id, &file, &blob, &chunks).expect("opens");
        assert_eq!(back, plaintext);

        // The room's info says what tier this is, which is how a client decides to seal.
        let info = client.room_info(&session, did, secret).await.expect("info");
        assert_eq!(serde_json::to_value(info.visibility).unwrap(), "attributed");
    }

    // ─── rooms/records/put/0.3 (trust-tasks-tf #865) ─────────────────────

    /// 0.3 consumer item 11: an open room's provenance and expiry are stored and served back
    /// exactly as received — the `validUntil` spelling included — and the host does not act
    /// on an expiry that has passed.
    #[tokio::test]
    async fn put_0_3_provenance_round_trips_as_received_and_expiry_is_not_acted_on() {
        let h = host(eager());
        let f = room(&h).await;
        let cleartext = json!({
            "title": "Customer is price-sensitive",
            "body": "Pushed back twice on list price.",
            "basis": "inferred",
            "confidence": 0.6,
            "evidence": [{ "kind": "record", "key": "meetings/2026-10-08", "version": 3 }],
            "validFor": {
                "purposes": ["https://w3id.org/dpv#ServicePersonalisation"],
                "note": "renewal negotiation only"
            },
            // Already past, and in a spelling a typed round trip would rewrite.
            "validUntil": "2020-01-01T00:00:00+00:00"
        });
        let (status, out) = call(
            &h.app,
            PUT_V3_TYPE,
            json!({ "roomId": f.room.room_id, "key": "note", "presentation": f.as_owner(),
                    "cleartext": cleartext }),
            &f.owner,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{out}");
        assert_eq!(out["key"], "note");

        let (status, got) = call(
            &h.app,
            vti_rooms::wire::ROOMS_RECORDS_GET_V2_TYPE,
            json!({ "roomId": f.room.room_id, "key": "note", "presentation": f.as_owner() }),
            &f.owner,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{got}");
        let served = if got["cleartext"].is_null() {
            got["record"]["cleartext"].clone()
        } else {
            got["cleartext"].clone()
        };
        assert_eq!(served, cleartext, "served exactly as received: {got}");
    }

    /// `rooms/records/put` 0.1 and 0.2, `rooms/records/list/0.1`, `rooms/info/0.1` and
    /// `rooms/epoch/chain/0.1` are superseded and no longer served: each is refused as a
    /// type this host does not implement.
    #[tokio::test]
    async fn the_superseded_versions_are_not_served() {
        let h = host(eager());
        let f = room(&h).await;
        for uri in [
            "https://trusttasks.org/spec/rooms/records/put/0.1",
            "https://trusttasks.org/spec/rooms/records/put/0.2",
            "https://trusttasks.org/spec/rooms/records/list/0.1",
            "https://trusttasks.org/spec/rooms/info/0.1",
            "https://trusttasks.org/spec/rooms/epoch/chain/0.1",
        ] {
            let (status, out) = call(
                &h.app,
                uri,
                json!({ "roomId": f.room.room_id, "key": "note", "presentation": f.as_owner(),
                        "cleartext": { "body": "x" } }),
                &f.owner,
            )
            .await;
            assert_ne!(status, StatusCode::OK, "{uri}: {out}");
            // A version of a task this host serves at others: `unsupportedVersion`, naming the
            // versions it does serve, as the VTC answers.
            assert!(
                out.to_string().contains("unsupportedVersion"),
                "{uri}: {out}"
            );
        }
    }

    /// A provenance member the specification refuses is refused at 0.3.
    #[tokio::test]
    async fn put_0_3_refuses_provenance_the_schema_refuses() {
        let h = host(eager());
        let f = room(&h).await;
        for bad in [
            json!({ "body": "x", "basis": "rumoured" }),
            json!({ "body": "x", "confidence": 2 }),
            json!({ "body": "x", "evidence": [] }),
            json!({ "body": "x", "validUntil": "soon" }),
        ] {
            let (status, out) = call(
                &h.app,
                PUT_V3_TYPE,
                json!({ "roomId": f.room.room_id, "key": "k", "presentation": f.as_owner(),
                        "cleartext": bad }),
                &f.owner,
            )
            .await;
            assert_ne!(status, StatusCode::OK, "{bad}: {out}");
        }
    }

    // ─── rooms/records/put/0.4 (trust-tasks-tf #987) ─────────────────────

    /// An open room's file manifest, describing `blob_ref`, with the random key 0.4 carries.
    fn open_file(blob_ref: &str) -> Value {
        json!({
            "fileId": "q0Kf7m3xV2s9Yh1cT8bN4wL6pR5dE2uJ7aZ0iO3gH1k",
            "name": "brochure-2026.pdf",
            "mediaType": "application/pdf",
            "size": 3000,
            "digest": "zQmeX7fPr6A8m5jF9XKfXgGv3cP4qTn2Cb6XnPLtE9hVjqD",
            "epoch": 1,
            "segmentSize": 65520,
            "blobRef": blob_ref,
            "fileKey": "Xv4Qn8pL2mW7rT1yU9sK3dF6gH0jB5cZ8aE2iO4uY7w",
        })
    }

    async fn put_v4(
        h: &Host,
        f: &RoomFixture,
        cleartext: Value,
        blobs: &[&str],
    ) -> (StatusCode, Value) {
        call(
            &h.app,
            PUT_V4_TYPE,
            json!({ "roomId": f.room.room_id, "key": "brochure", "presentation": f.as_owner(),
                    "cleartext": cleartext, "blobs": blobs }),
            &f.owner,
        )
        .await
    }

    /// Host item 13: an open room's file is stored and served back exactly as received, and
    /// the record names its blob.
    #[tokio::test]
    async fn put_0_4_stores_an_open_rooms_file_as_received() {
        let h = host(eager());
        let f = room(&h).await;
        let blob_ref = upload(&h, &f, &blob(3000, 7)).await;
        let cleartext =
            json!({ "title": "2026 brochure", "body": "", "file": open_file(&blob_ref) });

        let (status, out) = put_v4(&h, &f, cleartext.clone(), &[&blob_ref]).await;
        assert_eq!(status, StatusCode::OK, "{out}");

        let (status, got) = call(
            &h.app,
            vti_rooms::wire::ROOMS_RECORDS_GET_V2_TYPE,
            json!({ "roomId": f.room.room_id, "key": "brochure", "presentation": f.as_owner() }),
            &f.owner,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{got}");
        let served = if got["cleartext"].is_null() {
            got["record"]["cleartext"].clone()
        } else {
            got["cleartext"].clone()
        };
        assert_eq!(served, cleartext, "served exactly as received: {got}");
        assert_eq!(got["blobs"], json!([blob_ref]), "{got}");
    }

    /// Host item 12: on an open room, a `blobs` that is not exactly the described file's
    /// blob, or a file with no `fileKey`, is `malformedRequest` — before `blobNotFound`, so a
    /// blob that was never committed is refused for the mismatch, not its absence.
    #[tokio::test]
    async fn put_0_4_refuses_an_open_record_whose_blobs_are_not_its_file() {
        let h = host(eager());
        let f = room(&h).await;
        let blob_ref = upload(&h, &f, &blob(3000, 7)).await;
        let other = upload(&h, &f, &blob(2000, 9)).await;
        let never_committed = "zQmbWqxBEKC3P8tqsKc98xmWNzrzDtRLMiMPL8wBuTGsMnR";
        let mut keyless = open_file(&blob_ref);
        keyless.as_object_mut().unwrap().remove("fileKey");

        for (why, cleartext, blobs) in [
            (
                "a blob with no file",
                json!({ "body": "x" }),
                vec![blob_ref.as_str()],
            ),
            (
                "a file with no blob",
                json!({ "body": "", "file": open_file(&blob_ref) }),
                vec![],
            ),
            (
                "another blob",
                json!({ "body": "", "file": open_file(&blob_ref) }),
                vec![other.as_str()],
            ),
            (
                "an extra blob",
                json!({ "body": "", "file": open_file(&blob_ref) }),
                vec![blob_ref.as_str(), other.as_str()],
            ),
            (
                "no fileKey",
                json!({ "body": "", "file": keyless }),
                vec![blob_ref.as_str()],
            ),
            (
                "an uncommitted blob it does not describe",
                json!({ "body": "", "file": open_file(&blob_ref) }),
                vec![never_committed],
            ),
        ] {
            let (status, out) = put_v4(&h, &f, cleartext, &blobs).await;
            assert_ne!(status, StatusCode::OK, "{why}: {out}");
            assert!(out.to_string().contains("malformedRequest"), "{why}: {out}");
        }

        // Nothing changed: no record was written.
        let (status, got) = call(
            &h.app,
            vti_rooms::wire::ROOMS_RECORDS_GET_V2_TYPE,
            json!({ "roomId": f.room.room_id, "key": "brochure", "presentation": f.as_owner() }),
            &f.owner,
        )
        .await;
        assert_ne!(status, StatusCode::OK, "{got}");
    }

    /// A 0.4 `fileKey` that is not 32 bytes of base64url is refused by the schema.
    #[tokio::test]
    async fn put_0_4_refuses_a_file_key_the_schema_refuses() {
        let h = host(eager());
        let f = room(&h).await;
        let blob_ref = upload(&h, &f, &blob(3000, 7)).await;
        let mut file = open_file(&blob_ref);
        file["fileKey"] = json!("too-short");
        let (status, out) = put_v4(&h, &f, json!({ "body": "", "file": file }), &[&blob_ref]).await;
        assert_ne!(status, StatusCode::OK, "{out}");
    }

    /// Item 12 is the open tier's: 0.3 on an open room keeps its rules, so a writer that
    /// predates 0.4 is not refused for what 0.3 never asked of it.
    #[tokio::test]
    async fn put_0_3_on_an_open_room_is_unchanged_by_0_4() {
        let h = host(eager());
        let f = room(&h).await;
        let blob_ref = upload(&h, &f, &blob(3000, 7)).await;
        let (status, out) = put_record(&h, &f, "k", &[&blob_ref]).await;
        assert_eq!(status, StatusCode::OK, "{out}");
    }

    // ─── record retention and prune (trust-tasks-tf #868) ─────────────────

    const DAY: u64 = 24 * 60 * 60;

    /// A room created with `rooms/create/0.2` and the retention it states, echoed back.
    async fn retained_room(h: &Host, retention: Value) -> RoomFixture {
        let f = RoomFixture::new(Visibility::Open).await;
        let (status, body) = call(
            &h.app,
            vti_rooms::record_tasks::CREATE_V2_TYPE,
            json!({ "roomId": f.room.room_id, "ownerDid": f.room.owner_did,
                    "visibility": "open", "recordRetention": retention }),
            &f.owner,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["recordRetention"], retention, "echoed as recorded");
        f
    }

    /// Write a record straight to storage as of `age_days` ago, and curate it then too.
    async fn aged(
        h: &Host,
        f: &RoomFixture,
        key: &str,
        age_days: u64,
        curation: Option<(&str, bool)>,
    ) {
        let at = now() - age_days * DAY;
        let record = vti_rooms::Record {
            key: key.into(),
            version: 0,
            epoch: None,
            status: vti_rooms::RecordStatus::Active,
            pinned: false,
            sealed: None,
            nonce: None,
            sealed_version: None,
            cleartext: Some(json!({ "body": key })),
            author: Some(f.owner.did.clone()),
            updated_at: 0,
            created_at: None,
            created_by: None,
            body_stored_at: None,
        };
        storage::put_record(
            &h.state.rooms,
            &h.state.records,
            &f.room.room_id,
            record,
            None,
            at,
        )
        .await
        .unwrap();
        if let Some((status, pinned)) = curation {
            storage::curate_record(
                &h.state.rooms,
                &h.state.records,
                &f.room.room_id,
                key,
                storage::Curation {
                    status: serde_json::from_value(json!(status)).ok(),
                    pinned: Some(pinned),
                    expected_version: None,
                },
                at,
            )
            .await
            .unwrap();
        }
    }

    fn prune_req(f: &RoomFixture, kinds: &[&str], dry_run: bool) -> Value {
        let mut p = json!({ "roomId": f.room.room_id, "presentation": f.as_owner(),
                            "kinds": kinds, "reason": "quarterly run of the agreed retention" });
        if dry_run {
            p["dryRun"] = json!(true);
        }
        p
    }

    async fn listing(h: &Host, f: &RoomFixture, uri: &str) -> Value {
        let (status, out) = call(
            &h.app,
            uri,
            json!({ "roomId": f.room.room_id, "presentation": f.as_owner() }),
            &f.owner,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{out}");
        out
    }

    fn keys(listing: &Value) -> Vec<String> {
        let mut k: Vec<String> = listing["records"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["key"].as_str().unwrap().to_string())
            .collect();
        k.sort();
        k
    }

    /// `rooms/records/prune/0.2` items 3–6: a dry run changes nothing; a prune removes exactly
    /// what the retention makes eligible — an old tombstone and an old unpinned record — and
    /// keeps a young tombstone, an old pinned record and a fresh one; it takes the next
    /// version as its mark, which list 0.3, `headVersion` and info 0.2 all report, and which
    /// list 0.2 leaves out. Audited as `room.records.prune`.
    #[tokio::test]
    async fn a_prune_removes_only_what_the_retention_makes_eligible() {
        let h = host(eager());
        let f = retained_room(&h, json!({ "tombstoneDays": 30, "recordDays": 365 })).await;
        aged(&h, &f, "old-tomb", 40, Some(("retracted", false))).await;
        aged(&h, &f, "young-tomb", 10, Some(("retracted", false))).await;
        aged(&h, &f, "old-active", 400, None).await;
        aged(&h, &f, "old-pinned", 400, Some(("active", true))).await;
        aged(&h, &f, "fresh", 0, None).await;

        let (status, dry) = call(
            &h.app,
            PRUNE,
            prune_req(&f, &["retracted", "aged"], true),
            &f.owner,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{dry}");
        assert_eq!(dry["removed"], 2, "{dry}");
        assert_eq!(dry["dryRun"], true);
        assert!(dry.get("prune").is_none(), "a dry run leaves no mark");
        assert_eq!(
            keys(&listing(&h, &f, LIST_V3).await).len(),
            5,
            "nothing removed"
        );

        let before = storage::get_room(&h.state.rooms, &f.room.room_id)
            .await
            .unwrap();
        let (status, done) = call(
            &h.app,
            PRUNE,
            prune_req(&f, &["retracted", "aged"], false),
            &f.owner,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{done}");
        assert_eq!(done["removed"], 2);
        assert_eq!(
            done["recordRetention"],
            json!({ "tombstoneDays": 30, "recordDays": 365 })
        );
        assert_eq!(
            done["prune"]["version"], before.next_version,
            "the next version"
        );
        assert_eq!(done["prune"]["removed"], 2);
        assert!(done.get("dryRun").is_none());

        let v3 = listing(&h, &f, LIST_V3).await;
        assert_eq!(keys(&v3), ["fresh", "old-pinned", "young-tomb"]);
        assert_eq!(
            v3["lastPrune"], done["prune"],
            "every page carries the mark"
        );
        assert_eq!(
            v3["headVersion"], done["prune"]["version"],
            "the prune moves the head"
        );
        let info = listing(&h, &f, INFO_V2).await;
        assert_eq!(
            info["recordRetention"],
            json!({ "tombstoneDays": 30, "recordDays": 365 })
        );
        assert_eq!(info["lastPrune"], done["prune"]);

        // A second prune finds nothing eligible: a success, no version, no new mark.
        let (status, again) = call(
            &h.app,
            PRUNE,
            prune_req(&f, &["retracted", "aged"], false),
            &f.owner,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{again}");
        assert_eq!(again["removed"], 0);
        assert!(again.get("prune").is_none());
        let audited = crate::tests_audited();
        assert!(audited.contains(&"room.records.prune"), "{audited:?}");
    }

    /// VTI-B022: a curation's trail line carries what it changed — the standing and pin
    /// it left, the version it assigned and the member's reason, bounded.
    #[tokio::test]
    async fn a_curation_is_audited_with_its_result() {
        let h = host(eager());
        let f = room(&h).await;
        aged(&h, &f, "note", 0, None).await;
        let long_reason = "x".repeat(500);
        let (status, out) = call(
            &h.app,
            vti_rooms::wire::ROOMS_RECORDS_CURATE_TYPE,
            json!({ "roomId": f.room.room_id, "key": "note", "presentation": f.as_owner(),
                    "status": "deprecated", "pinned": true, "reason": long_reason }),
            &f.owner,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{out}");
        let curated = crate::tests_curated();
        let detail = curated.last().expect("the curation was audited");
        assert_eq!(detail["status"], "deprecated");
        assert_eq!(detail["pinned"], true);
        assert_eq!(detail["version"], out["version"]);
        let reason = detail["reason"].as_str().unwrap();
        assert!(reason.chars().count() <= 257, "the reason is bounded");
    }

    /// Item 3: a request none of whose kinds the retention states a rule for is
    /// `noRetention` — with the retention in `details` — never `removed: 0`.
    #[tokio::test]
    async fn no_rule_for_the_kinds_asked_is_no_retention() {
        let h = host(eager());
        let f = room(&h).await;
        aged(&h, &f, "ancient", 9_000, Some(("retracted", false))).await;
        let (_, out) = call(
            &h.app,
            PRUNE,
            prune_req(&f, &["retracted", "aged"], false),
            &f.owner,
        )
        .await;
        assert_eq!(out["code"], "rooms/records/prune:noRetention", "{out}");

        let f = retained_room(&h, json!({ "tombstoneDays": 30 })).await;
        let (_, out) = call(&h.app, PRUNE, prune_req(&f, &["aged"], false), &f.owner).await;
        assert_eq!(out["code"], "rooms/records/prune:noRetention", "{out}");
        assert_eq!(
            out["details"]["recordRetention"],
            json!({ "tombstoneDays": 30 })
        );
    }

    /// `admin` only: a `read` chain is the standard `permissionDenied`, for the prune and
    /// for the retention it is decided under.
    #[tokio::test]
    async fn prune_and_retention_set_need_admin() {
        let h = host(eager());
        let f = retained_room(&h, json!({ "tombstoneDays": 30 })).await;
        let mut req = prune_req(&f, &["retracted"], false);
        req["presentation"] = serde_json::to_value(f.as_successor()).unwrap();
        let (status, out) = call(&h.app, PRUNE, req, &f.successor).await;
        assert_ne!(status, StatusCode::OK, "{out}");
        let (status, out) = call(
            &h.app,
            RETENTION_SET,
            json!({ "roomId": f.room.room_id, "presentation": f.as_successor(),
                    "recordRetention": { "tombstoneDays": 1 }, "reason": "shorter" }),
            &f.successor,
        )
        .await;
        assert_ne!(status, StatusCode::OK, "{out}");
    }

    /// `rooms/records/retention/set/0.1`: replaced whole, the previous one returned, a stale
    /// `expectedRetention` refused `retentionConflict` with the one in force, `{}` clears —
    /// and nothing is removed by the change itself.
    #[tokio::test]
    async fn retention_set_replaces_whole_checks_its_precondition_and_removes_nothing() {
        let h = host(eager());
        let f = room(&h).await;
        aged(&h, &f, "old", 400, None).await;
        let set = |retention: Value, expected: Option<Value>| {
            let mut p = json!({ "roomId": f.room.room_id, "presentation": f.as_owner(),
                                "recordRetention": retention, "reason": "the agreed policy" });
            if let Some(e) = expected {
                p["expectedRetention"] = e;
            }
            p
        };
        let (status, out) = call(
            &h.app,
            RETENTION_SET,
            set(
                json!({ "recordDays": 365, "tombstoneDays": 30 }),
                Some(json!({})),
            ),
            &f.owner,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{out}");
        assert_eq!(out["previous"], json!({}));
        assert_eq!(
            out["recordRetention"],
            json!({ "tombstoneDays": 30, "recordDays": 365 })
        );
        assert_eq!(
            keys(&listing(&h, &f, LIST_V3).await),
            ["old"],
            "a change removes nothing"
        );

        let (_, out) = call(
            &h.app,
            RETENTION_SET,
            set(json!({ "recordDays": 30 }), Some(json!({}))),
            &f.owner,
        )
        .await;
        assert_eq!(
            out["code"], "rooms/records/retention/set:retentionConflict",
            "{out}"
        );
        assert_eq!(
            out["details"]["recordRetention"],
            json!({ "tombstoneDays": 30, "recordDays": 365 })
        );

        // Whole: `tombstoneDays` left out is no longer stated.
        let (status, out) = call(
            &h.app,
            RETENTION_SET,
            set(json!({ "recordDays": 30 }), None),
            &f.owner,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{out}");
        assert_eq!(
            listing(&h, &f, INFO_V2).await["recordRetention"],
            json!({ "recordDays": 30 })
        );
        let (status, _) = call(&h.app, RETENTION_SET, set(json!({}), None), &f.owner).await;
        assert_eq!(status, StatusCode::OK);
        assert!(
            listing(&h, &f, INFO_V2)
                .await
                .get("recordRetention")
                .is_none(),
            "cleared"
        );
    }

    /// A pruned record's blob is released, exactly as a retraction releases it.
    #[tokio::test]
    async fn a_prune_releases_the_files_only_pruned_records_named() {
        let h = host(eager());
        let f = retained_room(&h, json!({ "recordDays": 1 })).await;
        let b = blob(CHUNK + 10, 9);
        let blob_ref = upload(&h, &f, &b).await;
        let (status, out) = call(
            &h.app,
            PUT_V3_TYPE,
            json!({ "roomId": f.room.room_id, "key": "with-file", "presentation": f.as_owner(),
                    "cleartext": { "body": "x" }, "blobs": [blob_ref] }),
            &f.owner,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{out}");
        // Age it past the rule by rewriting its stored time.
        let mut r = storage::get_record(&h.state.records, &f.room.room_id, "with-file")
            .await
            .unwrap();
        r.updated_at = now() - 3 * DAY;
        h.state
            .records
            .insert(
                storage::record_storage_key(&f.room.room_id, "with-file"),
                &r,
            )
            .await
            .unwrap();
        let (status, done) = call(&h.app, PRUNE, prune_req(&f, &["aged"], false), &f.owner).await;
        assert_eq!(status, StatusCode::OK, "{done}");
        assert_eq!(done["removed"], 1);
        assert_eq!(done["blobsReleased"], 1, "{done}");
    }

    /// `rooms/create/0.3` records the signal delay as given and always echoes it; 0.2 still
    /// creates, recording `randomised`; `rooms/info/0.4` serves it, and 0.3 still answers
    /// without it (trust-tasks-tf #1084).
    #[tokio::test]
    async fn create_v3_records_the_signal_delay_and_info_v4_serves_it() {
        let h = host(eager());
        let f = RoomFixture::new(Visibility::Open).await;
        let (status, body) = call(
            &h.app,
            CREATE_V3,
            json!({ "roomId": f.room.room_id, "ownerDid": f.room.owner_did,
                    "visibility": "open", "signalDelay": "none",
                    "recordRetention": { "tombstoneDays": 7 } }),
            &f.owner,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["signalDelay"], "none");
        assert_eq!(body["recordRetention"], json!({ "tombstoneDays": 7 }));
        assert_eq!(listing(&h, &f, INFO_V4).await["signalDelay"], "none");
        assert!(listing(&h, &f, INFO_V2).await.get("signalDelay").is_none());

        // Absent at 0.3 is `randomised`, echoed all the same.
        let g = RoomFixture::new(Visibility::Open).await;
        let (status, body) = call(
            &h.app,
            CREATE_V3,
            json!({ "roomId": g.room.room_id, "ownerDid": g.room.owner_did, "visibility": "open" }),
            &g.owner,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["signalDelay"], "randomised");

        // 0.2 still creates, and its room is `randomised`.
        let r = room(&h).await;
        assert_eq!(listing(&h, &r, INFO_V4).await["signalDelay"], "randomised");
    }

    /// `rooms/signal-delay/set/0.1`: `admin` only (item 1), answered with the setting and the
    /// one it replaced (item 4), a repeat harmless, and audited (item 5).
    #[tokio::test]
    async fn signal_delay_set_needs_admin_is_idempotent_and_audited() {
        let h = host(eager());
        let f = room(&h).await;
        let set = |presentation: Value, delay: &str| {
            json!({ "roomId": f.room.room_id, "presentation": presentation,
                    "signalDelay": delay, "reason": "the team's live conversation" })
        };
        let (status, out) = call(
            &h.app,
            SIGNAL_DELAY_SET,
            set(serde_json::to_value(f.as_successor()).unwrap(), "none"),
            &f.successor,
        )
        .await;
        assert_ne!(status, StatusCode::OK, "{out}");
        assert_eq!(listing(&h, &f, INFO_V4).await["signalDelay"], "randomised");

        let owner = serde_json::to_value(f.as_owner()).unwrap();
        let (status, out) = call(
            &h.app,
            SIGNAL_DELAY_SET,
            set(owner.clone(), "none"),
            &f.owner,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{out}");
        assert_eq!(
            out,
            json!({ "roomId": f.room.room_id, "signalDelay": "none", "previous": "randomised" })
        );
        assert!(
            crate::tests_audited().contains(&"room.signal-delay.set"),
            "{:?}",
            crate::tests_audited()
        );
        // A repeat changes nothing and says so.
        let (status, out) = call(
            &h.app,
            SIGNAL_DELAY_SET,
            set(owner.clone(), "none"),
            &f.owner,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{out}");
        assert_eq!(out["previous"], "none");
        assert_eq!(listing(&h, &f, INFO_V4).await["signalDelay"], "none");
        // And it turns back on.
        let (_, out) = call(&h.app, SIGNAL_DELAY_SET, set(owner, "randomised"), &f.owner).await;
        assert_eq!(out["previous"], "none");
        assert_eq!(listing(&h, &f, INFO_V4).await["signalDelay"], "randomised");
    }

    // ─── a lost race: `versionConflict` ───────────────────────────────────

    const PUT_CONFLICT: &str = "rooms/records/put:versionConflict";
    const CURATE_CONFLICT: &str = "rooms/records/curate:versionConflict";

    /// A put of `cleartext` at `key` stating `expected`, in the version `uri` names.
    async fn put_expecting(
        h: &Host,
        f: &RoomFixture,
        uri: &str,
        cleartext: Value,
        expected: u64,
    ) -> (StatusCode, Value) {
        call(
            &h.app,
            uri,
            json!({ "roomId": f.room.room_id, "key": "k", "presentation": f.as_owner(),
                    "cleartext": cleartext, "expectedVersion": expected }),
            &f.owner,
        )
        .await
    }

    /// The owner's chain with a leaf for the agent conferring `actions`, stating `purposes`
    /// where given.
    async fn agent_with(
        f: &RoomFixture,
        actions: &[&str],
        purposes: Option<dtg_credentials::purposes::PurposeScope>,
    ) -> vti_rooms::wire::AuthorityPresentation {
        let owner_vac: dtg_credentials::DTGCredential =
            serde_json::from_str(&f.owner_chain[0]).unwrap();
        let at = vti_rooms::clock::now();
        let mut leaf = owner_vac
            .attenuate(
                dtg_credentials::IssuerScope::Directed,
                f.agent.did.clone(),
                actions.iter().map(|a| a.to_string()).collect(),
                at - std::time::Duration::from_mins(1),
                at + std::time::Duration::from_hours(1),
                None,
            )
            .unwrap()
            .with_id("urn:uuid:vac-agent-writer");
        if let Some(p) = purposes {
            leaf = leaf.with_purposes_under(&owner_vac, p).unwrap();
        }
        leaf.sign(&f.owner.secret, None).await.unwrap();
        let mut presentation = f.as_owner();
        presentation
            .authority
            .insert(0, serde_json::to_string(&leaf).unwrap());
        presentation
    }

    /// `rooms/records/put` consumer item 6: a stale `expectedVersion` is `versionConflict`
    /// with the current version and record, whichever put version carried the write, and
    /// nothing is written. `details.reason` stays `conflict`, which is what a client that
    /// predates the code recognises a lost race by.
    #[tokio::test]
    async fn a_stale_put_is_a_version_conflict_carrying_the_current_record() {
        for uri in [PUT_V3_TYPE, PUT_V4_TYPE, PUT_V5_TYPE] {
            let h = host(eager());
            let f = room(&h).await;
            let (status, first) = put_expecting(&h, &f, uri, json!({ "body": "one" }), 0).await;
            assert_eq!(status, StatusCode::OK, "{uri}: {first}");
            let v1 = first["version"].as_u64().unwrap();
            let (status, second) = put_expecting(&h, &f, uri, json!({ "body": "two" }), v1).await;
            assert_eq!(status, StatusCode::OK, "{uri}: {second}");

            let (status, out) = put_expecting(&h, &f, uri, json!({ "body": "late" }), v1).await;
            assert_ne!(status, StatusCode::OK, "{uri}: {out}");
            assert_eq!(out["code"], PUT_CONFLICT, "{uri}: {out}");
            assert_eq!(out["details"]["reason"], "conflict", "{uri}: {out}");
            assert_eq!(
                out["details"]["currentVersion"], second["version"],
                "{uri}: {out}"
            );
            let held = read(&h, &f, GET_V2_TYPE, Some("k")).await;
            assert_eq!(held["cleartext"]["body"], "two", "nothing written: {held}");
            // The record as a read returns it, less what a read adds about the room.
            for (member, value) in out["details"]["currentRecord"].as_object().unwrap() {
                assert_eq!(value, &held[member], "{uri}: `{member}` of {out}");
            }
            assert_eq!(
                out["details"]["currentRecord"]["cleartext"]["body"], "two",
                "{uri}: {out}"
            );
        }
    }

    /// `expectedVersion: 0` is create-only, so an existing record is the same conflict; and a
    /// version named for a record that is not there is one with no version to report. That is
    /// said by leaving `currentVersion` out, never by a 0 nothing is stored at.
    #[tokio::test]
    async fn create_only_and_an_absent_record_are_version_conflicts_too() {
        let h = host(eager());
        let f = room(&h).await;
        let (_, absent) = put_expecting(&h, &f, PUT_V5_TYPE, json!({ "body": "x" }), 7).await;
        assert_eq!(absent["code"], PUT_CONFLICT, "{absent}");
        assert_eq!(
            absent["details"],
            json!({ "reason": "conflict" }),
            "{absent}"
        );

        let (_, made) = put_expecting(&h, &f, PUT_V5_TYPE, json!({ "body": "x" }), 0).await;
        let (_, again) = put_expecting(&h, &f, PUT_V5_TYPE, json!({ "body": "y" }), 0).await;
        assert_eq!(again["code"], PUT_CONFLICT, "{again}");
        assert_eq!(
            again["details"]["currentVersion"], made["version"],
            "{again}"
        );
        assert_eq!(
            again["details"]["currentRecord"]["cleartext"]["body"], "x",
            "{again}"
        );
    }

    /// A record too large for the framework's 4096-byte `details` is left out and said to be;
    /// the code, the reason and the version still go out.
    #[tokio::test]
    async fn a_record_too_large_for_the_details_is_left_out_and_said_to_be() {
        let h = host(eager());
        let f = room(&h).await;
        let large = json!({ "body": "é".repeat(4096) });
        let (status, made) = put_expecting(&h, &f, PUT_V5_TYPE, large, 0).await;
        assert_eq!(status, StatusCode::OK, "{made}");
        let (_, out) = put_expecting(&h, &f, PUT_V5_TYPE, json!({ "body": "y" }), 99).await;
        assert_eq!(out["code"], PUT_CONFLICT, "{out}");
        assert_eq!(
            out["details"],
            json!({ "reason": "conflict", "currentVersion": made["version"],
                    "currentRecordOmitted": true }),
            "{out}"
        );
    }

    /// No action implies another, so a writer whose chain confers no `read` — or grants a read
    /// only for a purpose a put cannot name — learns the version it lost to and not what is
    /// written there. One that may read is given the record, and that read is audited.
    #[tokio::test]
    async fn a_writer_that_may_not_read_is_told_the_version_and_not_the_record() {
        use dtg_credentials::purposes::PurposeScope;
        let h = host(eager());
        let f = room(&h).await;
        let (_, made) = put_expecting(&h, &f, PUT_V5_TYPE, json!({ "body": "secret" }), 0).await;
        let two = PurposeScope::listed(["taskExecution", "personalisation"]);
        for (actions, purposes, shown) in [
            (&["write"][..], None, false),
            (&["read", "write"][..], Some(two), false),
            (&["read", "write"][..], None, true),
        ] {
            let presentation = agent_with(&f, actions, purposes).await;
            let (_, out) = call(
                &h.app,
                PUT_V5_TYPE,
                json!({ "roomId": f.room.room_id, "key": "k", "presentation": presentation,
                        "cleartext": { "body": "y" }, "expectedVersion": 0 }),
                &f.agent,
            )
            .await;
            assert_eq!(out["code"], PUT_CONFLICT, "{actions:?}: {out}");
            assert_eq!(
                out["details"]["currentVersion"], made["version"],
                "{actions:?}: {out}"
            );
            assert_eq!(
                out["details"].get("currentRecord").is_some(),
                shown,
                "{actions:?}: {out}"
            );
            assert_eq!(
                out.to_string().contains("secret"),
                shown,
                "{actions:?}: {out}"
            );
        }
        let audited = crate::tests_audited();
        assert!(audited.contains(&"room.records.get"), "{audited:?}");
    }

    /// On a sealed room the current record is its ciphertext, as a read returns it.
    #[tokio::test]
    async fn a_sealed_rooms_conflict_carries_the_ciphertext() {
        let h = host(eager());
        let f = RoomFixture::new(Visibility::Attributed).await;
        let (status, body) = call(
            &h.app,
            vti_rooms::wire::ROOMS_CREATE_V2_TYPE,
            json!({ "roomId": f.room.room_id, "ownerDid": f.room.owner_did,
                    "visibility": "attributed" }),
            &f.owner,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let put = || {
            json!({ "roomId": f.room.room_id, "key": "k", "presentation": f.as_owner(),
                    "sealed": { "ciphertext": "AAAA", "nonce": "AAAAAAAAAAAAAAAA", "epoch": 1 },
                    "expectedVersion": 0 })
        };
        let (status, out) = call(&h.app, PUT_V5_TYPE, put(), &f.owner).await;
        assert_eq!(status, StatusCode::OK, "{out}");
        let (_, out) = call(&h.app, PUT_V5_TYPE, put(), &f.owner).await;
        assert_eq!(out["code"], PUT_CONFLICT, "{out}");
        let held = read(&h, &f, GET_V2_TYPE, Some("k")).await;
        assert_eq!(
            out["details"]["currentRecord"]["sealed"], held["sealed"],
            "{out}"
        );
    }

    /// Two writers that read one version: one wins, and the other is told it lost to it.
    #[tokio::test]
    async fn of_two_writers_at_one_version_the_loser_is_told_what_won() {
        let h = host(eager());
        let f = room(&h).await;
        let (a, b) = tokio::join!(
            put_expecting(&h, &f, PUT_V5_TYPE, json!({ "body": "a" }), 0),
            put_expecting(&h, &f, PUT_V5_TYPE, json!({ "body": "b" }), 0),
        );
        let (won, lost) = if a.0 == StatusCode::OK {
            (a, b)
        } else {
            (b, a)
        };
        assert_eq!(won.0, StatusCode::OK, "{won:?}");
        assert_eq!(lost.1["code"], PUT_CONFLICT, "{lost:?}");
        assert_eq!(
            lost.1["details"]["currentVersion"], won.1["version"],
            "{lost:?}"
        );
    }

    /// `rooms/records/curate/0.1`: "The response carries the current version" — the version,
    /// and not the record, which a curation's grant does not open.
    #[tokio::test]
    async fn a_stale_curation_is_a_version_conflict_carrying_the_version() {
        let h = host(eager());
        let f = room(&h).await;
        let (_, made) = put_expecting(&h, &f, PUT_V5_TYPE, json!({ "body": "x" }), 0).await;
        let (_, out) = call(
            &h.app,
            vti_rooms::wire::ROOMS_RECORDS_CURATE_TYPE,
            json!({ "roomId": f.room.room_id, "key": "k", "presentation": f.as_owner(),
                    "pinned": true, "expectedVersion": 99 }),
            &f.owner,
        )
        .await;
        assert_eq!(out["code"], CURATE_CONFLICT, "{out}");
        assert_eq!(
            out["details"],
            json!({ "reason": "conflict", "currentVersion": made["version"] }),
            "{out}"
        );
    }

    const CREATE_V3: &str = vti_rooms::signal_delay::CREATE_V3_TYPE;
    const INFO_V4: &str = vti_rooms::signal_delay::INFO_V4_TYPE;
    const SIGNAL_DELAY_SET: &str = vti_rooms::signal_delay::SET_TYPE;
    const PRUNE: &str = vti_rooms::record_tasks::PRUNE_TYPE;
    const RETENTION_SET: &str = vti_rooms::record_tasks::RETENTION_SET_TYPE;
    const LIST_V3: &str = vti_rooms::record_tasks::LIST_V5_TYPE;
    const INFO_V2: &str = vti_rooms::record_tasks::INFO_V3_TYPE;
}
