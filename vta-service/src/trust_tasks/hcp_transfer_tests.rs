//! Chunked HCP export and import through the real spine (trust-tasks-tf
//! #1486): `hcp/export/initiate`, `hcp/import/initiate`,
//! `hcp/transfer/{get-chunk,put-chunk,end}` and `hcp/import/finalize`, each
//! sent by Keyring over DIDComm as `hcp/export` and `hcp/import` are.

use base64::Engine;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use vta_hcp::events::{EventOutcome, HcpEventKind};
use vta_sdk::trust_tasks as uris;

use super::*;

/// The schema's floor for `maxChunkSize` and `chunkSize`.
const SMALL_CHUNK: u64 = 16_384;

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

fn unb64(s: &str) -> Vec<u8> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(s)
        .unwrap()
}

fn digest(bytes: &[u8]) -> String {
    vta_sdk::protocols::backup_management::chunked::sha256_digest_multibase(
        &Sha256::digest(bytes).into(),
    )
}

/// Keyring sends `type_uri` with `payload` over DIDComm.
async fn ask(vta: &Vta, seed: u8, type_uri: &str, payload: Value) -> Value {
    let doc = document(vta, seed, type_uri, payload, None);
    didcomm(vta, seed, &doc).await
}

/// Every chunk of the transfer `descriptor` describes, fetched as `seed`, in
/// order, each checked against its manifest digest.
async fn fetch(vta: &Vta, seed: u8, descriptor: &Value) -> Vec<u8> {
    let bundle = descriptor["bundleId"].as_str().unwrap();
    let count = descriptor["chunks"]["chunkCount"].as_u64().unwrap();
    let mut bytes = Vec::new();
    for index in 0..count {
        let reply = ask(
            vta,
            seed,
            uris::TASK_HCP_TRANSFER_GET_CHUNK_0_1,
            json!({ "bundleId": bundle, "index": index }),
        )
        .await;
        assert!(code(&reply).is_none(), "get-chunk {index}: {reply}");
        let data = unb64(reply["payload"]["data"].as_str().unwrap());
        assert_eq!(
            digest(&data),
            descriptor["chunks"]["chunkDigests"][index as usize],
            "chunk {index} matches its manifest digest"
        );
        bytes.extend(data);
    }
    assert_eq!(
        hex::encode(Sha256::digest(&bytes)),
        descriptor["expectedSha256"].as_str().unwrap()
    );
    assert_eq!(
        bytes.len() as u64,
        descriptor["expectedSizeBytes"].as_u64().unwrap()
    );
    bytes
}

/// Opens an export transfer of `vta`'s context at the smallest chunk size.
async fn export_transfer(vta: &Vta) -> Value {
    let reply = ask(
        vta,
        ADMIN,
        uris::TASK_HCP_EXPORT_INITIATE_0_1,
        json!({ "includeVersions": true, "includeAudit": true, "maxChunkSize": SMALL_CHUNK }),
    )
    .await;
    assert!(code(&reply).is_none(), "export/initiate: {reply}");
    reply["payload"]["descriptor"].clone()
}

/// An HCP export from another provider, as `hcp/import`'s own test carries.
fn foreign_export(entry_id: &str) -> Value {
    json!({
        "@context": ["https://hcp.example/contexts/v2"],
        "type": "ContextExport",
        "schema": "https://hcp.example/spec/export/2.0",
        "subject": { "id": "did:web:person.example" },
        "exportedBy": "https://other-context.provider.example",
        "exportedAt": "2026-11-25T09:00:02Z",
        "entries": [{
            "@context": ["https://hcp.example/contexts/v2"],
            "schema": "https://hcp.example/spec/entry/2.0",
            "id": entry_id,
            "type": ["ContextEntry"],
            "subject": { "id": "did:web:person.example" },
            "content": {
                "profile": "https://hcp.example/spec/profiles/general-context/2.0",
                "value": "Runs three mornings a week.",
                "language": "en"
            },
            "assertion": { "declarationType": "person-declared" },
            "classification": { "categories": ["preferences"] },
            "record": {
                "status": "active",
                "version": 1,
                "provenance": {
                    "assertedBy": { "id": "did:web:person.example", "assurance": "authenticated" },
                    "assertedAt": "2026-08-03T07:15:00Z",
                    "source": "person-input",
                    "submittedByClient": {
                        "id": "wallet-app",
                        "name": "Person Wallet",
                        "operator": { "id": "wallet.person.example", "name": "Wallet Co" }
                    },
                    "authorizedUnder": "urn:uuid:7e702905-d484-487e-9c30-8f7fa67b6ac2",
                    "recordedByProvider": "https://other-context.provider.example",
                    "recordedAt": "2026-08-03T07:15:01Z"
                }
            }
        }],
        "rules": []
    })
}

/// `bytes` as an import upload's manifest at the smallest chunk size.
fn manifest(bytes: &[u8], extra: Value) -> Value {
    let chunks: Vec<String> = bytes.chunks(SMALL_CHUNK as usize).map(digest).collect();
    let mut payload = json!({
        "expectedSha256": hex::encode(Sha256::digest(bytes)),
        "expectedSizeBytes": bytes.len(),
        "chunks": {
            "chunkSize": SMALL_CHUNK,
            "chunkCount": chunks.len(),
            "chunkDigests": chunks,
        },
    });
    if let Value::Object(extra) = extra {
        for (k, v) in extra {
            payload[k] = v;
        }
    }
    payload
}

/// An export document padded with insignificant whitespace past three chunks,
/// so the upload is one JSON document in several chunks.
fn padded_upload(export: &Value) -> Vec<u8> {
    let mut bytes = b"{".to_vec();
    bytes.extend(std::iter::repeat_n(b' ', 2 * SMALL_CHUNK as usize + 100));
    bytes.extend_from_slice(&serde_json::to_vec(export).unwrap()[1..]);
    bytes
}

/// The export larger than one chunk round-trips: initiate stages exactly the
/// document `hcp/export/0.1` answers (every entry, with its id), records one
/// `context.exported`, and each chunk comes back as its manifest says. A
/// retrieval is non-consuming; `end` discards the transfer.
#[tokio::test]
async fn hcp_chunked_an_export_larger_than_one_chunk_round_trips() {
    let vta = vta().await;
    let mut ids = Vec::new();
    for _ in 0..12 {
        ids.push(keyring_creates(&vta).await);
    }
    let exported_before = index(&vta)
        .await
        .iter()
        .filter(|r| r.event.kind == HcpEventKind::ContextExported)
        .count();

    let descriptor = export_transfer(&vta).await;
    assert_eq!(descriptor["algorithm"], "chunkedTrustTask");
    assert_eq!(descriptor["chunks"]["chunkSize"], SMALL_CHUNK);
    assert!(
        descriptor["chunks"]["chunkCount"].as_u64().unwrap() > 1,
        "more than one chunk: {descriptor}"
    );
    let exported: Vec<_> = index(&vta)
        .await
        .into_iter()
        .filter(|r| r.event.kind == HcpEventKind::ContextExported)
        .collect();
    assert_eq!(exported.len(), exported_before + 1, "one context.exported");
    assert_eq!(
        exported.last().unwrap().event.outcome,
        EventOutcome::Success
    );

    let bytes = fetch(&vta, ADMIN, &descriptor).await;
    let staged: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(staged["type"], "ContextExport");
    let mut got: Vec<&str> = staged["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["id"].as_str().unwrap())
        .collect();
    got.sort_unstable();
    let mut want: Vec<&str> = ids.iter().map(String::as_str).collect();
    want.sort_unstable();
    assert_eq!(got, want);
    assert_eq!(staged["options"]["includeVersions"], true);
    assert!(staged.get("audit").is_some());
    // Exactly `hcp/export/0.1`'s document: the same members, typed as it is.
    let _: vti_specs::hcp::export::v0_1::Response =
        serde_json::from_value(json!({ "export": staged })).unwrap();

    // Non-consuming: the same chunk again.
    assert_eq!(fetch(&vta, ADMIN, &descriptor).await, bytes);

    let bundle = descriptor["bundleId"].as_str().unwrap();
    let reply = ask(
        &vta,
        ADMIN,
        uris::TASK_HCP_TRANSFER_END_0_1,
        json!({ "bundleId": bundle }),
    )
    .await;
    assert!(code(&reply).is_none(), "end: {reply}");
    assert_eq!(reply["payload"]["ended"], true);
    let reply = ask(
        &vta,
        ADMIN,
        uris::TASK_HCP_TRANSFER_GET_CHUNK_0_1,
        json!({ "bundleId": bundle, "index": 0 }),
    )
    .await;
    assert_eq!(code(&reply), Some("hcp/transfer/get-chunk:terminalState"));
}

/// An import in three chunks: initiate commits the manifest with `dryRun` and
/// `categoryMap`, put-chunk writes each, finalize runs exactly `hcp/import`'s
/// import on the assembled document and stages its response for retrieval.
/// A second finalize is `terminalState`; the import never runs twice.
#[tokio::test]
async fn hcp_chunked_an_import_through_initiate_put_chunk_and_finalize() {
    let vta = vta().await;
    let entry_id = "urn:uuid:13462b18-de39-4fcc-b94d-56b776184381";
    let upload = padded_upload(&foreign_export(entry_id));
    assert!(upload.len() > 2 * SMALL_CHUNK as usize);

    // A dry run first: the result says what would happen, and nothing does.
    let reply = ask(
        &vta,
        ADMIN,
        uris::TASK_HCP_IMPORT_INITIATE_0_1,
        manifest(&upload, json!({ "dryRun": true })),
    )
    .await;
    assert!(code(&reply).is_none(), "import/initiate: {reply}");
    let bundle = reply["payload"]["bundleId"].as_str().unwrap().to_owned();
    for (index, chunk) in upload.chunks(SMALL_CHUNK as usize).enumerate() {
        let reply = ask(
            &vta,
            ADMIN,
            uris::TASK_HCP_TRANSFER_PUT_CHUNK_0_1,
            json!({ "bundleId": bundle, "index": index, "digestMultibase": digest(chunk), "data": b64(chunk) }),
        )
        .await;
        assert!(code(&reply).is_none(), "put-chunk {index}: {reply}");
        assert_eq!(reply["payload"]["stored"], true);
    }
    let reply = ask(
        &vta,
        ADMIN,
        uris::TASK_HCP_IMPORT_FINALIZE_0_1,
        json!({ "bundleId": bundle }),
    )
    .await;
    assert!(code(&reply).is_none(), "finalize (dry run): {reply}");
    let result: Value =
        serde_json::from_slice(&fetch(&vta, ADMIN, &reply["payload"]["result"]).await).unwrap();
    assert_eq!(result["dryRun"], true);
    assert_eq!(result["outcomes"][0]["outcome"], "imported");
    assert!(
        !index(&vta)
            .await
            .iter()
            .any(|r| r.event.kind == HcpEventKind::ContextImported),
        "a dry run records nothing"
    );

    // Then the import.
    let reply = ask(
        &vta,
        ADMIN,
        uris::TASK_HCP_IMPORT_INITIATE_0_1,
        manifest(&upload, json!({})),
    )
    .await;
    let bundle = reply["payload"]["bundleId"].as_str().unwrap().to_owned();
    for (index, chunk) in upload.chunks(SMALL_CHUNK as usize).enumerate().rev() {
        let reply = ask(
            &vta,
            ADMIN,
            uris::TASK_HCP_TRANSFER_PUT_CHUNK_0_1,
            json!({ "bundleId": bundle, "index": index, "digestMultibase": digest(chunk), "data": b64(chunk) }),
        )
        .await;
        assert!(code(&reply).is_none(), "put-chunk {index}: {reply}");
    }
    let reply = ask(
        &vta,
        ADMIN,
        uris::TASK_HCP_IMPORT_FINALIZE_0_1,
        json!({ "bundleId": bundle }),
    )
    .await;
    assert!(code(&reply).is_none(), "finalize: {reply}");
    let result: Value =
        serde_json::from_slice(&fetch(&vta, ADMIN, &reply["payload"]["result"]).await).unwrap();
    assert_eq!(result["outcomes"][0]["id"], entry_id);
    assert_eq!(result["outcomes"][0]["outcome"], "imported");
    assert!(
        index(&vta)
            .await
            .iter()
            .any(|r| r.event.kind == HcpEventKind::ContextImported
                && r.event.outcome == EventOutcome::Success)
    );
    let reply = ask(
        &vta,
        ADMIN,
        uris::TASK_HCP_ENTRIES_GET_0_3,
        json!({ "entryId": entry_id }),
    )
    .await;
    assert!(code(&reply).is_none(), "get: {reply}");

    // Never twice.
    let reply = ask(
        &vta,
        ADMIN,
        uris::TASK_HCP_IMPORT_FINALIZE_0_1,
        json!({ "bundleId": bundle }),
    )
    .await;
    assert_eq!(
        code(&reply),
        Some("hcp/import/finalize:terminalState"),
        "{reply}"
    );
}

/// A finalize with a chunk missing is `incomplete`, and the transfer stays
/// open for it.
#[tokio::test]
async fn hcp_chunked_finalize_with_a_chunk_missing_is_incomplete() {
    let vta = vta().await;
    let upload = padded_upload(&foreign_export(
        "urn:uuid:0b2e8f9d-1c3a-4e5f-9a7b-6c8d0e2f4a61",
    ));
    let reply = ask(
        &vta,
        ADMIN,
        uris::TASK_HCP_IMPORT_INITIATE_0_1,
        manifest(&upload, json!({})),
    )
    .await;
    let bundle = reply["payload"]["bundleId"].as_str().unwrap().to_owned();
    let first = &upload[..SMALL_CHUNK as usize];
    ask(
        &vta,
        ADMIN,
        uris::TASK_HCP_TRANSFER_PUT_CHUNK_0_1,
        json!({ "bundleId": bundle, "index": 0, "digestMultibase": digest(first), "data": b64(first) }),
    )
    .await;
    let reply = ask(
        &vta,
        ADMIN,
        uris::TASK_HCP_IMPORT_FINALIZE_0_1,
        json!({ "bundleId": bundle }),
    )
    .await;
    assert_eq!(
        code(&reply),
        Some("hcp/import/finalize:incomplete"),
        "{reply}"
    );
}

/// A chunk whose bytes do not match the committed digest is refused
/// `digestMismatch` and not written; so is one restating the wrong digest. A
/// manifest that does not add up is `invalidManifest`.
#[tokio::test]
async fn hcp_chunked_a_bad_digest_is_refused() {
    let vta = vta().await;
    let upload = padded_upload(&foreign_export(
        "urn:uuid:5d1f0c2b-7e3a-4b9c-8d6e-2a4f6b8c0d13",
    ));
    let reply = ask(
        &vta,
        ADMIN,
        uris::TASK_HCP_IMPORT_INITIATE_0_1,
        manifest(&upload, json!({})),
    )
    .await;
    let bundle = reply["payload"]["bundleId"].as_str().unwrap().to_owned();
    let chunk = &upload[..SMALL_CHUNK as usize];
    let mut tampered = chunk.to_vec();
    tampered[0] = b'[';
    let reply = ask(
        &vta,
        ADMIN,
        uris::TASK_HCP_TRANSFER_PUT_CHUNK_0_1,
        json!({ "bundleId": bundle, "index": 0, "digestMultibase": digest(chunk), "data": b64(&tampered) }),
    )
    .await;
    assert_eq!(
        code(&reply),
        Some("hcp/transfer/put-chunk:digestMismatch"),
        "{reply}"
    );
    let reply = ask(
        &vta,
        ADMIN,
        uris::TASK_HCP_TRANSFER_PUT_CHUNK_0_1,
        json!({ "bundleId": bundle, "index": 0, "digestMultibase": digest(&tampered), "data": b64(&tampered) }),
    )
    .await;
    assert_eq!(
        code(&reply),
        Some("hcp/transfer/put-chunk:digestMismatch"),
        "{reply}"
    );
    let reply = ask(
        &vta,
        ADMIN,
        uris::TASK_HCP_TRANSFER_PUT_CHUNK_0_1,
        json!({ "bundleId": bundle, "index": 9, "digestMultibase": digest(chunk), "data": b64(chunk) }),
    )
    .await;
    assert_eq!(
        code(&reply),
        Some("hcp/transfer/put-chunk:chunkOutOfRange"),
        "{reply}"
    );
    // The good chunk is still accepted: nothing was written by the refusals.
    let reply = ask(
        &vta,
        ADMIN,
        uris::TASK_HCP_TRANSFER_PUT_CHUNK_0_1,
        json!({ "bundleId": bundle, "index": 0, "digestMultibase": digest(chunk), "data": b64(chunk) }),
    )
    .await;
    assert_eq!(reply["payload"]["stored"], true, "{reply}");

    let mut bad = manifest(&upload, json!({}));
    bad["chunks"]["chunkCount"] = json!(7);
    let reply = ask(&vta, ADMIN, uris::TASK_HCP_IMPORT_INITIATE_0_1, bad).await;
    assert_eq!(
        code(&reply),
        Some("hcp/import/initiate:invalidManifest"),
        "{reply}"
    );
}

/// A transfer answers only the Management Client that opened it: another
/// unrestricted admin is told `notFound` for every task, which a transfer that
/// does not exist also gets, so nobody learns which transfers exist; and its
/// attempts change nothing.
#[tokio::test]
async fn hcp_chunked_another_did_gets_not_found() {
    let vta = vta().await;
    const OTHER_ADMIN: u8 = 0xC3;
    seed_acl_entry(
        &vta.state.acl_ks,
        &did(OTHER_ADMIN),
        crate::acl::Role::Admin,
        Vec::new(),
    )
    .await;
    vta.state.config.write().await.hcp.management_client = Some(did(ADMIN));
    keyring_creates(&vta).await;
    let descriptor = export_transfer(&vta).await;
    let bundle = descriptor["bundleId"].as_str().unwrap();

    for (uri, payload, want) in [
        (
            uris::TASK_HCP_TRANSFER_GET_CHUNK_0_1,
            json!({ "bundleId": bundle, "index": 0 }),
            "hcp/transfer/get-chunk:notFound",
        ),
        (
            uris::TASK_HCP_TRANSFER_PUT_CHUNK_0_1,
            json!({ "bundleId": bundle, "index": 0, "digestMultibase": digest(b"x"), "data": b64(b"x") }),
            "hcp/transfer/put-chunk:notFound",
        ),
        (
            uris::TASK_HCP_IMPORT_FINALIZE_0_1,
            json!({ "bundleId": bundle }),
            "hcp/import/finalize:notFound",
        ),
        (
            uris::TASK_HCP_TRANSFER_END_0_1,
            json!({ "bundleId": bundle }),
            "hcp/transfer/end:notFound",
        ),
    ] {
        let reply = ask(&vta, OTHER_ADMIN, uri, payload).await;
        assert_eq!(code(&reply), Some(want), "{uri}: {reply}");
    }
    // A transfer that does not exist reads the same.
    let reply = ask(
        &vta,
        ADMIN,
        uris::TASK_HCP_TRANSFER_GET_CHUNK_0_1,
        json!({ "bundleId": uuid::Uuid::new_v4().to_string(), "index": 0 }),
    )
    .await;
    assert_eq!(code(&reply), Some("hcp/transfer/get-chunk:notFound"));
    // An export transfer is not an import's: put-chunk on it is `notFound`.
    let reply = ask(
        &vta,
        ADMIN,
        uris::TASK_HCP_TRANSFER_PUT_CHUNK_0_1,
        json!({ "bundleId": bundle, "index": 0, "digestMultibase": digest(b"x"), "data": b64(b"x") }),
    )
    .await;
    assert_eq!(code(&reply), Some("hcp/transfer/put-chunk:notFound"));

    // The opener still has it whole.
    fetch(&vta, ADMIN, &descriptor).await;
}

/// The opener's authority ends — another DID becomes the Management Client —
/// and the transfer ends with it: `terminalState`, and its bytes are gone.
#[tokio::test]
async fn hcp_chunked_a_transfer_ends_when_its_authority_ends() {
    let vta = vta().await;
    keyring_creates(&vta).await;
    let descriptor = export_transfer(&vta).await;
    let bundle = descriptor["bundleId"].as_str().unwrap();

    vta.state.config.write().await.hcp.management_client = Some(did(0xC4));
    let reply = ask(
        &vta,
        ADMIN,
        uris::TASK_HCP_TRANSFER_GET_CHUNK_0_1,
        json!({ "bundleId": bundle, "index": 0 }),
    )
    .await;
    assert_eq!(
        code(&reply),
        Some("hcp/transfer/get-chunk:terminalState"),
        "{reply}"
    );

    // Ended for good: restoring the authority does not bring it back.
    vta.state.config.write().await.hcp.management_client = Some(did(ADMIN));
    let reply = ask(
        &vta,
        ADMIN,
        uris::TASK_HCP_TRANSFER_GET_CHUNK_0_1,
        json!({ "bundleId": bundle, "index": 0 }),
    )
    .await;
    assert_eq!(
        code(&reply),
        Some("hcp/transfer/get-chunk:terminalState"),
        "{reply}"
    );
}

/// Expiry: a transfer past its `expiresAt` is `terminalState`, and the sweep
/// removes its record, bytes and binding.
#[tokio::test]
async fn hcp_chunked_an_expired_transfer_is_terminal_and_swept() {
    use vti_common::backup_transfer::bundle_store;
    let vta = vta().await;
    keyring_creates(&vta).await;
    let descriptor = export_transfer(&vta).await;
    let bundle = descriptor["bundleId"].as_str().unwrap();
    let id = uuid::Uuid::parse_str(bundle).unwrap();

    let ks = &vta.state.hcp.transfers;
    let mut record = bundle_store::get_bundle(ks, &id).await.unwrap().unwrap();
    let staged = record.blob_path.clone().unwrap();
    assert!(staged.exists());
    record.expires_at =
        std::time::SystemTime::from(chrono::Utc::now() - chrono::Duration::seconds(1));
    bundle_store::store_bundle(ks, &record).await.unwrap();

    let reply = ask(
        &vta,
        ADMIN,
        uris::TASK_HCP_TRANSFER_GET_CHUNK_0_1,
        json!({ "bundleId": bundle, "index": 0 }),
    )
    .await;
    assert_eq!(
        code(&reply),
        Some("hcp/transfer/get-chunk:terminalState"),
        "{reply}"
    );

    crate::operations::hcp::sweep_holds(&vta.state).await;
    let record = bundle_store::get_bundle(ks, &id).await.unwrap().unwrap();
    assert!(record.state.is_terminal());
    assert!(!staged.exists(), "the sweep removed the staged bytes");
}

/// HCP 5.4.2: a hard delete ends every transfer holding the erased entry — a
/// staged export is a copy of it — and a hard-deleted entry's id is never
/// reinstated by a chunked import (the import's own refusal, per #2996).
#[tokio::test]
async fn hcp_chunked_a_hard_delete_ends_a_transfer_holding_the_entry() {
    let vta = vta().await;
    let id = keyring_creates(&vta).await;
    let holding = export_transfer(&vta).await;
    let bytes = fetch(&vta, ADMIN, &holding).await;
    let staged: Value = serde_json::from_slice(&bytes).unwrap();

    let reply = ask(
        &vta,
        ADMIN,
        uris::TASK_HCP_ENTRIES_HARD_DELETE_0_1,
        json!({ "entryId": id }),
    )
    .await;
    assert!(code(&reply).is_none(), "hard-delete: {reply}");

    let reply = ask(
        &vta,
        ADMIN,
        uris::TASK_HCP_TRANSFER_GET_CHUNK_0_1,
        json!({ "bundleId": holding["bundleId"], "index": 0 }),
    )
    .await;
    assert_eq!(
        code(&reply),
        Some("hcp/transfer/get-chunk:terminalState"),
        "{reply}"
    );
    let record = vti_common::backup_transfer::bundle_store::get_bundle(
        &vta.state.hcp.transfers,
        &uuid::Uuid::parse_str(holding["bundleId"].as_str().unwrap()).unwrap(),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(record.blob_path.is_none(), "its bytes are gone");

    // The staged copy, brought back as a chunked import, does not reinstate it.
    let upload = serde_json::to_vec(&staged).unwrap();
    let reply = ask(
        &vta,
        ADMIN,
        uris::TASK_HCP_IMPORT_INITIATE_0_1,
        manifest(&upload, json!({})),
    )
    .await;
    let bundle = reply["payload"]["bundleId"].as_str().unwrap().to_owned();
    for (index, chunk) in upload.chunks(SMALL_CHUNK as usize).enumerate() {
        ask(
            &vta,
            ADMIN,
            uris::TASK_HCP_TRANSFER_PUT_CHUNK_0_1,
            json!({ "bundleId": bundle, "index": index, "digestMultibase": digest(chunk), "data": b64(chunk) }),
        )
        .await;
    }
    let reply = ask(
        &vta,
        ADMIN,
        uris::TASK_HCP_IMPORT_FINALIZE_0_1,
        json!({ "bundleId": bundle }),
    )
    .await;
    if code(&reply).is_none() {
        let result: Value =
            serde_json::from_slice(&fetch(&vta, ADMIN, &reply["payload"]["result"]).await).unwrap();
        let outcome = result["outcomes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["id"] == id.as_str())
            .unwrap();
        assert_ne!(outcome["outcome"], "imported", "{result}");
    }
    let reply = ask(
        &vta,
        ADMIN,
        uris::TASK_HCP_ENTRIES_GET_0_3,
        json!({ "entryId": id }),
    )
    .await;
    assert!(code(&reply).is_some(), "never returned again: {reply}");
}

/// No staged chunk carries a token, and nothing a transfer keeps does: an
/// export opened with a management token stages a document without it, and
/// the transfer's binding holds its expiry, never the token or its hash.
#[tokio::test]
async fn hcp_chunked_no_token_is_kept_by_a_transfer() {
    let vta = vta().await;
    keyring_creates(&vta).await;
    let token = management_token(&vta).await;
    let reply = ask(
        &vta,
        ADMIN,
        uris::TASK_HCP_EXPORT_INITIATE_0_1,
        json!({ "accessToken": token, "maxChunkSize": SMALL_CHUNK }),
    )
    .await;
    assert!(
        code(&reply).is_none(),
        "export/initiate with a token: {reply}"
    );
    let bytes = fetch(&vta, ADMIN, &reply["payload"]["descriptor"]).await;
    let hash = vta_hcp::AccessToken::presented(&token).hash().to_hex();
    for needle in [token.as_str(), hash.as_str()] {
        assert!(!String::from_utf8_lossy(&bytes).contains(needle));
        for (_, row) in vta.state.hcp.transfers.prefix_iter_raw("").await.unwrap() {
            assert!(!String::from_utf8_lossy(&row).contains(needle));
        }
    }
}

/// Every refusal each task declares, asserted as its full wire code: a
/// finalize whose assembled bytes miss the committed digest, the transfers
/// nobody holds, an index past the end, a chunk after the transfer ended, and
/// an upload over a transfer's bound.
#[tokio::test]
async fn hcp_chunked_each_declared_refusal() {
    let vta = vta().await;
    keyring_creates(&vta).await;
    let unknown = uuid::Uuid::new_v4().to_string();

    // Every chunk matches its own digest; the whole does not match the
    // committed one.
    let upload = padded_upload(&foreign_export(
        "urn:uuid:9c3e1a7f-2b4d-4e6a-8f0c-1d3e5f7a9b2c",
    ));
    let mut wrong = manifest(&upload, json!({}));
    wrong["expectedSha256"] = json!(hex::encode(Sha256::digest(b"something else")));
    let reply = ask(&vta, ADMIN, uris::TASK_HCP_IMPORT_INITIATE_0_1, wrong).await;
    let bundle = reply["payload"]["bundleId"].as_str().unwrap().to_owned();
    for (index, chunk) in upload.chunks(SMALL_CHUNK as usize).enumerate() {
        ask(
            &vta,
            ADMIN,
            uris::TASK_HCP_TRANSFER_PUT_CHUNK_0_1,
            json!({ "bundleId": bundle, "index": index, "digestMultibase": digest(chunk), "data": b64(chunk) }),
        )
        .await;
    }
    let reply = ask(
        &vta,
        ADMIN,
        uris::TASK_HCP_IMPORT_FINALIZE_0_1,
        json!({ "bundleId": bundle }),
    )
    .await;
    assert_eq!(
        code(&reply),
        Some("hcp/import/finalize:digestMismatch"),
        "{reply}"
    );

    // Ended: a chunk after `end` is `terminalState`.
    let reply = ask(
        &vta,
        ADMIN,
        uris::TASK_HCP_TRANSFER_END_0_1,
        json!({ "bundleId": bundle }),
    )
    .await;
    assert!(code(&reply).is_none(), "end: {reply}");
    let chunk = &upload[..SMALL_CHUNK as usize];
    let reply = ask(
        &vta,
        ADMIN,
        uris::TASK_HCP_TRANSFER_PUT_CHUNK_0_1,
        json!({ "bundleId": bundle, "index": 0, "digestMultibase": digest(chunk), "data": b64(chunk) }),
    )
    .await;
    assert_eq!(
        code(&reply),
        Some("hcp/transfer/put-chunk:terminalState"),
        "{reply}"
    );

    // Nobody holds these.
    let reply = ask(
        &vta,
        ADMIN,
        uris::TASK_HCP_IMPORT_FINALIZE_0_1,
        json!({ "bundleId": unknown }),
    )
    .await;
    assert_eq!(
        code(&reply),
        Some("hcp/import/finalize:notFound"),
        "{reply}"
    );
    let reply = ask(
        &vta,
        ADMIN,
        uris::TASK_HCP_TRANSFER_END_0_1,
        json!({ "bundleId": unknown }),
    )
    .await;
    assert_eq!(code(&reply), Some("hcp/transfer/end:notFound"), "{reply}");

    // Past the last chunk.
    let descriptor = export_transfer(&vta).await;
    let reply = ask(
        &vta,
        ADMIN,
        uris::TASK_HCP_TRANSFER_GET_CHUNK_0_1,
        json!({ "bundleId": descriptor["bundleId"], "index": 4095 }),
    )
    .await;
    assert_eq!(
        code(&reply),
        Some("hcp/transfer/get-chunk:chunkOutOfRange"),
        "{reply}"
    );

    // An upload over the transfer's bound, refused before any slot exists.
    let size: u64 = super::super::transfer::MAX_TRANSFER_BYTES + 1;
    let count = size.div_ceil(262_144);
    let reply = ask(
        &vta,
        ADMIN,
        uris::TASK_HCP_IMPORT_INITIATE_0_1,
        json!({
            "expectedSha256": hex::encode(Sha256::digest(b"large")),
            "expectedSizeBytes": size,
            "chunks": {
                "chunkSize": 262_144,
                "chunkCount": count,
                "chunkDigests": vec![digest(b"large"); count as usize],
            },
        }),
    )
    .await;
    assert_eq!(
        code(&reply),
        Some("hcp/import/initiate:tooLarge"),
        "{reply}"
    );
}

/// An export over a transfer's bound is `hcp/export/initiate:tooLarge`, not
/// retryable. The provider's refusal, which records nothing, is tested in
/// `vta-hcp`'s `export_tests`; a 64 MiB context is not built here, so this
/// holds the refusal the handler sends for it.
#[tokio::test]
async fn hcp_chunked_an_export_too_large_is_sent_as_declared() {
    let vta = vta().await;
    let doc = document(
        &vta,
        ADMIN,
        uris::TASK_HCP_EXPORT_INITIATE_0_1,
        json!({}),
        None,
    );
    let out = super::super::transfer::export_too_large(&doc);
    let reply: Value = serde_json::from_slice(&out.body).unwrap();
    assert_eq!(
        code(&reply),
        Some("hcp/export/initiate:tooLarge"),
        "{reply}"
    );
    assert_eq!(reply.pointer("/payload/retryable"), Some(&json!(false)));
}

/// A transfer's binding row (`hcp-transfer:<bundleId>`) names its transfer in
/// the value, so nothing has to decode the id from the key (which a store
/// hiding its keys cannot give back); a row written before it did still has
/// its transfer ended by a hard delete, the id then read from its key.
#[tokio::test]
async fn hcp_chunked_a_binding_row_names_its_transfer_and_an_old_row_still_reads() {
    let vta = vta().await;
    let id = keyring_creates(&vta).await;
    let holding = export_transfer(&vta).await;
    let bundle = holding["bundleId"].as_str().unwrap();
    let key = format!("hcp-transfer:{bundle}");
    let ks = &vta.state.hcp.transfers;

    // A new row carries the bundle id in its value.
    let mut row: Value = ks.get(key.clone()).await.unwrap().unwrap();
    assert_eq!(row["bundle_id"], bundle, "{row}");

    // Rewritten as a row from before the value named it: the id only in the key.
    row.as_object_mut().unwrap().remove("bundle_id");
    ks.insert(key.clone(), &row).await.unwrap();

    let reply = ask(
        &vta,
        ADMIN,
        uris::TASK_HCP_ENTRIES_HARD_DELETE_0_1,
        json!({ "entryId": id }),
    )
    .await;
    assert!(code(&reply).is_none(), "hard-delete: {reply}");
    let reply = ask(
        &vta,
        ADMIN,
        uris::TASK_HCP_TRANSFER_GET_CHUNK_0_1,
        json!({ "bundleId": bundle, "index": 0 }),
    )
    .await;
    assert_eq!(
        code(&reply),
        Some("hcp/transfer/get-chunk:terminalState"),
        "the old row's transfer still ended: {reply}"
    );
}
