//! Chunked HCP export and import (`hcp/export/initiate`, `hcp/import/initiate`,
//! `hcp/transfer/{get-chunk,put-chunk,end}`, `hcp/import/finalize`, all 0.1):
//! an export or import too large for one Trust Task document, moved in chunks.
//!
//! The algorithm is the backup family's `chunkedTrustTask`, applied unchanged
//! (`hcp/export/initiate`, *Chunked transfer*), and so is the code: staging,
//! the per-chunk manifest, serving and accepting chunks by index, the digest
//! checks and expiry are `vti_common::backup_transfer::chunked`'s, swept by its
//! sweeper (`operations::hcp::sweep_holds`). What is HCP's lives here:
//!
//! - **The bytes.** An export transfer stages exactly the document
//!   `hcp/export/0.1` answers as `export` ([`vta_hcp::export::export_document`],
//!   which records `context.exported` before it returns); an import transfer
//!   receives an export document and, at finalize, runs exactly
//!   `hcp/import/0.1`'s import on it, then stages that task's response as a
//!   result transfer.
//! - **Binding.** A transfer belongs to the VID that opened it: every other
//!   caller, and a transfer of the wrong kind for the task, is the task's
//!   `notFound`, so nobody learns which transfers exist. The opener's authority
//!   is held for the transfer's life — the opener still the enrolled
//!   Management Client, proven on every request, and a management token's
//!   expiry where one opened it — and once it ends the transfer is ended and
//!   answered `terminalState`. No token, and no token hash, is kept: the
//!   `hcp_token_census` allows a token's hash only in `hcp_tokens`.
//! - **Cleanup.** Staged bytes live in `hcp_transfers` and a directory beside
//!   it, never backed up; a hard delete ends every live export or result
//!   transfer whose bytes name the erased entry ([`end_transfers_holding`]).
//!   An import upload is not read before finalize, and finalize's import
//!   refuses an erased entry (`vta_hcp::import`, HCP 5.4.2), so an erased entry
//!   is neither retrieved from nor reinstated by one.

use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::time::SystemTime;
use trust_tasks_rs::{RejectReason, TrustTask};
use uuid::Uuid;

use vta_hcp::{AccessToken, HcpError, ManagementAuthority};
use vti_common::backup_transfer::{
    self, bundle_store,
    chunked::{self, ChunkRateLimiter, ChunkWrite, ChunkedBundle, ChunkedError},
};
use vti_specs::hcp::export::initiate::v0_1 as export_initiate;
use vti_specs::hcp::export::v0_1 as export;
use vti_specs::hcp::import::finalize::v0_1 as import_finalize;
use vti_specs::hcp::import::initiate::v0_1 as import_initiate;
use vti_specs::hcp::import::v0_1 as import;
use vti_specs::hcp::transfer::end::v0_1 as transfer_end;
use vti_specs::hcp::transfer::get_chunk::v0_1 as get_chunk;
use vti_specs::hcp::transfer::put_chunk::v0_1 as put_chunk;

use super::{
    ctx, ctx_asking, governance, live_policy, management_authority, origin_of, refuse_unbound,
    send_notice, to_wire,
};
use crate::auth::AuthClaims;
use crate::server::AppState;
use crate::trust_tasks::helpers::{
    TrustTaskOutcome, parse_payload, reject_declared_as_declared, reject_with, success_response,
};

/// The largest export or import one transfer moves: a cap the provider sets
/// for one transfer (`hcp/export/initiate`, `tooLarge`), below the
/// algorithm's 4096 chunks of 256 KiB. The whole document is built in memory
/// on either side, so it is bounded well under that.
pub const MAX_TRANSFER_BYTES: u64 = 64 * 1024 * 1024;

/// The prefix of a transfer's binding row.
const META_PREFIX: &str = "hcp-transfer:";

/// Where a transfer's binding is kept, beside its bundle record.
fn meta_key(id: &Uuid) -> String {
    format!("{META_PREFIX}{id}")
}

/// The transfer a binding row is about: the id its value names, else (a row
/// written before the value named it, or one whose value does not decode) the
/// id decoded from its key. A store hiding its keys cannot give the key back
/// (`vta_keyspaces::layouts`), so every row written now names its transfer.
fn meta_row_id(key: &[u8], meta: Option<&TransferMeta>) -> Option<Uuid> {
    meta.and_then(|m| m.bundle_id).or_else(|| {
        std::str::from_utf8(key)
            .ok()
            .and_then(|k| k.strip_prefix(META_PREFIX))
            .and_then(|k| Uuid::parse_str(k).ok())
    })
}

/// What a transfer moves.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum TransferKind {
    /// A staged export, retrieved with `get-chunk`.
    Export,
    /// An import upload, written with `put-chunk` and run by `finalize`.
    Import,
    /// An import's result, staged by `finalize` and retrieved with `get-chunk`.
    Result,
}

/// The HCP half of a transfer: who it belongs to, how long the authority that
/// opened it lasts, the import options fixed at initiation, and which entries
/// its staged bytes name. Never a token or a token hash.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct TransferMeta {
    /// The transfer (its bundle) this row binds, as its key names it. Set by
    /// [`store_meta`]; absent on a row written before it was recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bundle_id: Option<Uuid>,
    kind: TransferKind,
    /// The VID that opened the transfer; every later task answers only it.
    owner: String,
    /// When the management token that opened it expires; `None` for a transfer
    /// opened by the Management Client's proof alone.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "affinidi_time::serde_rfc3339_option"
    )]
    token_until: Option<SystemTime>,
    /// `hcp/import/initiate`'s `dryRun`, fixed for finalize.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    dry_run: Option<bool>,
    /// `hcp/import/initiate`'s `categoryMap`, as received, fixed for finalize.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    category_map: Option<Value>,
    /// The entry ids the staged bytes name (an export's entries and versions, a
    /// result's outcomes), so a hard delete can end the transfer.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    entry_ids: Vec<String>,
    /// For an import: whether finalize has run. A new finalize is then
    /// `terminalState`.
    #[serde(default)]
    finalized: bool,
}

async fn load_meta(state: &AppState, id: &Uuid) -> Result<Option<TransferMeta>, ChunkedError> {
    state
        .hcp
        .transfers
        .get::<TransferMeta>(meta_key(id))
        .await
        .map_err(ChunkedError::App)
}

async fn store_meta(state: &AppState, id: &Uuid, meta: &TransferMeta) -> Result<(), ChunkedError> {
    let mut row = meta.clone();
    row.bundle_id = Some(*id);
    state
        .hcp
        .transfers
        .insert(meta_key(id), &row)
        .await
        .map_err(ChunkedError::App)
}

/// A [`ChunkedError`] as the task answering `doc` declares it. Each task
/// declares only the codes it can raise; one it does not declare is an
/// internal error (it would be a bug here, not the caller's fault).
fn chunked_reject(doc: &TrustTask<Value>, err: ChunkedError) -> TrustTaskOutcome {
    use ChunkedError as E;
    let message = err.to_string();
    let local = match err {
        E::App(vti_common::error::AppError::Conflict(_)) => {
            // The per-VID cap on open transfers: the provider cannot open one now.
            return reject_with(doc, RejectReason::Unavailable { retry_after: None });
        }
        E::App(e) => {
            tracing::warn!(error = %e, "hcp transfer: storage or I/O failure");
            return reject_with(
                doc,
                RejectReason::InternalError {
                    reason: "internal error".into(),
                },
            );
        }
        E::RateLimited { retry_after_secs } => {
            return reject_with(
                doc,
                RejectReason::Unavailable {
                    retry_after: Some(vta_sdk::tt_time::stamp(crate::clock::add(
                        crate::clock::now(),
                        std::time::Duration::from_secs(retry_after_secs),
                    ))),
                },
            );
        }
        E::NotFound => "notFound",
        E::TerminalState(_) => "terminalState",
        E::ChunkOutOfRange { .. } => "chunkOutOfRange",
        // The suite declares one `digestMismatch` for a chunk whose bytes or
        // length do not match its manifest entry, and one at finalize for the
        // assembled bytes.
        E::DigestMismatch { .. } | E::ChunkSizeMismatch { .. } | E::BundleDigestMismatch => {
            "digestMismatch"
        }
        E::IncompleteUpload { .. } => "incomplete",
        E::BundleTooLarge { .. } => "tooLarge",
        E::InvalidManifest(_) => "invalidManifest",
        _ => {
            return reject_with(
                doc,
                RejectReason::InternalError {
                    reason: "internal error".into(),
                },
            );
        }
    };
    declared(doc, local, message)
}

/// Refuse `doc` with the extended code `<task slug>:<local>` its task
/// declares, with the `retryable` the task declares for it. A code the task
/// does not declare is never sent: it is answered as an internal error.
fn declared(doc: &TrustTask<Value>, local: &str, message: impl Into<String>) -> TrustTaskOutcome {
    let uri = doc.type_uri.for_routing().to_string();
    match vti_specs::schema_index::error_codes_for(uri.strip_suffix("#request").unwrap_or(&uri))
        .and_then(|codes| codes.iter().copied().find(|c| c.local() == local))
    {
        Some(code) => reject_declared_as_declared(doc, code, message),
        None => reject_with(
            doc,
            RejectReason::InternalError {
                reason: "internal error".into(),
            },
        ),
    }
}

/// A generated response from its JSON form: deserializing runs the members'
/// own pattern and range checks, so a response this VTA could not legally send
/// is caught here rather than by the client.
fn typed<R: serde::de::DeserializeOwned>(
    doc: &TrustTask<Value>,
    value: Value,
) -> Result<R, TrustTaskOutcome> {
    serde_json::from_value(value).map_err(|e| {
        tracing::warn!(error = %e, "hcp transfer response does not fit its schema");
        reject_with(
            doc,
            RejectReason::InternalError {
                reason: "internal error".into(),
            },
        )
    })
}

/// A transfer's descriptor: the backup family's `ChunkedDescriptor`.
fn descriptor_json(bundle: &ChunkedBundle) -> Value {
    json!({
        "bundleId": bundle.bundle_id.to_string(),
        "algorithm": vta_sdk::protocols::backup_management::chunked::ALGORITHM_CHUNKED,
        "chunks": {
            "chunkSize": bundle.chunk_size,
            "chunkCount": bundle.chunk_count,
            "chunkDigests": bundle.digests,
        },
        "expectedSha256": bundle.expected_sha256,
        "expectedSizeBytes": bundle.expected_size_bytes,
        "expiresAt": affinidi_time::format_rfc3339(bundle.expires_at).ok(),
    })
}

/// The chunk size a transfer uses: the producer's `maxChunkSize`, capped at
/// the algorithm's ceiling.
fn chunk_size(max: Option<u64>) -> u64 {
    let ceiling = vta_sdk::protocols::backup_management::chunked::MAX_CHUNK_SIZE;
    max.unwrap_or(ceiling).min(ceiling)
}

/// When the management token `presented` expires, for a transfer opened by
/// one; `None` for a transfer opened by the Management Client's proof alone.
async fn token_until(state: &AppState, presented: Option<&str>) -> Option<SystemTime> {
    let presented = presented?;
    let token = AccessToken::presented(presented);
    state
        .hcp
        .stores
        .management_token(&token.hash())
        .await
        .ok()
        .flatten()
        .map(|row| row.expires_at)
}

/// The entry ids an export document names: its entries and their versions.
fn exported_entry_ids(doc: &Value) -> Vec<String> {
    let mut ids: Vec<String> = ["entries", "versions"]
        .iter()
        .filter_map(|k| doc.get(*k).and_then(Value::as_array))
        .flatten()
        .filter_map(|e| e.get("id").and_then(Value::as_str))
        .map(str::to_owned)
        .collect();
    ids.sort();
    ids.dedup();
    ids
}

/// The transfer `bundle_id` names, for a later task of it from `origin`,
/// checked in this order:
///
/// 1. `hcp/*` over REST is `permissionDenied`, as for every HCP task: REST
///    carries no sender binding (hcp.md §4.2).
/// 2. Absent, another VID's, or of a kind not in `kinds`: `notFound`, so
///    nobody learns which transfers exist.
/// 3. A request with no verified proof is refused as any governance request
///    is (`proofRequired`), and the transfer is left as it was: the opener
///    may send again.
/// 4. The opening authority ended — the opener no longer the enrolled
///    Management Client, or the management token that opened it expired —
///    ends the transfer here, and the answer is `terminalState`.
async fn bound_transfer(
    state: &AppState,
    auth: &AuthClaims,
    doc: &TrustTask<Value>,
    ctx: &vta_hcp::HcpCtx<'_>,
    bundle_id: &str,
    kinds: &[TransferKind],
) -> Result<(Uuid, TransferMeta), TrustTaskOutcome> {
    if let Some(out) = refuse_unbound(state, ctx, doc).await {
        return Err(out);
    }
    let origin = ctx.origin();
    let id = backup_transfer::parse_bundle_id(bundle_id)
        .map_err(|_| chunked_reject(doc, ChunkedError::NotFound))?;
    let meta = match load_meta(state, &id).await {
        Ok(Some(meta)) => meta,
        Ok(None) => return Err(chunked_reject(doc, ChunkedError::NotFound)),
        Err(e) => return Err(chunked_reject(doc, e)),
    };
    if meta.owner != origin.sender().as_str() || !kinds.contains(&meta.kind) {
        return Err(chunked_reject(doc, ChunkedError::NotFound));
    }
    if origin.proven_issuer().is_none() {
        return Err(to_wire(doc, &HcpError::ProofRequired));
    }
    // The authority that opened it, held for its life (`hcp/export/initiate`,
    // *Binding*).
    let token_ended = meta
        .token_until
        .is_some_and(|until| crate::clock::now() >= until);
    let authority = management_authority(state, auth, origin).await;
    match authority {
        Ok(_) if !token_ended => Ok((id, meta)),
        Err(HcpError::Internal(cause)) => {
            tracing::error!(
                cause,
                "hcp transfer: the Management Client could not be resolved"
            );
            Err(to_wire(doc, &HcpError::Internal(cause)))
        }
        _ => {
            let _ = backup_transfer::abort(&state.hcp.transfers, &meta.owner, &id).await;
            tracing::info!(transfer = %id, "hcp transfer ended: its opening authority ended");
            Err(chunked_reject(
                doc,
                ChunkedError::TerminalState("ended".into()),
            ))
        }
    }
}

/// `hcp/export/initiate/0.1`: stage the person's export for retrieval in
/// chunks. Authorized exactly as `hcp/export/0.1` (the Management Client, by
/// its proof or a management token); `context.exported` is recorded when the
/// export is built, before anything is staged; an export over the transfer's
/// bound is `tooLarge` and records nothing.
pub(in crate::trust_tasks) async fn handle_export_initiate(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let _payload: export_initiate::Payload = match parse_payload(&doc) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let presented = doc.payload.get("accessToken").and_then(Value::as_str);
    let origin = origin_of(auth, &doc);
    let policy = live_policy(state).await;
    let ctx = ctx(state, &policy, &origin);
    let by: ManagementAuthority = match governance(state, auth, &ctx, &doc, presented).await {
        Ok(by) => by,
        Err(out) => return out,
    };
    let owner = origin.sender().as_str().to_owned();
    if let Err(e) = backup_transfer::enforce_open_bundle_cap(&state.hcp.transfers, &owner).await {
        return chunked_reject(&doc, ChunkedError::App(e));
    }
    let size = chunk_size(doc.payload.get("maxChunkSize").and_then(Value::as_u64));
    let bound = (size * 4096).min(MAX_TRANSFER_BYTES) as usize;

    // The same options `hcp/export/0.1` takes; its document, its event.
    let mut options = json!({});
    for key in [
        "excludeDeleted",
        "includeVersions",
        "includeAudit",
        "accessToken",
    ] {
        if let Some(v) = doc.payload.get(key) {
            options[key] = v.clone();
        }
    }
    let export_payload: export::Payload = match serde_json::from_value(options) {
        Ok(p) => p,
        Err(e) => {
            return reject_with(
                &doc,
                RejectReason::MalformedRequest {
                    reason: format!("export options: {e}"),
                },
            );
        }
    };
    let document = match vta_hcp::export::export_document(&ctx, &by, &export_payload, bound).await {
        Ok(d) => d,
        Err(HcpError::ExportTooLarge) => return export_too_large(&doc),
        Err(e) => return to_wire(&doc, &e),
    };
    let bytes = match serde_json::to_vec(&document) {
        Ok(b) => b,
        Err(e) => {
            return chunked_reject(
                &doc,
                ChunkedError::App(vti_common::error::AppError::Internal(e.to_string())),
            );
        }
    };
    let staged = match chunked::stage_export(
        &state.hcp.transfers,
        &state.hcp.transfer_dir,
        &owner,
        &bytes,
        Some(size),
    )
    .await
    {
        Ok(b) => b,
        Err(e) => return chunked_reject(&doc, e),
    };
    let meta = TransferMeta {
        bundle_id: Some(staged.bundle_id),
        kind: TransferKind::Export,
        owner,
        token_until: token_until(state, presented).await,
        dry_run: None,
        category_map: None,
        entry_ids: exported_entry_ids(&document),
        finalized: false,
    };
    if let Err(e) = store_meta(state, &staged.bundle_id, &meta).await {
        let _ = backup_transfer::abort(&state.hcp.transfers, &meta.owner, &staged.bundle_id).await;
        return chunked_reject(&doc, e);
    }
    match typed::<export_initiate::Response>(
        &doc,
        json!({ "descriptor": descriptor_json(&staged) }),
    ) {
        Ok(r) => success_response(&doc, r),
        Err(out) => out,
    }
}

/// `hcp/export/initiate:tooLarge`: the export is over what one transfer
/// carries, and nothing was recorded or staged.
pub(in crate::trust_tasks) fn export_too_large(doc: &TrustTask<Value>) -> TrustTaskOutcome {
    declared(
        doc,
        "tooLarge",
        "the export exceeds what one transfer carries; use narrower options",
    )
}

/// `hcp/import/initiate/0.1`: open an import transfer for a manifest the
/// Management Client commits before any chunk moves, with `dryRun` and
/// `categoryMap` fixed for finalize. Authorized exactly as `hcp/import/0.1`.
pub(in crate::trust_tasks) async fn handle_import_initiate(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let _payload: import_initiate::Payload = match parse_payload(&doc) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let presented = doc.payload.get("accessToken").and_then(Value::as_str);
    let origin = origin_of(auth, &doc);
    let policy = live_policy(state).await;
    let ctx = ctx(state, &policy, &origin);
    if let Err(out) = governance(state, auth, &ctx, &doc, presented).await {
        return out;
    }
    let p = &doc.payload;
    let size = p
        .get("expectedSizeBytes")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    if size > MAX_TRANSFER_BYTES {
        return declared(
            &doc,
            "tooLarge",
            "the upload is larger than this provider accepts for one import",
        );
    }
    let chunks = p.get("chunks").cloned().unwrap_or(Value::Null);
    let digests: Vec<String> = chunks
        .get("chunkDigests")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    let owner = origin.sender().as_str().to_owned();
    let opened = match chunked::initiate_import_for(
        &state.hcp.transfers,
        &owner,
        p.get("expectedSha256")
            .and_then(Value::as_str)
            .unwrap_or_default(),
        size,
        chunks.get("chunkSize").and_then(Value::as_u64).unwrap_or(0),
        chunks
            .get("chunkCount")
            .and_then(Value::as_u64)
            .unwrap_or(0),
        digests,
    )
    .await
    {
        Ok(b) => b,
        Err(e) => return chunked_reject(&doc, e),
    };
    let meta = TransferMeta {
        bundle_id: Some(opened.bundle_id),
        kind: TransferKind::Import,
        owner,
        token_until: token_until(state, presented).await,
        dry_run: p.get("dryRun").and_then(Value::as_bool),
        category_map: p.get("categoryMap").cloned(),
        entry_ids: Vec::new(),
        finalized: false,
    };
    if let Err(e) = store_meta(state, &opened.bundle_id, &meta).await {
        let _ = backup_transfer::abort(&state.hcp.transfers, &meta.owner, &opened.bundle_id).await;
        return chunked_reject(&doc, e);
    }
    match typed::<import_initiate::Response>(
        &doc,
        json!({ "bundleId": opened.bundle_id.to_string(), "expiresAt": affinidi_time::format_rfc3339(opened.expires_at).ok() }),
    ) {
        Ok(r) => success_response(&doc, r),
        Err(out) => out,
    }
}

/// `hcp/transfer/get-chunk/0.1`: one chunk of a staged export or import
/// result, non-consuming, to the VID that opened the transfer only.
pub(in crate::trust_tasks) async fn handle_get_chunk(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let _payload: get_chunk::Payload = match parse_payload(&doc) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let bundle_id = doc
        .payload
        .get("bundleId")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let index = doc
        .payload
        .get("index")
        .and_then(Value::as_u64)
        .unwrap_or(u64::MAX);
    let origin = origin_of(auth, &doc);
    let policy = live_policy(state).await;
    let ctx = ctx(state, &policy, &origin);
    if let Err(out) = bound_transfer(
        state,
        auth,
        &doc,
        &ctx,
        bundle_id,
        &[TransferKind::Export, TransferKind::Result],
    )
    .await
    {
        return out;
    }
    let served = match chunked::get_chunk_for(
        &state.hcp.transfers,
        ChunkRateLimiter::global(),
        origin.sender().as_str(),
        bundle_id,
        index,
    )
    .await
    {
        Ok(s) => s,
        Err(e) => return chunked_reject(&doc, e),
    };
    match typed::<get_chunk::Response>(
        &doc,
        json!({
            "bundleId": served.bundle_id.to_string(),
            "index": served.index,
            "digestMultibase": served.digest_multibase,
            "data": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&served.data),
            "expiresAt": affinidi_time::format_rfc3339(served.expires_at).ok(),
        }),
    ) {
        Ok(r) => success_response(&doc, r),
        Err(out) => out,
    }
}

/// `hcp/transfer/put-chunk/0.1`: one chunk of an import upload, checked
/// against the manifest committed at initiation before it is written.
pub(in crate::trust_tasks) async fn handle_put_chunk(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let _payload: put_chunk::Payload = match parse_payload(&doc) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let p = &doc.payload;
    let bundle_id = p
        .get("bundleId")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let origin = origin_of(auth, &doc);
    let policy = live_policy(state).await;
    let ctx = ctx(state, &policy, &origin);
    let (_, meta) =
        match bound_transfer(state, auth, &doc, &ctx, bundle_id, &[TransferKind::Import]).await {
            Ok(t) => t,
            Err(out) => return out,
        };
    let data = match base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(p.get("data").and_then(Value::as_str).unwrap_or_default())
    {
        Ok(d) => d,
        Err(e) => {
            return reject_with(
                &doc,
                RejectReason::MalformedRequest {
                    reason: format!("`data` is not unpadded base64url: {e}"),
                },
            );
        }
    };
    let written = match chunked::put_chunk_for(
        &state.hcp.transfers,
        &state.hcp.transfer_dir,
        ChunkRateLimiter::global(),
        &meta.owner,
        ChunkWrite {
            bundle_id,
            index: p.get("index").and_then(Value::as_u64).unwrap_or(u64::MAX),
            digest_multibase: p
                .get("digestMultibase")
                .and_then(Value::as_str)
                .unwrap_or_default(),
            data: &data,
        },
    )
    .await
    {
        Ok(w) => w,
        Err(e) => return chunked_reject(&doc, e),
    };
    match typed::<put_chunk::Response>(
        &doc,
        json!({
            "bundleId": bundle_id,
            "index": p.get("index").cloned().unwrap_or(json!(0)),
            "stored": written.stored,
            "remainingCount": written.remaining_count,
            "expiresAt": affinidi_time::format_rfc3339(written.expires_at).ok(),
        }),
    ) {
        Ok(r) => success_response(&doc, r),
        Err(out) => out,
    }
}

/// `hcp/import/finalize/0.1`: assemble and verify the upload, run exactly
/// `hcp/import/0.2`'s import on it with the options fixed at initiation (HCP
/// 324c4ee; the import is 0.1's, which 0.2 changes only by allowing the
/// completion-only result, never owed the Management Client, who alone imports),
/// and stage that task's response as a result transfer. The staged `outcomes`
/// object is a valid 0.2 response. The upload's bytes are discarded at once;
/// the import never runs twice.
#[allow(deprecated)] // import 0.1 is superseded by 0.2; 0.2's import runs through it.
pub(in crate::trust_tasks) async fn handle_import_finalize(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let _payload: import_finalize::Payload = match parse_payload(&doc) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let bundle_id = doc
        .payload
        .get("bundleId")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let origin = origin_of(auth, &doc);
    // Order (*Rules*): the transfer, every chunk held, the assembled bytes,
    // and only then the document.
    let policy = live_policy(state).await;
    let ctx = ctx_asking(state, auth, &policy, &origin);
    let (id, mut meta) =
        match bound_transfer(state, auth, &doc, &ctx, bundle_id, &[TransferKind::Import]).await {
            Ok(t) => t,
            Err(out) => return out,
        };
    if meta.finalized {
        return chunked_reject(&doc, ChunkedError::TerminalState("finalized".into()));
    }
    let record = match bundle_store::get_bundle(&state.hcp.transfers, &id).await {
        Ok(Some(r)) if !r.state.is_terminal() => r,
        Ok(_) => return chunked_reject(&doc, ChunkedError::TerminalState("ended".into())),
        Err(e) => return chunked_reject(&doc, ChunkedError::App(e)),
    };
    if record.expires_at <= crate::clock::now() {
        return chunked_reject(&doc, ChunkedError::TerminalState("expired".into()));
    }
    if let Err(e) =
        chunked::finalize_precheck_for(&state.hcp.transfers, &meta.owner, bundle_id).await
    {
        return chunked_reject(&doc, e);
    }
    let assembled = match bundle_store::get_bundle(&state.hcp.transfers, &id)
        .await
        .ok()
        .flatten()
        .and_then(|r| r.blob_path)
    {
        Some(path) => match tokio::fs::read(&path).await {
            Ok(b) => b,
            Err(e) => {
                return chunked_reject(&doc, ChunkedError::App(vti_common::error::AppError::Io(e)));
            }
        },
        None => return chunked_reject(&doc, ChunkedError::TerminalState("ended".into())),
    };

    // From here the bytes are fixed: a refusal of the document as a whole
    // cannot be recovered from, so it ends the transfer (*Life and cleanup*).
    let end_upload = || async {
        let _ = backup_transfer::abort(&state.hcp.transfers, &meta.owner, &id).await;
    };
    let export_doc: Value = match serde_json::from_slice(&assembled) {
        Ok(v) => v,
        Err(e) => {
            end_upload().await;
            return reject_with(
                &doc,
                RejectReason::MalformedRequest {
                    reason: format!("the assembled upload is not a JSON export document: {e}"),
                },
            );
        }
    };
    let mut received = json!({ "export": export_doc });
    if let Some(dry) = meta.dry_run {
        received["dryRun"] = json!(dry);
    }
    if let Some(map) = &meta.category_map {
        received["categoryMap"] = map.clone();
    }
    let import_payload: import::Payload = match serde_json::from_value(received.clone()) {
        Ok(p) => p,
        Err(e) => {
            end_upload().await;
            return reject_with(
                &doc,
                RejectReason::MalformedRequest {
                    reason: format!("the assembled upload is not an HCP export document: {e}"),
                },
            );
        }
    };
    let by = match management_authority(state, auth, &origin).await {
        Ok(by) => by,
        Err(_) => {
            end_upload().await;
            return chunked_reject(&doc, ChunkedError::TerminalState("ended".into()));
        }
    };
    let outcome = match state
        .hcp
        .provider
        .import(&ctx, &by, &import_payload, &received)
        .await
    {
        Ok(o) => o,
        Err(e) => {
            if !matches!(e, HcpError::AuditUnavailable | HcpError::SubjectUnavailable) {
                end_upload().await;
            }
            return to_wire(&doc, &e);
        }
    };
    for plan in &outcome.notices {
        if let Err(e) = send_notice(state, plan).await {
            tracing::warn!(
                notice = %plan.notice_id,
                error = %e,
                "hcp revocation notice not queued; the push sweep queues it again"
            );
        }
    }

    // The import ran: the upload goes, and finalize never runs it again.
    meta.finalized = true;
    let _ = store_meta(state, &id, &meta).await;
    end_upload().await;

    let result = match serde_json::to_value(&outcome.response) {
        Ok(v) => v,
        Err(e) => {
            return chunked_reject(
                &doc,
                ChunkedError::App(vti_common::error::AppError::Internal(e.to_string())),
            );
        }
    };
    let result_ids: Vec<String> = result
        .get("outcomes")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|o| o.get("id").and_then(Value::as_str))
        .map(str::to_owned)
        .collect();
    let bytes = serde_json::to_vec(&result).unwrap_or_default();
    let staged = match chunked::stage_export(
        &state.hcp.transfers,
        &state.hcp.transfer_dir,
        &meta.owner,
        &bytes,
        None,
    )
    .await
    {
        Ok(b) => b,
        Err(e) => return chunked_reject(&doc, e),
    };
    let result_meta = TransferMeta {
        bundle_id: Some(staged.bundle_id),
        kind: TransferKind::Result,
        owner: meta.owner.clone(),
        token_until: meta.token_until,
        dry_run: None,
        category_map: None,
        entry_ids: result_ids,
        finalized: false,
    };
    if let Err(e) = store_meta(state, &staged.bundle_id, &result_meta).await {
        return chunked_reject(&doc, e);
    }
    match typed::<import_finalize::Response>(&doc, json!({ "result": descriptor_json(&staged) })) {
        Ok(r) => success_response(&doc, r),
        Err(out) => out,
    }
}

/// `hcp/transfer/end/0.1`: discard a transfer of the caller's now. Ending one
/// already ended succeeds while the transfer is remembered; any other caller's,
/// or one this VTA does not hold, is `notFound`.
pub(in crate::trust_tasks) async fn handle_transfer_end(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let _payload: transfer_end::Payload = match parse_payload(&doc) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let bundle_id = doc
        .payload
        .get("bundleId")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let origin = origin_of(auth, &doc);
    let policy = live_policy(state).await;
    let ctx = ctx(state, &policy, &origin);
    if let Some(out) = refuse_unbound(state, &ctx, &doc).await {
        return out;
    }
    let Ok(id) = backup_transfer::parse_bundle_id(bundle_id) else {
        return chunked_reject(&doc, ChunkedError::NotFound);
    };
    let owned = match load_meta(state, &id).await {
        Ok(Some(meta)) => meta.owner == origin.sender().as_str(),
        Ok(None) => false,
        Err(e) => return chunked_reject(&doc, e),
    };
    if !owned {
        return chunked_reject(&doc, ChunkedError::NotFound);
    }
    if let Err(e) =
        backup_transfer::abort(&state.hcp.transfers, origin.sender().as_str(), &id).await
    {
        return chunked_reject(&doc, ChunkedError::from(e));
    }
    match typed::<transfer_end::Response>(&doc, json!({ "bundleId": bundle_id, "ended": true })) {
        Ok(r) => success_response(&doc, r),
        Err(out) => out,
    }
}

/// After a hard delete: end every live export or import-result transfer whose
/// staged bytes name `entry_id`, so an erased entry cannot be retrieved from a
/// copy staged before the erasure (`hcp/export/initiate`, *Life and cleanup*;
/// HCP 5.4.2). Best effort: a failure is logged, and the transfer still ends at
/// its expiry.
pub(in crate::trust_tasks) async fn end_transfers_holding(state: &AppState, entry_id: &str) {
    let rows = match state
        .hcp
        .transfers
        .prefix_iter_raw(META_PREFIX.to_owned())
        .await
    {
        Ok(rows) => rows,
        Err(e) => {
            tracing::warn!(error = %e, "hcp transfers not read after a hard delete");
            return;
        }
    };
    for (key, raw) in rows {
        let Ok(meta) = serde_json::from_slice::<TransferMeta>(&raw) else {
            continue;
        };
        if meta.kind == TransferKind::Import || !meta.entry_ids.iter().any(|e| e == entry_id) {
            continue;
        }
        let Some(id) = meta_row_id(&key, Some(&meta)) else {
            continue;
        };
        match backup_transfer::abort(&state.hcp.transfers, &meta.owner, &id).await {
            Ok(true) => {
                tracing::info!(transfer = %id, "hcp transfer ended: it held an erased entry")
            }
            Ok(false) => {}
            Err(e) => {
                tracing::warn!(transfer = %id, error = %e, "hcp transfer not ended after a hard delete")
            }
        }
    }
}

/// One sweep of the HCP transfers: the backup family's sweeper over
/// `hcp_transfers` (expiry, then retention), and the binding rows of every
/// transfer whose record it has removed.
pub async fn sweep(state: &AppState) {
    if let Err(e) =
        backup_transfer::sweeper::sweep_bundles(&state.hcp.transfers, &state.hcp.transfer_dir).await
    {
        tracing::warn!(error = %e, "hcp transfer sweep failed; retrying next pass");
        return;
    }
    let Ok(rows) = state
        .hcp
        .transfers
        .prefix_iter_raw(META_PREFIX.to_owned())
        .await
    else {
        return;
    };
    for (key, raw) in rows {
        let meta = serde_json::from_slice::<TransferMeta>(&raw).ok();
        let Some(id) = meta_row_id(&key, meta.as_ref()) else {
            continue;
        };
        if matches!(
            bundle_store::get_bundle(&state.hcp.transfers, &id).await,
            Ok(None)
        ) {
            let _ = state.hcp.transfers.remove(meta_key(&id)).await;
        }
    }
}

#[cfg(test)]
mod row_id_tests {
    use super::*;

    fn meta(bundle_id: Option<Uuid>) -> TransferMeta {
        TransferMeta {
            bundle_id,
            kind: TransferKind::Export,
            owner: "did:example:keyring".into(),
            token_until: None,
            dry_run: None,
            category_map: None,
            entry_ids: Vec::new(),
            finalized: false,
        }
    }

    /// A row chrono wrote reads back and writes out byte for byte: the token's
    /// expiry is RFC 3339 with `Z` and chrono's fraction digits, never
    /// `SystemTime`'s own struct, and an absent one stays absent.
    #[test]
    fn a_row_chrono_wrote_round_trips_byte_identically() {
        for stored in [
            r#"{"kind":"export","owner":"did:example:keyring","token_until":"2026-12-13T05:00:00.250Z","finalized":false}"#,
            r#"{"kind":"import","owner":"did:example:keyring","token_until":"2026-12-13T05:00:00Z","dry_run":true,"finalized":true}"#,
            r#"{"kind":"result","owner":"did:example:keyring","finalized":false}"#,
        ] {
            let meta: TransferMeta = serde_json::from_str(stored).expect("a row chrono wrote");
            assert_eq!(serde_json::to_string(&meta).unwrap(), stored);
        }
        let meta: TransferMeta = serde_json::from_str(
            r#"{"kind":"export","owner":"o","token_until":"2026-12-13T05:00:00.250Z"}"#,
        )
        .unwrap();
        assert_eq!(
            meta.token_until,
            affinidi_time::parse_rfc3339("2026-12-13T05:00:00.250Z").ok()
        );
    }

    #[test]
    fn the_transfer_id_is_read_from_the_value_first() {
        let in_value = Uuid::new_v4();
        let in_key = Uuid::new_v4();
        let key = meta_key(&in_key);
        assert_eq!(
            meta_row_id(key.as_bytes(), Some(&meta(Some(in_value)))),
            Some(in_value)
        );
    }

    #[test]
    fn a_row_from_before_the_value_named_its_transfer_falls_back_to_the_key() {
        let id = Uuid::new_v4();
        let key = meta_key(&id);
        // A row written before `bundle_id`, and one whose value does not decode.
        assert_eq!(meta_row_id(key.as_bytes(), Some(&meta(None))), Some(id));
        assert_eq!(meta_row_id(key.as_bytes(), None), Some(id));
        let old: TransferMeta = serde_json::from_value(
            serde_json::json!({ "kind": "export", "owner": "did:example:k" }),
        )
        .unwrap();
        assert_eq!(old.bundle_id, None);
        assert_eq!(meta_row_id(b"hcp-transfer:not-a-uuid", None), None);
    }
}
