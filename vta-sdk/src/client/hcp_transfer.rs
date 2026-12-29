//! Chunked HCP export and import (`hcp/export/initiate`, `hcp/import/initiate`,
//! `hcp/transfer/{get-chunk,put-chunk,end}`, `hcp/import/finalize`, all 0.1):
//! an export or import too large for one Trust Task document, moved in chunks
//! over the same transport as every other `hcp/*` request.
//!
//! The algorithm is the backup family's `chunkedTrustTask`, unchanged, and so
//! are the client's duties ([`super::backup_chunked`]): pull one index at a
//! time, verify each chunk against the manifest on arrival and the assembled
//! bytes against the whole-transfer digest and size, and count a written chunk
//! only once the provider's `put-chunk` answer says it holds it. Every chunk
//! request goes through [`VtaClient::idempotent`]; nothing here loops on a
//! failure.
//!
//! A transfer is ended (`hcp/transfer/end`) once its bytes are held, and
//! best-effort on any failure, so the provider does not keep a copy of the
//! person's context until expiry. Nothing here logs a chunk or a payload: the
//! bytes are the person's context, and an `accessToken` may ride in an initiate.

use base64::Engine;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::VtaClient;
use super::backup_chunked::{TransferProgress, sha256_hex, verified_manifest};
use super::hcp::{HCP_BULK_TIMEOUT, from_value};
use crate::error::VtaError;
use crate::protocols::backup_management::chunked::{
    MAX_CHUNK_SIZE, chunk_count, chunk_range, sha256_digest_multibase,
};
use crate::trust_tasks;
use vti_specs::hcp::export::initiate::v0_1 as export_initiate;
use vti_specs::hcp::import::finalize::v0_1 as import_finalize;
use vti_specs::hcp::import::initiate::v0_1 as import_initiate;
use vti_specs::hcp::import::v0_2 as import;
use vti_specs::hcp::transfer::end::v0_1 as transfer_end;
use vti_specs::hcp::transfer::get_chunk::v0_1 as get_chunk;
use vti_specs::hcp::transfer::put_chunk::v0_1 as put_chunk;

/// What a staged HCP transfer (an export, or an import's result) declares:
/// its manifest, checked before any chunk is asked for.
struct Manifest {
    bundle_id: String,
    size: u64,
    chunk_size: u64,
    expected_sha256: String,
    digests: Vec<[u8; 32]>,
}

impl Manifest {
    fn new(
        bundle_id: &str,
        size: u64,
        chunk_size: i64,
        count: u64,
        expected_sha256: &str,
        digests: impl Iterator<Item = String>,
    ) -> Result<Self, VtaError> {
        let chunk_size = u64::try_from(chunk_size)
            .map_err(|_| VtaError::Protocol("manifest chunkSize is negative".into()))?;
        let digests: Vec<String> = digests.collect();
        let digests =
            verified_manifest(size, chunk_size, count, digests.iter().map(String::as_str))?;
        Ok(Self {
            bundle_id: bundle_id.to_string(),
            size,
            chunk_size,
            expected_sha256: expected_sha256.to_string(),
            digests,
        })
    }

    fn from_export(d: &export_initiate::ChunkedDescriptor) -> Result<Self, VtaError> {
        Self::new(
            d.bundle_id.as_str(),
            d.expected_size_bytes.0.get(),
            d.chunks.chunk_size.0,
            d.chunks.chunk_count.0.get(),
            d.expected_sha256.as_str(),
            d.chunks.chunk_digests.iter().map(|x| x.to_string()),
        )
    }

    fn from_finalize(d: &import_finalize::ChunkedDescriptor) -> Result<Self, VtaError> {
        Self::new(
            d.bundle_id.as_str(),
            d.expected_size_bytes.0.get(),
            d.chunks.chunk_size.0,
            d.chunks.chunk_count.0.get(),
            d.expected_sha256.as_str(),
            d.chunks.chunk_digests.iter().map(|x| x.to_string()),
        )
    }

    /// Verify one `get-chunk` answer for `index` and decode its bytes.
    fn accept(&self, index: u64, response: &get_chunk::Response) -> Result<Vec<u8>, VtaError> {
        if response.bundle_id.as_str() != self.bundle_id
            || u64::try_from(response.index.0).ok() != Some(index)
        {
            return Err(VtaError::Protocol(format!(
                "asked for chunk {index} of {}, received another",
                self.bundle_id
            )));
        }
        let (start, end) = chunk_range(self.size, self.chunk_size, index)
            .ok_or_else(|| VtaError::Protocol(format!("chunk {index} is outside the manifest")))?;
        let data = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(response.data.as_str())
            .map_err(|e| VtaError::Protocol(format!("chunk {index} is not base64url: {e}")))?;
        let actual: [u8; 32] = Sha256::digest(&data).into();
        if data.len() as u64 != end - start || actual != self.digests[index as usize] {
            return Err(VtaError::Protocol(format!(
                "chunk {index} does not match the manifest"
            )));
        }
        Ok(data)
    }

    /// Check the assembled bytes against the whole-transfer size and digest.
    fn check(&self, bytes: &[u8]) -> Result<(), VtaError> {
        if bytes.len() as u64 != self.size || sha256_hex(bytes) != self.expected_sha256 {
            return Err(VtaError::Protocol(
                "the assembled transfer does not match its manifest's digest".into(),
            ));
        }
        Ok(())
    }
}

impl VtaClient {
    /// `hcp/export/initiate/0.1` — the Management Client asks the provider to
    /// stage the person's export (the options are `hcp/export`'s) for
    /// retrieval in chunks; answers the transfer's manifest. Most callers
    /// want [`hcp_export_chunked`](Self::hcp_export_chunked), which does the
    /// whole exchange.
    ///
    /// A keyed task: wrap it in [`idempotent`](Self::idempotent).
    pub async fn hcp_export_initiate(
        &self,
        payload: &export_initiate::Payload,
    ) -> Result<export_initiate::Response, VtaError> {
        self.hcp_call_within(
            trust_tasks::TASK_HCP_EXPORT_INITIATE_0_1,
            payload,
            HCP_BULK_TIMEOUT,
        )
        .await
    }

    /// `hcp/import/initiate/0.1` — the Management Client commits to the bytes
    /// it will upload (size, SHA-256, chunk manifest) and the import's
    /// options, before any chunk moves. Most callers want
    /// [`hcp_import_chunked`](Self::hcp_import_chunked).
    ///
    /// A keyed task: wrap it in [`idempotent`](Self::idempotent).
    pub async fn hcp_import_initiate(
        &self,
        payload: &import_initiate::Payload,
    ) -> Result<import_initiate::Response, VtaError> {
        self.hcp_call(trust_tasks::TASK_HCP_IMPORT_INITIATE_0_1, payload)
            .await
    }

    /// `hcp/transfer/get-chunk/0.1` — fetch one chunk of a staged export or
    /// import result, by index. The caller verifies it against the manifest.
    pub async fn hcp_transfer_get_chunk(
        &self,
        payload: &get_chunk::Payload,
    ) -> Result<get_chunk::Response, VtaError> {
        self.hcp_call(trust_tasks::TASK_HCP_TRANSFER_GET_CHUNK_0_1, payload)
            .await
    }

    /// `hcp/transfer/put-chunk/0.1` — write one chunk of an import upload,
    /// with its digest; held only once the answer says `stored`.
    pub async fn hcp_transfer_put_chunk(
        &self,
        payload: &put_chunk::Payload,
    ) -> Result<put_chunk::Response, VtaError> {
        self.hcp_call(trust_tasks::TASK_HCP_TRANSFER_PUT_CHUNK_0_1, payload)
            .await
    }

    /// `hcp/transfer/end/0.1` — end a transfer (a staged export, an upload, a
    /// staged result), so the provider discards it now rather than at expiry.
    pub async fn hcp_transfer_end(
        &self,
        payload: &transfer_end::Payload,
    ) -> Result<transfer_end::Response, VtaError> {
        self.hcp_call(trust_tasks::TASK_HCP_TRANSFER_END_0_1, payload)
            .await
    }

    /// `hcp/import/finalize/0.1` — assemble an uploaded import, verify it
    /// against what `hcp/import/initiate` committed to, and run it; the
    /// import's result is itself staged for retrieval in chunks.
    ///
    /// A keyed task: wrap it in [`idempotent`](Self::idempotent).
    pub async fn hcp_import_finalize(
        &self,
        payload: &import_finalize::Payload,
    ) -> Result<import_finalize::Response, VtaError> {
        self.hcp_call_within(
            trust_tasks::TASK_HCP_IMPORT_FINALIZE_0_1,
            payload,
            HCP_BULK_TIMEOUT,
        )
        .await
    }

    /// Export the person's context in chunks: `hcp/export/initiate`, then
    /// every chunk, verified, then `hcp/transfer/end`. Answers the export
    /// document's bytes — exactly what `hcp/export/0.1` answers as `export`,
    /// as UTF-8 JSON. On a failure the transfer is ended best-effort.
    pub async fn hcp_export_chunked(
        &self,
        payload: &export_initiate::Payload,
        progress: &mut (dyn FnMut(TransferProgress) + Send),
    ) -> Result<Vec<u8>, VtaError> {
        let response = self
            .idempotent(|| self.hcp_export_initiate(payload))
            .await?;
        let manifest = Manifest::from_export(&response.descriptor);
        let manifest = match manifest {
            Ok(m) => m,
            Err(e) => {
                self.hcp_end_quietly(response.descriptor.bundle_id.as_str())
                    .await;
                return Err(e);
            }
        };
        self.hcp_pull(&manifest, progress).await
    }

    /// Import an HCP export document (`bytes`, its UTF-8 JSON) in chunks:
    /// `hcp/import/initiate` with `dry_run` and `access_token`, every chunk,
    /// `hcp/import/finalize`, then the staged result pulled and ended.
    /// Answers the import's result, as `hcp/import/0.2` answers it. On a
    /// failure the transfer is ended best-effort.
    pub async fn hcp_import_chunked(
        &self,
        bytes: &[u8],
        dry_run: bool,
        access_token: Option<&str>,
        progress: &mut (dyn FnMut(TransferProgress) + Send),
    ) -> Result<import::Response, VtaError> {
        let size = bytes.len() as u64;
        let count = chunk_count(size, MAX_CHUNK_SIZE).ok_or_else(|| {
            VtaError::Validation(format!(
                "a {size}-byte import cannot be sent in chunks: the algorithm caps a transfer \
                 at 4096 chunks of 256 KiB"
            ))
        })?;
        let digests: Vec<String> = bytes
            .chunks(MAX_CHUNK_SIZE as usize)
            .map(|c| sha256_digest_multibase(&Sha256::digest(c).into()))
            .collect();
        let initiate = import_initiate_request(bytes, count, &digests, dry_run, access_token);
        let opened: import_initiate::Response = self
            .idempotent(|| self.hcp_call(trust_tasks::TASK_HCP_IMPORT_INITIATE_0_1, &initiate))
            .await?;
        let bundle_id = opened.bundle_id.as_str().to_string();
        let result = async {
            for index in 0..count {
                let (start, end) = chunk_range(size, MAX_CHUNK_SIZE, index)
                    .expect("an index below the manifest's count has a range");
                let request = json!({
                    "bundleId": bundle_id,
                    "index": index,
                    "digestMultibase": digests[index as usize],
                    "data": base64::engine::general_purpose::URL_SAFE_NO_PAD
                        .encode(&bytes[start as usize..end as usize]),
                });
                let stored: put_chunk::Response = self
                    .idempotent(|| {
                        self.hcp_call(trust_tasks::TASK_HCP_TRANSFER_PUT_CHUNK_0_1, &request)
                    })
                    .await?;
                if stored.bundle_id.as_str() != bundle_id
                    || u64::try_from(stored.index.0).ok() != Some(index)
                    || !stored.stored
                {
                    return Err(VtaError::Protocol(format!(
                        "put-chunk for chunk {index} was not acknowledged as stored"
                    )));
                }
                progress(TransferProgress {
                    chunks_done: index + 1,
                    chunks_total: count,
                    bytes_done: end,
                    bytes_total: size,
                });
            }
            let request = json!({ "bundleId": bundle_id });
            let finalized: import_finalize::Response = self
                .idempotent(|| {
                    self.hcp_call_within(
                        trust_tasks::TASK_HCP_IMPORT_FINALIZE_0_1,
                        &request,
                        HCP_BULK_TIMEOUT,
                    )
                })
                .await?;
            Ok(finalized)
        }
        .await;
        let finalized = match result {
            Ok(f) => f,
            Err(e) => {
                self.hcp_end_quietly(&bundle_id).await;
                return Err(e);
            }
        };
        let manifest = match Manifest::from_finalize(&finalized.result) {
            Ok(m) => m,
            Err(e) => {
                self.hcp_end_quietly(finalized.result.bundle_id.as_str())
                    .await;
                return Err(e);
            }
        };
        let bytes = self.hcp_pull(&manifest, &mut |_| {}).await?;
        let value: Value = serde_json::from_slice(&bytes).map_err(|e| {
            VtaError::Protocol(format!("the staged import result is not JSON: {e}"))
        })?;
        from_value(trust_tasks::TASK_HCP_IMPORT_0_2, value)
    }

    /// Pull every chunk of a staged transfer in index order, verify the
    /// whole, and end it; on a failure end it best-effort.
    async fn hcp_pull(
        &self,
        manifest: &Manifest,
        progress: &mut (dyn FnMut(TransferProgress) + Send),
    ) -> Result<Vec<u8>, VtaError> {
        let total = manifest.digests.len() as u64;
        let pulled = async {
            let mut bytes = Vec::with_capacity(manifest.size as usize);
            for index in 0..total {
                let request = json!({ "bundleId": manifest.bundle_id, "index": index });
                let response: get_chunk::Response = self
                    .idempotent(|| {
                        self.hcp_call(trust_tasks::TASK_HCP_TRANSFER_GET_CHUNK_0_1, &request)
                    })
                    .await?;
                bytes.extend(manifest.accept(index, &response)?);
                progress(TransferProgress {
                    chunks_done: index + 1,
                    chunks_total: total,
                    bytes_done: bytes.len() as u64,
                    bytes_total: manifest.size,
                });
            }
            manifest.check(&bytes)?;
            Ok(bytes)
        }
        .await;
        self.hcp_end_quietly(&manifest.bundle_id).await;
        pulled
    }

    /// End a transfer, ignoring the outcome: the provider sweeps it at expiry
    /// regardless, so a failed end loses nothing but the early discard.
    async fn hcp_end_quietly(&self, bundle_id: &str) {
        let _: Result<transfer_end::Response, _> = self
            .hcp_call(
                trust_tasks::TASK_HCP_TRANSFER_END_0_1,
                &json!({ "bundleId": bundle_id }),
            )
            .await;
    }
}

/// The `hcp/import/initiate` request committing to `bytes`.
fn import_initiate_request(
    bytes: &[u8],
    count: u64,
    digests: &[String],
    dry_run: bool,
    access_token: Option<&str>,
) -> Value {
    let mut request = json!({
        "expectedSha256": sha256_hex(bytes),
        "expectedSizeBytes": bytes.len(),
        "chunks": {
            "chunkSize": MAX_CHUNK_SIZE,
            "chunkCount": count,
            "chunkDigests": digests,
        },
    });
    if dry_run {
        request["dryRun"] = Value::Bool(true);
    }
    if let Some(token) = access_token {
        request["accessToken"] = Value::String(token.to_string());
    }
    request
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIN: usize = crate::protocols::backup_management::chunked::MIN_CHUNK_SIZE as usize;

    fn descriptor(bytes: &[u8]) -> export_initiate::ChunkedDescriptor {
        let digests: Vec<String> = bytes
            .chunks(MIN)
            .map(|c| sha256_digest_multibase(&Sha256::digest(c).into()))
            .collect();
        serde_json::from_value(json!({
            "bundleId": "3f2504e0-4f89-41d3-9a0c-0305e82c3301",
            "algorithm": "chunkedTrustTask",
            "chunks": { "chunkSize": MIN, "chunkCount": digests.len(), "chunkDigests": digests },
            "expectedSha256": sha256_hex(bytes),
            "expectedSizeBytes": bytes.len(),
            "expiresAt": "2026-01-01T00:05:01Z",
        }))
        .unwrap()
    }

    fn chunk(index: usize, data: &[u8]) -> get_chunk::Response {
        serde_json::from_value(json!({
            "bundleId": "3f2504e0-4f89-41d3-9a0c-0305e82c3301",
            "index": index,
            "digestMultibase": sha256_digest_multibase(&Sha256::digest(data).into()),
            "data": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(data),
            "expiresAt": "2026-01-01T00:05:01Z",
        }))
        .unwrap()
    }

    /// A staged export is verified chunk by chunk and as a whole: a chunk of
    /// the wrong index or bytes is refused.
    #[test]
    fn a_staged_export_is_verified_against_its_manifest() {
        let mut bytes = vec![7u8; MIN];
        bytes.extend_from_slice(b"{\"tail\":true}");
        let m = Manifest::from_export(&descriptor(&bytes)).unwrap();
        let first = m.accept(0, &chunk(0, &bytes[..MIN])).unwrap();
        let second = m.accept(1, &chunk(1, &bytes[MIN..])).unwrap();
        m.check(&[first, second].concat()).unwrap();

        assert!(
            m.accept(1, &chunk(0, &bytes[..MIN])).is_err(),
            "wrong index"
        );
        assert!(m.accept(1, &chunk(1, b"forged")).is_err(), "wrong bytes");
        assert!(m.check(&bytes[..MIN]).is_err(), "short whole");
    }

    /// The initiate request commits to the bytes and conforms to the pinned
    /// schema; an unset option is absent, never `null`.
    #[test]
    fn an_import_initiate_request_conforms() {
        let bytes = vec![1u8; MAX_CHUNK_SIZE as usize + 3];
        let digests: Vec<String> = bytes
            .chunks(MAX_CHUNK_SIZE as usize)
            .map(|c| sha256_digest_multibase(&Sha256::digest(c).into()))
            .collect();
        let plain = import_initiate_request(&bytes, 2, &digests, false, None);
        assert!(plain.get("dryRun").is_none() && plain.get("accessToken").is_none());
        assert_eq!(plain["chunks"]["chunkCount"], 2);
        VtaClient::check_payload_conforms(trust_tasks::TASK_HCP_IMPORT_INITIATE_0_1, &plain)
            .unwrap();
        let typed: import_initiate::Payload = serde_json::from_value(plain).unwrap();
        assert_eq!(typed.expected_size_bytes.0.get(), bytes.len() as u64);

        let full = import_initiate_request(&bytes, 2, &digests, true, Some("tok"));
        assert_eq!(full["dryRun"], true);
        assert_eq!(full["accessToken"], "tok");
        VtaClient::check_payload_conforms(trust_tasks::TASK_HCP_IMPORT_INITIATE_0_1, &full)
            .unwrap();
    }
}
