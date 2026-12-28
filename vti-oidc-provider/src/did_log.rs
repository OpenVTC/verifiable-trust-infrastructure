//! The provider's own `did:webvh` log, for a serverless DID.
//!
//! A `did:webvh` resolves to `https://<host>/.well-known/did.jsonl`, or to
//! `https://<host>/<path…>/did.jsonl` when the DID has a path. Where `<host>`
//! is this provider's, no hosting server holds the log, so `serve` answers it
//! from `<data_dir>/did/provider.jsonl` (where `setup` writes what the VTA
//! returned), as the VTC serves its own. The file is read on each request, so
//! a replaced log is served without a restart.
//!
//! A key rotation appends to the log at the VTA. `keys import` installs the
//! new log, and refuses to take over keys the served log does not list: a
//! wallet checks the provider's signatures against that document.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::Router;
use axum::extract::State;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use serde_json::Value;
use url::Url;

use crate::keys::{ProviderKeyring, public_multibase};

/// Where the log is kept.
pub fn log_file(data_dir: &Path) -> PathBuf {
    data_dir.join("did").join("provider.jsonl")
}

/// The path `serve` answers with the log of `did`, or `None` when `did` does
/// not resolve to the host of `public_url` (its log lives elsewhere).
pub fn served_path(did: &str, public_url: &str) -> Option<String> {
    // A did:scid:vh is served as the log its `src` names (VTI-KEY-160).
    let log_did = vta_sdk::did_scid::webvh_did(did);
    let did = log_did.as_deref().unwrap_or(did);
    let mut parts = did.strip_prefix("did:webvh:")?.split(':');
    parts.next().filter(|scid| !scid.is_empty())?;
    let host = parts.next()?;
    let url = Url::parse(public_url).ok()?;
    if !url.host_str()?.eq_ignore_ascii_case(host) {
        return None;
    }
    let path: Vec<&str> = parts.collect();
    // Only plain segments: nothing that a router or a browser would rewrite.
    let plain = |s: &&str| {
        !matches!(*s, "" | "." | "..")
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'-'))
    };
    if !path.iter().all(plain) {
        return None;
    }
    Some(if path.is_empty() {
        "/.well-known/did.jsonl".to_string()
    } else {
        format!("/{}/did.jsonl", path.join("/"))
    })
}

/// The route that serves the log, to merge into the public router; `None` when
/// the log is not this provider's to serve.
pub fn router(did: &str, public_url: &str, data_dir: &Path) -> Option<Router> {
    let path = served_path(did, public_url)?;
    Some(
        Router::new()
            .route(&path, get(serve_log))
            .with_state(Arc::new(log_file(data_dir))),
    )
}

async fn serve_log(State(file): State<Arc<PathBuf>>) -> Response {
    match tokio::fs::read(file.as_path()).await {
        Ok(log) => (
            [
                (header::CONTENT_TYPE, HeaderValue::from_static("text/jsonl")),
                (
                    header::X_CONTENT_TYPE_OPTIONS,
                    HeaderValue::from_static("nosniff"),
                ),
            ],
            log,
        )
            .into_response(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => StatusCode::NOT_FOUND.into_response(),
        Err(e) => {
            tracing::error!(error = %e, path = %file.display(), "cannot read the DID log");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

fn entries(log: &str) -> impl Iterator<Item = &str> {
    log.lines().map(str::trim).filter(|l| !l.is_empty())
}

/// Check that the latest entry of `log` is for the keyring's DID and lists the
/// keys the provider signs with. This reads the document only; the log's proofs
/// are checked by whoever resolves it.
pub fn check_log(log: &str, ring: &ProviderKeyring) -> anyhow::Result<()> {
    let last = entries(log)
        .last()
        .ok_or_else(|| anyhow::anyhow!("the DID log is empty"))?;
    let entry: Value = serde_json::from_str(last)
        .map_err(|e| anyhow::anyhow!("the DID log's last entry is not JSON: {e}"))?;
    let document = &entry["state"];
    let id = document["id"].as_str().unwrap_or_default();
    let did = ring.did();
    if id != did && vta_sdk::did_scid::webvh_did(did).as_deref() != Some(id) {
        anyhow::bail!("the DID log is for {id:?}, not {did}");
    }
    let methods = document["verificationMethod"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default();
    let fragment = |id: &str| id.rsplit_once('#').map(|(_, f)| f.to_string());
    for key in [
        ring.service_signing_key(),
        ring.id_token_es256(),
        ring.id_token_eddsa(),
    ] {
        let key = key.ok_or_else(|| anyhow::anyhow!("the provider keys are incomplete"))?;
        let public = public_multibase(key)?;
        let listed = methods.iter().any(|m| {
            m["publicKeyMultibase"].as_str() == Some(public.as_str())
                && m["id"].as_str().and_then(fragment) == fragment(&key.key_id)
        });
        if !listed {
            anyhow::bail!("the DID log does not list the key {}", key.key_id);
        }
    }
    Ok(())
}

/// Check that `new` continues `old`: a `did:webvh` log is only appended to, so
/// a shorter or different one is an old or a wrong file.
pub fn check_extends(old: &str, new: &str) -> anyhow::Result<()> {
    let mut new = entries(new);
    if entries(old).any(|line| new.next() != Some(line)) {
        anyhow::bail!(
            "the DID log does not continue the one the provider has; export the current log"
        );
    }
    Ok(())
}

/// Replace the served log, whole or not at all.
pub fn install(data_dir: &Path, log: &str) -> anyhow::Result<PathBuf> {
    let path = log_file(data_dir);
    let next = path.with_extension("jsonl.new");
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)
            .map_err(|e| anyhow::anyhow!("create {}: {e}", dir.display()))?;
    }
    std::fs::write(&next, log).map_err(|e| anyhow::anyhow!("write {}: {e}", next.display()))?;
    std::fs::rename(&next, &path)
        .map_err(|e| anyhow::anyhow!("replace {}: {e}", path.display()))?;
    Ok(path)
}

#[cfg(test)]
mod tests;
