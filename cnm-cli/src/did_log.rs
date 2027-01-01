//! `cnm did-log install` — hand a self-hosted community a new log for its own
//! DID (`did-management/did/register/0.1`, Keyring VTI-35).
//!
//! A community whose DID is `did:webvh:<scid>:<host>` serves its own
//! `did.jsonl`, but the VTA holds the keys that extend it and cannot reach the
//! community's copy. So after the VTA appends an entry — `pnm did-mgmt dids
//! edit` adding a transport, say — the operator fetches the log and delivers
//! it here. The community verifies it before serving it, so a log its key
//! holder did not sign is refused whoever delivers it.
//!
//! A community on a DID host needs none of this: the VTA publishes each new
//! entry to the host itself.

use std::path::{Path, PathBuf};
use vta_cli_common::render::shown;

use clap::Subcommand;
use vta_cli_common::render::{BOLD, DIM, GREEN, RESET};
use vta_sdk::protocol::matching::is_loopback_host;
use vta_sdk::session::TransportChoice;
use vtc_client::did_register::v0_1 as register;

use crate::vtc::{self, VtcTarget};

type CliResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

#[derive(Subcommand)]
pub enum DidLogCommands {
    /// Deliver the community DID's complete log, for it to verify and serve.
    ///
    /// Fetch the log from the VTA holding the DID's keys first:
    ///   pnm did-mgmt dids get-log <community-did> --out did.jsonl
    ///
    /// This authenticates to the community as this community profile's own DID,
    /// which needs a super-admin entry in the VTC's ACL (`vtc acl` on the VTC
    /// host). The community's URL is `https://<host>/v1` from its DID, or `http`
    /// for one on this machine whose document says so; pass `--url` before the
    /// subcommand to override it.
    Install {
        /// The complete did.jsonl — every entry from the first.
        #[arg(long)]
        file: PathBuf,
    },
}

pub async fn run(
    command: DidLogCommands,
    keyring_key: &str,
    url: Option<&str>,
    transport: TransportChoice,
) -> CliResult {
    match command {
        DidLogCommands::Install { file } => cmd_install(keyring_key, url, &file, transport).await,
    }
}

/// The DID a log is for, and its document: the `state` of its last entry.
fn log_did(log: &str) -> Option<(String, serde_json::Value)> {
    let last = log.lines().rev().find(|l| !l.trim().is_empty())?;
    let mut entry: serde_json::Value = serde_json::from_str(last).ok()?;
    let document = entry["state"].take();
    Some((document["id"].as_str()?.to_string(), document))
}

/// `https://<host>/v1` for a root `did:webvh:<scid>:<host>` — the REST base a
/// self-hosted community serves (the `vtc-host` template's default). `None`
/// for a DID with a path: a DID host publishes that one.
///
/// A community on this machine may serve plain `http`. Its API is called so only where
/// `document` says it, for the very host and port the DID names.
fn community_api(did: &str, document: &serde_json::Value) -> Option<String> {
    let rest = did.strip_prefix("did:webvh:")?;
    let parts: Vec<&str> = rest.split(':').collect();
    let [scid, host] = parts.as_slice() else {
        return None;
    };
    if scid.is_empty() || host.is_empty() {
        return None;
    }
    let host = host.replace("%3A", ":").replace("%3a", ":");
    Some(loopback_http(&host, document).unwrap_or_else(|| format!("https://{host}/v1")))
}

/// The API base `document` advertises, if it is `http` on `host`, the loopback host and
/// port that the DID names.
fn loopback_http(host: &str, document: &serde_json::Value) -> Option<String> {
    let advertised = vtc_client::api_base_from_did_document(document)?;
    let (ours, theirs) = (
        // Read as `http` too, so that the port the DID names is compared as it is.
        url::Url::parse(&format!("http://{host}/")).ok()?,
        url::Url::parse(&advertised).ok()?,
    );
    let same = theirs.scheme() == "http"
        && is_loopback_host(&theirs.host()?)
        && theirs.host() == ours.host()
        && theirs.port() == ours.port()
        && theirs.username().is_empty()
        && theirs.password().is_none();
    same.then_some(advertised)
}

async fn cmd_install(
    keyring_key: &str,
    url: Option<&str>,
    file: &Path,
    transport: TransportChoice,
) -> CliResult {
    let log = std::fs::read_to_string(file).map_err(|e| format!("read {}: {e}", file.display()))?;
    let (did, document) = log_did(&log).ok_or_else(|| {
        format!(
            "{} is not a did:webvh log — its last line has no `state.id`",
            file.display()
        )
    })?;
    let base = match url {
        Some(u) => u.trim_end_matches('/').to_string(),
        None => community_api(&did, &document).ok_or_else(|| {
            format!(
                "{did} has a path, so a DID host publishes its log, and the VTA already sent \
                 the new entry there. There is nothing to install."
            )
        })?,
    };
    let payload: register::Payload = register::Payload::builder()
        .path(".well-known")
        .method("webvh")
        .did_data(register::PayloadDidData::String(
            log.parse()
                .map_err(|e| format!("{}: {e}", file.display()))?,
        ))
        .force(false)
        .try_into()
        .map_err(|e| format!("build the register request: {e}"))?;

    // Not the profile's VTA session: that is addressed to the *VTA*. The same
    // identity signs a `did/register` Trust Task addressed to the community —
    // the log's own DID — over the transport the community advertises.
    let target = VtcTarget {
        did: did.clone(),
        base,
    };
    let vtc = vtc::connect_for_tasks(keyring_key, &target, transport)
        .await?
        .client;
    let outcome = vtc.install_did_log(&payload).await;
    vtc.shutdown().await;
    let response = outcome.map_err(|e| {
        format!(
            "{e}\n\nThe community refuses a log that does not verify, is for another DID, or \
             drops or rewrites an entry it serves. Fetch the current log with \
             `pnm did-mgmt dids get-log {did} --out did.jsonl` and retry."
        )
    })?;
    let record = &response.record;
    println!("{GREEN}DID log installed.{RESET}");
    println!("  {BOLD}DID{RESET}        {did}", did = shown(&did));
    println!("  {BOLD}Entries{RESET}    {}", record.version_count);
    if let Some(url) = &record.did_url {
        println!("  {BOLD}Served at{RESET}  {url}", url = shown(url));
    }
    println!(
        "  {DIM}Served now, with no restart. Resolvers see the new version as their cache \
         expires.{RESET}"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::{community_api, log_did};

    fn advertising(api: &str) -> Value {
        json!({ "service": [{ "type": "VTCRest", "serviceEndpoint": api }] })
    }

    #[test]
    fn a_root_did_names_its_api_and_a_pathful_one_does_not() {
        let api = |did| community_api(did, &json!({}));
        assert_eq!(
            api("did:webvh:Qm:vtc.example.com").as_deref(),
            Some("https://vtc.example.com/v1")
        );
        assert_eq!(
            api("did:webvh:Qm:localhost%3A8100").as_deref(),
            Some("https://localhost:8100/v1")
        );
        assert_eq!(api("did:webvh:Qm:dids.example.com:vtc"), None);
    }

    #[test]
    fn a_community_on_this_machine_is_called_as_its_document_says() {
        const LOCAL: &str = "did:webvh:Qm:localhost%3A8100";
        let api = |did, says: &str| community_api(did, &advertising(says)).unwrap();
        assert_eq!(
            api(LOCAL, "http://localhost:8100/v1"),
            "http://localhost:8100/v1"
        );
        assert_eq!(
            api("did:webvh:Qm:localhost", "http://localhost/v1"),
            "http://localhost/v1"
        );
        // Never http for another host, whatever the document says, nor for another
        // address than the DID's.
        for (did, says) in [
            (LOCAL, "https://localhost:8100/v1"),
            (LOCAL, "http://localhost:9999/v1"),
            (LOCAL, "http://vtc.example.com/v1"),
            ("did:webvh:Qm:localhost%3A443", "http://localhost/v1"),
            ("did:webvh:Qm:localhost%3A443", "http://localhost:80/v1"),
            ("did:webvh:Qm:localhost", "http://localhost:443/v1"),
            (LOCAL, "http://user:pass@localhost:8100/v1"),
            ("did:webvh:Qm:vtc.example.com", "http://vtc.example.com/v1"),
            ("did:webvh:Qm:vtc.example.com", "http://localhost/v1"),
            (
                "did:webvh:Qm:localhost.example.com",
                "http://localhost.example.com/v1",
            ),
            ("did:webvh:Qm:192.168.1.5", "http://192.168.1.5/v1"),
        ] {
            let used = api(did, says);
            assert!(used.starts_with("https://"), "{did} {says}: {used}");
        }
    }

    #[test]
    fn the_log_names_its_did() {
        let log =
            "{\"state\":{\"id\":\"did:webvh:Qm:a\"}}\n{\"state\":{\"id\":\"did:webvh:Qm:b\"}}\n\n";
        assert_eq!(log_did(log).unwrap().0, "did:webvh:Qm:b");
        assert!(log_did("not json").is_none());
    }
}
