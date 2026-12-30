//! Give the DID of a DID-hosting node this VTA manages the services wallet
//! sign-in needs, when its published document lacks them.
//!
//! A wallet reading a sign-in trigger link (`auth/oob`, contract C4) resolves
//! the node's DID and needs a `TrustTaskHTTPS` base and a `SignInPortal`
//! (VTI-LNK-102). A node whose DID this VTA minted from `did-host-didcomm` or
//! `did-host-tsp` before those templates advertised them has neither, and the
//! wallet says "This code can't be used". The node cannot fix its own
//! document: this VTA holds the update keys and rotates them on every
//! version. So this VTA does, adding exactly what DID hosting's own readiness
//! check (`did-hosting-control`'s `sign_in_readiness`) expects:
//!
//! - `#trust-tasks`, `TrustTaskHTTPS`, `"<origin>/api"` (https, or loopback
//!   http for a development node);
//! - `#sign-in-portal`, `SignInPortal`, `"<origin>/login"` (https only).
//!
//! ## Which DIDs
//!
//! A DID record does not say which template it was rendered from, and the
//! document cannot say either: `did-host-didcomm` renders exactly the shape of
//! `ai-agent` (`#key-0`, `#key-1`, `#tsp`, `#vta-didcomm`, the same
//! `@context`). Adding a portal to an agent's DID would claim a console that
//! does not exist. So the marker is not the shape but the registration: a DID
//! is a DID-hosting node's own DID when it is the `did` of a hosting server
//! this VTA has registered (`vta webvh add-server --did <node-did>`), and it is
//! upgraded only when it is also **published on that same server** — the node
//! serves it, so the DID's host is the node's origin, which is where the
//! console is. A node DID published on another server (a remote publication
//! target) is skipped with a warning: its host is not the node's origin, and
//! nothing stored says what is.
//!
//! A serverless node DID is skipped with a warning too: this VTA does not
//! publish it, so an unattended update would only leave a local head someone
//! must copy to the host by hand.
//!
//! ## What it changes
//!
//! Only missing entries are appended. Keys, parameters and every other
//! service are left as they are; an entry of the right type at the wrong
//! endpoint, or an id taken by another type, is never replaced — it is logged
//! for the operator. The new version goes through the ordinary update path
//! (`update_did_webvh`, what `vta/webvh/dids/update` runs), so update-key
//! rotation, pre-rotation commitments and the publish to the host happen as
//! for any update.
//!
//! ## Authority
//!
//! No caller exists: this VTA acts on records it manages, on its own
//! initiative. It does so under [`InternalAuthority`] claims scoped to the
//! DID's context alone, whose subject (`internal:did-host-sign-in`) is what the
//! audit trail records as the actor (VTI-AUD-002). The Trust Task layer's
//! approval and step-up policy governs requests that arrive over the
//! operation surface; this pass is not one, and needs no interactive
//! approval. The operator's consent is the configuration switch
//! `[dids] did_host_sign_in_services` (default on).
//!
//! ## Concurrency
//!
//! The patched document is pinned to the version it was built from
//! (`expected_version_id`), which the update path checks under its per-DID
//! lock: if anything else appended in between, the update is refused, the
//! document is read again and the plan rebuilt. A second replica or a restart
//! finds the services present and does nothing.

use serde_json::{Value, json};
use tracing::{info, warn};
use vta_sdk::webvh::{WebvhDidRecord, WebvhServerRecord};

use super::{
    Commit, UpdateDidWebvhError, UpdateDidWebvhOptions, WebvhDeps,
    update_did_webvh_reporting_commit,
};
use crate::error::AppError;
use crate::operations::internal_authority::InternalAuthority;
use crate::webvh_store;

/// The purpose tag of this pass's authority; the audit actor is
/// `internal:did-host-sign-in`.
pub const PURPOSE: &str = "did-host-sign-in";

/// The label the update carries (`did.update:<label>` in the audit trail).
const UPDATE_LABEL: &str = "did-host-sign-in-services";

/// The audit action recording what this pass added, or why it failed.
const AUDIT_ACTION: &str = "did.sign-in-services.add";

/// The channel recorded on the audit rows and log lines.
const CHANNEL: &str = "maintenance";

/// `server_id` of a DID this VTA does not publish.
const SERVERLESS: &str = "serverless";

/// How many times a plan is rebuilt after the DID moved under it.
const MAX_ATTEMPTS: usize = 3;

/// A service wallet sign-in reads on the node's DID document.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignInService {
    TrustTaskHttps,
    SignInPortal,
}

impl SignInService {
    /// The service `type`.
    pub fn type_name(self) -> &'static str {
        match self {
            Self::TrustTaskHttps => vta_sdk::protocol::matching::TRUST_TASK_HTTPS_SERVICE_TYPE,
            Self::SignInPortal => vta_sdk::did_templates::SIGN_IN_PORTAL_SERVICE_TYPE,
        }
    }

    /// The `id` fragment DID hosting gives it.
    fn fragment(self) -> &'static str {
        match self {
            Self::TrustTaskHttps => "#trust-tasks",
            Self::SignInPortal => "#sign-in-portal",
        }
    }

    /// The endpoint path off the node's origin.
    fn path(self) -> &'static str {
        match self {
            Self::TrustTaskHttps => "/api",
            Self::SignInPortal => "/login",
        }
    }
}

/// An entry that is there but not what sign-in needs. Kept, never replaced.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WrongEntry {
    pub service: SignInService,
    /// What is wrong, in words, for the log.
    pub detail: String,
}

/// What the document needs, read off the document alone.
#[derive(Clone, Debug, PartialEq)]
pub struct SignInPlan {
    /// `scheme://host[:port]` of the node, from the DID.
    pub origin: String,
    /// The entries to append, in order.
    pub additions: Vec<Value>,
    /// What each addition is.
    pub added: Vec<SignInService>,
    /// Entries present but wrong, which this pass leaves alone.
    pub wrong: Vec<WrongEntry>,
}

/// What the pass did with one node DID.
#[derive(Clone, Debug, PartialEq)]
pub enum Outcome {
    /// A new version was published adding these services.
    Added {
        services: Vec<SignInService>,
        version_id: String,
    },
    /// Dry run: these services would be added.
    WouldAdd { services: Vec<SignInService> },
    /// Nothing to add (present, or present but wrong — see `wrong`).
    NothingToAdd,
    /// Not upgraded, and why.
    Skipped(String),
    /// The update failed; the next pass tries again.
    Failed(String),
}

/// One node DID's result.
#[derive(Clone, Debug, PartialEq)]
pub struct DidOutcome {
    pub did: String,
    pub outcome: Outcome,
    /// Entries present but wrong, left as they are.
    pub wrong: Vec<WrongEntry>,
}

/// The node's origin from a `did:webvh:<scid>:<host>[:<path>…]` identifier:
/// `https://<host>`, or `http://<host>` for a loopback host (a development
/// node, which did:webvh resolves over plain http). A percent-encoded port
/// (`%3A`) is decoded. `None` for anything else.
pub fn origin_of_webvh_did(did: &str) -> Option<String> {
    let rest = did.strip_prefix("did:webvh:")?;
    let host = rest.split(':').nth(1)?;
    if host.is_empty() {
        return None;
    }
    let host = host.replace("%3A", ":").replace("%3a", ":");
    let parsed = url::Url::parse(&format!("https://{host}")).ok()?;
    let is_loopback = parsed
        .host()
        .is_some_and(|h| vta_sdk::protocol::matching::is_loopback_host(&h));
    let url = if is_loopback {
        url::Url::parse(&format!("http://{host}")).ok()?
    } else {
        parsed
    };
    // A host with a path, query or userinfo smuggled in is not a host.
    if url.path() != "/"
        || url.query().is_some()
        || url.fragment().is_some()
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return None;
    }
    let origin = url.origin();
    origin.is_tuple().then(|| origin.ascii_serialization())
}

/// The `type` of a service as a list (a string or an array of strings).
fn types_of(service: &Value) -> Vec<&str> {
    match service.get("type") {
        Some(Value::String(t)) => vec![t.as_str()],
        Some(Value::Array(ts)) => ts.iter().filter_map(Value::as_str).collect(),
        _ => Vec::new(),
    }
}

/// The endpoint URI of a service: a string, or an object's `uri`.
fn endpoint_uri(service: &Value) -> Option<&str> {
    match service.get("serviceEndpoint")? {
        Value::String(s) => Some(s.as_str()),
        Value::Object(m) => m.get("uri").and_then(Value::as_str),
        _ => None,
    }
}

fn origin_of_url(uri: &str) -> Option<String> {
    let origin = url::Url::parse(uri).ok()?.origin();
    origin.is_tuple().then(|| origin.ascii_serialization())
}

/// Whether `service`'s endpoint is what sign-in at `origin` needs — the rule
/// DID hosting's readiness check applies: the Trust-Task base is exactly
/// `<origin>/api`; a portal is any page on `origin`.
fn accepts(kind: SignInService, service: &Value, origin: &str) -> bool {
    let Some(uri) = endpoint_uri(service) else {
        return false;
    };
    if !vta_sdk::protocol::matching::is_https_or_loopback(uri) {
        return false;
    }
    match kind {
        SignInService::TrustTaskHttps => {
            uri.trim_end_matches('/') == format!("{origin}{}", kind.path())
        }
        SignInService::SignInPortal => {
            uri.starts_with("https://") && origin_of_url(uri).as_deref() == Some(origin)
        }
    }
}

/// What `doc`, the current document of the node DID `did`, needs added.
///
/// Pure: reads the document, decides, builds the entries. Never proposes
/// replacing anything.
///
/// # Errors
///
/// A description when no origin can be read off `did`.
pub fn plan_sign_in_services(doc: &Value, did: &str) -> Result<SignInPlan, String> {
    let origin =
        origin_of_webvh_did(did).ok_or_else(|| format!("no https origin in the DID {did}"))?;
    let services: &[Value] = doc
        .get("service")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default();

    let mut plan = SignInPlan {
        origin: origin.clone(),
        additions: Vec::new(),
        added: Vec::new(),
        wrong: Vec::new(),
    };
    for kind in [SignInService::TrustTaskHttps, SignInService::SignInPortal] {
        // Only https gets a portal: a wallet will not sign in to plain http.
        if kind == SignInService::SignInPortal && !origin.starts_with("https://") {
            continue;
        }
        let of_type: Vec<&Value> = services
            .iter()
            .filter(|s| types_of(s).contains(&kind.type_name()))
            .collect();
        if of_type.iter().any(|s| accepts(kind, s, &origin)) {
            continue;
        }
        if let Some(first) = of_type.first() {
            plan.wrong.push(WrongEntry {
                service: kind,
                detail: format!(
                    "{} points at {:?}; wallet sign-in needs {:?}",
                    kind.type_name(),
                    endpoint_uri(first).unwrap_or("(no endpoint)"),
                    format!("{origin}{}", kind.path()),
                ),
            });
            continue;
        }
        let id = format!("{did}{}", kind.fragment());
        if let Some(same_id) = services
            .iter()
            .find(|s| s.get("id").and_then(Value::as_str) == Some(id.as_str()))
        {
            // Appending would publish two services with one id.
            plan.wrong.push(WrongEntry {
                service: kind,
                detail: format!(
                    "the {} service has type {:?}, not {}",
                    kind.fragment(),
                    types_of(same_id).join(", "),
                    kind.type_name(),
                ),
            });
            continue;
        }
        plan.additions.push(json!({
            "id": id,
            "type": kind.type_name(),
            "serviceEndpoint": format!("{origin}{}", kind.path()),
        }));
        plan.added.push(kind);
    }
    Ok(plan)
}

/// `doc` with `additions` appended to its `service` array (created when
/// absent). Nothing else changes.
fn with_services_appended(mut doc: Value, additions: &[Value]) -> Option<Value> {
    let obj = doc.as_object_mut()?;
    let services = obj
        .entry("service")
        .or_insert_with(|| Value::Array(Vec::new()));
    services.as_array_mut()?.extend(additions.iter().cloned());
    Some(doc)
}

/// The head `versionId` of a `did.jsonl`, and whether any entry deactivated
/// the DID.
fn head_of_log(did_log: &str) -> Result<(String, bool), String> {
    let mut head = None;
    let mut deactivated = false;
    for line in did_log.lines().filter(|l| !l.trim().is_empty()) {
        let entry: Value =
            serde_json::from_str(line).map_err(|e| format!("unreadable log entry: {e}"))?;
        if entry["parameters"]["deactivated"] == Value::Bool(true) {
            deactivated = true;
        }
        head = entry
            .get("versionId")
            .and_then(Value::as_str)
            .map(str::to_string);
    }
    head.map(|h| (h, deactivated))
        .ok_or_else(|| "the log has no entry".to_string())
}

/// Whether this pass may upgrade `record`: `Ok` for a hosting node's own DID
/// published on that node; `Err(Some(why))` for a node DID it must leave
/// (reported); `Err(None)` for a DID that is no hosting node's (not reported).
fn eligibility(
    record: &WebvhDidRecord,
    servers: &[WebvhServerRecord],
) -> Result<(), Option<String>> {
    let Some(identified) = servers.iter().find(|s| s.did == record.did) else {
        return Err(None);
    };
    if record.server_id == SERVERLESS {
        return Err(Some(format!(
            "it is the DID of hosting server `{}` but serverless here, so this VTA does not \
             publish it; attach it with `pnm did-mgmt dids register --did {} --server {}` \
             (or add the entries by hand)",
            identified.id, record.did, identified.id
        )));
    }
    if record.server_id != identified.id {
        return Err(Some(format!(
            "it is the DID of hosting server `{}` but published on `{}`, so its host is not \
             that node's origin; add the entries by hand with the node's public URL",
            identified.id, record.server_id
        )));
    }
    Ok(())
}

/// Find the DID-hosting node DIDs this VTA manages and add the wallet
/// sign-in services any of them lacks. See the module docs.
///
/// Returns one [`DidOutcome`] per node DID (a DID that is no hosting node's
/// is not reported). Per-DID failures are reported, never returned: the pass
/// goes on. `dry_run` plans and reports without publishing.
///
/// # Errors
///
/// Only when the records themselves cannot be read.
pub async fn ensure_did_host_sign_in_services(
    deps: &WebvhDeps<'_>,
    vta_did: Option<&str>,
    dry_run: bool,
) -> Result<Vec<DidOutcome>, AppError> {
    let servers = webvh_store::list_servers(deps.webvh_ks).await?;
    if servers.is_empty() {
        return Ok(Vec::new());
    }
    let mut outcomes = Vec::new();
    for record in webvh_store::list_dids(deps.webvh_ks).await? {
        match eligibility(&record, &servers) {
            Err(None) => continue,
            Err(Some(reason)) => {
                warn!(did = %record.did, "wallet sign-in services not added: {reason}");
                outcomes.push(DidOutcome {
                    did: record.did,
                    outcome: Outcome::Skipped(reason),
                    wrong: Vec::new(),
                });
                continue;
            }
            Ok(()) => {}
        }
        let outcome = upgrade_one(deps, vta_did, &record, dry_run).await;
        outcomes.push(outcome);
    }
    Ok(outcomes)
}

async fn upgrade_one(
    deps: &WebvhDeps<'_>,
    vta_did: Option<&str>,
    record: &WebvhDidRecord,
    dry_run: bool,
) -> DidOutcome {
    let did = record.did.clone();
    let report = |outcome, wrong| DidOutcome {
        did: did.clone(),
        outcome,
        wrong,
    };
    let mut wrong = Vec::new();
    for _ in 0..MAX_ATTEMPTS {
        // Read afresh on every attempt: a conflict means the DID moved.
        let did_log = match webvh_store::get_did_log(deps.webvh_ks, &record.did).await {
            Ok(Some(log)) => log,
            Ok(None) => return report(Outcome::Skipped("no log is stored".into()), wrong),
            Err(e) => return report(Outcome::Failed(format!("read the log: {e}")), wrong),
        };
        let (head, deactivated) = match head_of_log(&did_log) {
            Ok(h) => h,
            Err(e) => return report(Outcome::Failed(e), wrong),
        };
        if deactivated {
            return report(Outcome::Skipped("the DID is deactivated".into()), wrong);
        }
        let document =
            match crate::operations::protocol::document::current_document_from_log(&did_log) {
                Ok(d) => d,
                Err(e) => return report(Outcome::Failed(format!("read the document: {e}")), wrong),
            };
        let plan = match plan_sign_in_services(&document, &record.did) {
            Ok(p) => p,
            Err(e) => return report(Outcome::Skipped(e), wrong),
        };
        for w in &plan.wrong {
            warn!(
                did = %record.did,
                service = w.service.type_name(),
                "wallet sign-in: {}; left as it is — fix it with \
                 `pnm did-mgmt dids edit --did {}`",
                w.detail,
                record.did,
            );
        }
        wrong = plan.wrong.clone();
        if plan.additions.is_empty() {
            return report(Outcome::NothingToAdd, wrong);
        }
        if dry_run {
            return report(
                Outcome::WouldAdd {
                    services: plan.added,
                },
                wrong,
            );
        }
        let Some(patched) = with_services_appended(document, &plan.additions) else {
            return report(
                Outcome::Failed("the document is not a JSON object".into()),
                wrong,
            );
        };
        let Some(auth) = InternalAuthority::new(PURPOSE).context_admin_claims(&record.context_id)
        else {
            return report(
                Outcome::Skipped("the DID record names no context".into()),
                wrong,
            );
        };
        let opts = UpdateDidWebvhOptions {
            document: Some(patched),
            label: Some(UPDATE_LABEL.to_string()),
            expected_version_id: Some(head.clone()),
            ..Default::default()
        };
        let added: Vec<&str> = plan.added.iter().map(|s| s.type_name()).collect();
        let resource = record.did.as_str();
        match update_did_webvh_reporting_commit(deps, &auth, &record.scid, opts, vta_did, CHANNEL)
            .await
        {
            Ok(result) => {
                info!(
                    did = %record.did,
                    added = ?added,
                    origin = %plan.origin,
                    version_id = %result.new_version_id,
                    "wallet sign-in services added to a DID-hosting node's DID"
                );
                vta_audit::record_with_detail_best_effort(
                    deps.audit,
                    AUDIT_ACTION,
                    &auth.did,
                    Some(resource),
                    "success",
                    Some(CHANNEL),
                    Some(&record.context_id),
                    Some(&format!(
                        "added {} at {}; version {}",
                        added.join(", "),
                        plan.origin,
                        result.new_version_id
                    )),
                )
                .await;
                return report(
                    Outcome::Added {
                        services: plan.added,
                        version_id: result.new_version_id,
                    },
                    wrong,
                );
            }
            // The DID moved between the read and the update: read again.
            Err((UpdateDidWebvhError::Conflict(_), Commit::NotCommitted)) => continue,
            Err((e, commit)) => {
                let error = match commit {
                    Commit::Committed => format!(
                        "the new version was written here but not confirmed at the host \
                         ({e}); the next update of this DID publishes it again"
                    ),
                    Commit::NotCommitted => e.to_string(),
                };
                warn!(
                    did = %record.did,
                    added = ?added,
                    "wallet sign-in services not added: {error}"
                );
                vta_audit::record_with_detail_best_effort(
                    deps.audit,
                    AUDIT_ACTION,
                    &auth.did,
                    Some(resource),
                    "failure",
                    Some(CHANNEL),
                    Some(&record.context_id),
                    Some(&error),
                )
                .await;
                return report(Outcome::Failed(error), wrong);
            }
        }
    }
    report(
        Outcome::Failed(
            "the DID kept changing while this pass ran; the next pass tries again".into(),
        ),
        wrong,
    )
}

/// One pass as a running VTA makes it: nothing at all when
/// `[dids] did_host_sign_in_services` is off (`None`).
///
/// # Errors
///
/// As [`ensure_did_host_sign_in_services`].
pub async fn run_configured_pass(
    config: &crate::config::AppConfig,
    deps: &WebvhDeps<'_>,
) -> Result<Option<Vec<DidOutcome>>, AppError> {
    if !config.dids.did_host_sign_in_services {
        return Ok(None);
    }
    ensure_did_host_sign_in_services(deps, config.vta_did.as_deref(), false)
        .await
        .map(Some)
}

/// How long after start the first pass runs, so the mediator session and
/// resolver this VTA publishes through are up.
const FIRST_PASS_DELAY: std::time::Duration = std::time::Duration::from_secs(30);

/// How often a running VTA checks again.
const PASS_EVERY: std::time::Duration = std::time::Duration::from_secs(24 * 60 * 60);

/// Run the pass shortly after start and about daily, until shutdown.
///
/// Reads `[dids] did_host_sign_in_services` before every pass, so turning it
/// off takes effect without a restart. A VTA with no DID resolver configured
/// cannot publish and does nothing.
pub fn spawn(
    state: crate::server::AppState,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut wait = FIRST_PASS_DELAY;
        loop {
            tokio::select! {
                _ = shutdown.changed() => return,
                () = tokio::time::sleep(wait) => {}
            }
            wait = PASS_EVERY;
            let Some(resolver) = state.did_resolver.as_ref() else {
                return;
            };
            // A snapshot: the pass publishes over the network, and the
            // configuration lock is not held across that.
            let config = state.config.read().await.clone();
            let deps = WebvhDeps::from_app_state(&state, resolver);
            if let Err(e) = run_configured_pass(&config, &deps).await {
                warn!(error = %e, "wallet sign-in services pass could not read the DID records");
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const DID: &str = "did:webvh:QmPac4MZ8ghMoGQyAD32JFFxMXunF4HVZgiuWfaqtusNjj:dids-orbis.ic3.dev";

    /// The `did-host-didcomm` document the `dids-orbis.ic3.dev` node was
    /// minted with: transports only.
    fn didcomm_node_doc() -> Value {
        json!({
            "id": DID,
            "service": [
                { "id": format!("{DID}#tsp"), "type": "TSPTransport",
                  "serviceEndpoint": "did:webvh:QmMED:mediator.example" },
                { "id": format!("{DID}#vta-didcomm"), "type": "DIDCommMessaging",
                  "serviceEndpoint": [{ "accept": ["didcomm/v2"], "uri": "did:webvh:QmMED:mediator.example" }] },
            ]
        })
    }

    #[test]
    fn the_origin_is_the_did_host() {
        assert_eq!(
            origin_of_webvh_did(DID).as_deref(),
            Some("https://dids-orbis.ic3.dev")
        );
        assert_eq!(
            origin_of_webvh_did("did:webvh:QmX:Host.Example.com%3A8443:dids:node").as_deref(),
            Some("https://host.example.com:8443")
        );
        assert_eq!(
            origin_of_webvh_did("did:webvh:QmX:localhost%3A8534").as_deref(),
            Some("http://localhost:8534")
        );
        for bad in [
            "did:web:example.com",
            "did:webvh:QmX",
            "did:webvh:QmX:",
            "did:webvh:QmX:a@b",
        ] {
            assert_eq!(origin_of_webvh_did(bad), None, "{bad}");
        }
    }

    #[test]
    fn a_node_doc_missing_both_gets_exactly_what_did_hosting_expects() {
        let plan = plan_sign_in_services(&didcomm_node_doc(), DID).unwrap();
        assert_eq!(
            plan.additions,
            vec![
                json!({ "id": format!("{DID}#trust-tasks"), "type": "TrustTaskHTTPS",
                        "serviceEndpoint": "https://dids-orbis.ic3.dev/api" }),
                json!({ "id": format!("{DID}#sign-in-portal"), "type": "SignInPortal",
                        "serviceEndpoint": "https://dids-orbis.ic3.dev/login" }),
            ]
        );
        assert!(plan.wrong.is_empty());

        // Appending changes nothing else.
        let before = didcomm_node_doc();
        let after = with_services_appended(before.clone(), &plan.additions).unwrap();
        assert_eq!(after["service"][0], before["service"][0]);
        assert_eq!(after["service"][1], before["service"][1]);
        assert_eq!(after["service"].as_array().unwrap().len(), 4);
        assert_eq!(after["id"], before["id"]);
    }

    #[test]
    fn only_the_missing_one_is_added() {
        let mut doc = didcomm_node_doc();
        doc["service"].as_array_mut().unwrap().push(json!({
            "id": format!("{DID}#trust-tasks"), "type": "TrustTaskHTTPS",
            "serviceEndpoint": "https://dids-orbis.ic3.dev/api/"
        }));
        let plan = plan_sign_in_services(&doc, DID).unwrap();
        assert_eq!(plan.added, vec![SignInService::SignInPortal]);
    }

    #[test]
    fn a_complete_doc_needs_nothing() {
        let plan = plan_sign_in_services(&didcomm_node_doc(), DID).unwrap();
        let doc = with_services_appended(didcomm_node_doc(), &plan.additions).unwrap();
        let again = plan_sign_in_services(&doc, DID).unwrap();
        assert!(
            again.additions.is_empty() && again.wrong.is_empty(),
            "{again:?}"
        );
    }

    #[test]
    fn a_wrong_entry_is_kept_and_reported_never_replaced_or_duplicated() {
        let mut doc = didcomm_node_doc();
        let services = doc["service"].as_array_mut().unwrap();
        // A portal on another origin, and the `#trust-tasks` id taken by
        // another type.
        services.push(
            json!({ "id": format!("{DID}#sign-in-portal"), "type": "SignInPortal",
                              "serviceEndpoint": "https://elsewhere.example/login" }),
        );
        services.push(
            json!({ "id": format!("{DID}#trust-tasks"), "type": "VTARest",
                              "serviceEndpoint": "https://dids-orbis.ic3.dev/api" }),
        );
        let plan = plan_sign_in_services(&doc, DID).unwrap();
        assert!(plan.additions.is_empty(), "{plan:?}");
        assert_eq!(
            plan.wrong.iter().map(|w| w.service).collect::<Vec<_>>(),
            vec![SignInService::TrustTaskHttps, SignInService::SignInPortal]
        );
    }

    #[test]
    fn a_loopback_node_gets_a_trust_task_base_and_no_portal() {
        let did = "did:webvh:QmX:localhost%3A8534";
        let plan = plan_sign_in_services(&json!({ "id": did }), did).unwrap();
        assert_eq!(plan.added, vec![SignInService::TrustTaskHttps]);
        assert_eq!(
            plan.additions[0]["serviceEndpoint"],
            "http://localhost:8534/api"
        );
    }

    #[test]
    fn deactivation_anywhere_in_the_log_is_seen() {
        let log = "{\"versionId\":\"1-a\",\"parameters\":{}}\n\
                   {\"versionId\":\"2-b\",\"parameters\":{\"deactivated\":true}}\n";
        assert_eq!(head_of_log(log).unwrap(), ("2-b".to_string(), true));
        let log = "{\"versionId\":\"1-a\",\"parameters\":{}}\n";
        assert_eq!(head_of_log(log).unwrap(), ("1-a".to_string(), false));
    }

    fn record(did: &str, server_id: &str) -> WebvhDidRecord {
        let now = crate::clock::now();
        WebvhDidRecord {
            did: did.into(),
            server_id: server_id.into(),
            mnemonic: ".well-known".into(),
            scid: "QmX".into(),
            context_id: "ops".into(),
            portable: true,
            log_entry_count: 1,
            pre_rotation_count: 0,
            next_fragment_id: 2,
            created_at: now,
            updated_at: now,
        }
    }

    fn server(id: &str, did: &str) -> WebvhServerRecord {
        let now = crate::clock::now();
        WebvhServerRecord {
            id: id.into(),
            did: did.into(),
            label: None,
            created_at: now,
            updated_at: now,
        }
    }

    // ─── Through the real update path ────────────────────────────────
    //
    // A hosted publish needs a live hosting server, so these drive
    // `upgrade_one` on a serverless record: everything up to and including
    // the signed, stored new version is the same path; the publish step is
    // the update path's own, covered by its tests.

    use std::sync::Arc;
    use std::time::Duration;

    use affinidi_did_resolver_cache_sdk::{DIDCacheClient, config::DIDCacheConfigBuilder};

    use crate::didcomm_bridge::DIDCommBridge;
    use crate::keys::seed_store::PlaintextSeedStore;
    use crate::operations::did_webvh::{
        CreateDidWebvhDeps, CreateDidWebvhParams, create_did_webvh,
    };
    use crate::test_support::{TestStore, open_test_store, test_app_config};

    const CTX: &str = "nodes";
    const MEDIATOR: &str = "did:webvh:QmMED:mediator.example.com";

    struct Fx {
        ts: TestStore,
        engine: crate::keys::engine::KeyEngine,
        resolver: DIDCacheClient,
        bridge: Arc<DIDCommBridge>,
    }

    impl Fx {
        async fn new() -> Self {
            let ts = open_test_store().await;
            let seed_store = PlaintextSeedStore::new(&ts.data_dir);
            crate::keys::seed_store::SeedStore::set(&seed_store, &[0xA5u8; 64])
                .await
                .unwrap();
            crate::keys::seeds::save_seed_record(
                &ts.keys_ks,
                &crate::keys::seeds::SeedRecord {
                    id: 0,
                    seed_hex: None,
                    seed_enc: None,
                    created_at: crate::clock::now(),
                    retired_at: None,
                },
            )
            .await
            .unwrap();
            crate::keys::seeds::set_active_seed_id(&ts.keys_ks, 0)
                .await
                .unwrap();
            crate::contexts::create_context(&ts.contexts_ks, CTX, "nodes")
                .await
                .unwrap();
            let engine = crate::keys::engine::KeyEngine::new(Arc::new(seed_store));
            let resolver = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
                .await
                .unwrap();
            Self {
                ts,
                engine,
                resolver,
                bridge: Arc::new(DIDCommBridge::placeholder()),
            }
        }

        fn deps(&self) -> WebvhDeps<'_> {
            WebvhDeps {
                approvers: Some(&self.ts.approvers),
                acl_ks: Some(&self.ts.acl_ks),
                keys_ks: &self.ts.keys_ks,
                imported_ks: &self.ts.imported_ks,
                contexts_ks: &self.ts.contexts_ks,
                webvh_ks: &self.ts.webvh_ks,
                plans_ks: &self.ts.dids_plans_ks,
                webs_ks: None,
                delete_cascade: None,
                audit: &self.ts.audit,
                key_engine: &self.engine,
                did_resolver: &self.resolver,
                didcomm_bridge: &self.bridge,
                #[cfg(feature = "tsp")]
                tsp: None,
            }
        }

        /// Mint a node DID at `url` from `template` exactly as an older VTA
        /// minted `did-host-didcomm` (no `URL` var, so no sign-in services),
        /// with pre-rotation on, as the template defaults it.
        async fn mint(&self, template: &str, url: &str) -> WebvhDidRecord {
            self.mint_with(template, url, &[]).await
        }

        async fn mint_with(
            &self,
            template: &str,
            url: &str,
            extra: &[(&str, Value)],
        ) -> WebvhDidRecord {
            let config = test_app_config(self.ts.data_dir.clone());
            let deps = CreateDidWebvhDeps {
                approvers: None,
                keys_ks: &self.ts.keys_ks,
                imported_ks: &self.ts.imported_ks,
                contexts_ks: &self.ts.contexts_ks,
                webvh_ks: &self.ts.webvh_ks,
                did_templates_ks: &self.ts.did_templates_ks,
                audit: &self.ts.audit,
                key_engine: &self.engine,
                config: &config,
                did_resolver: &self.resolver,
                didcomm_bridge: &self.bridge,
                acl_ks: None,
                #[cfg(feature = "tsp")]
                tsp: None,
            };
            let mut vars = std::collections::HashMap::new();
            vars.insert("MEDIATOR_DID".to_string(), json!(MEDIATOR));
            for (k, v) in extra {
                vars.insert((*k).to_string(), v.clone());
            }
            let created = create_did_webvh(
                &deps,
                &crate::test_support::admin_claims_for_context(CTX),
                CreateDidWebvhParams {
                    context_id: CTX.into(),
                    server_id: None,
                    url: Some(url.into()),
                    path_mode: Default::default(),
                    domain: None,
                    label: Some("node".into()),
                    portable: true,
                    add_mediator_service: false,
                    add_tsp_service: Some(false),
                    additional_services: None,
                    pre_rotation_count: 2,
                    did_document: None,
                    did_log: None,
                    set_primary: false,
                    pre_derived: None,
                    signing_key_id: None,
                    ka_key_id: None,
                    template: Some(template.into()),
                    template_context: None,
                    template_vars: vars,
                    is_vta_identity: false,
                    did_method: None,
                    scid_also_known_as: Some(false),
                },
                "test",
            )
            .await
            .expect("mint");
            // webvh versions need a strictly later second.
            tokio::time::sleep(Duration::from_millis(1100)).await;
            webvh_store::get_did(&self.ts.webvh_ks, &created.did)
                .await
                .unwrap()
                .unwrap()
        }

        async fn log(&self, did: &str) -> String {
            webvh_store::get_did_log(&self.ts.webvh_ks, did)
                .await
                .unwrap()
                .unwrap()
        }

        async fn document(&self, did: &str) -> Value {
            crate::operations::protocol::document::current_document_from_log(&self.log(did).await)
                .unwrap()
        }

        async fn audit_rows(&self, action: &str) -> Vec<Value> {
            self.ts
                .audit_ks
                .prefix_iter_raw("log:")
                .await
                .unwrap()
                .iter()
                .filter_map(|(_, v)| serde_json::from_slice::<Value>(v).ok())
                .filter(|e| e["action"] == action)
                .collect()
        }
    }

    #[tokio::test]
    async fn only_the_missing_entries_are_published_and_nothing_else_changes() {
        let fx = Fx::new().await;
        let record = fx
            .mint("did-host-didcomm", "https://node.example.com")
            .await;
        let before = fx.document(&record.did).await;
        assert_eq!(before["service"].as_array().unwrap().len(), 2, "{before}");

        let out = upgrade_one(&fx.deps(), None, &record, false).await;
        let Outcome::Added {
            services,
            version_id,
        } = &out.outcome
        else {
            panic!("{out:?}");
        };
        assert_eq!(
            services,
            &vec![SignInService::TrustTaskHttps, SignInService::SignInPortal]
        );
        assert!(version_id.starts_with("2-"), "{version_id}");

        let after = fx.document(&record.did).await;
        // Keys, relationships and the existing services are untouched; the
        // two entries are appended.
        for member in [
            "verificationMethod",
            "authentication",
            "assertionMethod",
            "keyAgreement",
            "@context",
        ] {
            assert_eq!(after[member], before[member], "{member} changed");
        }
        let svc = after["service"].as_array().unwrap();
        assert_eq!(svc[..2], before["service"].as_array().unwrap()[..]);
        assert_eq!(
            svc[2..],
            [
                json!({ "id": format!("{}#trust-tasks", record.did), "type": "TrustTaskHTTPS",
                        "serviceEndpoint": "https://node.example.com/api" }),
                json!({ "id": format!("{}#sign-in-portal", record.did), "type": "SignInPortal",
                        "serviceEndpoint": "https://node.example.com/login" }),
            ]
        );
        // The chain is valid, pre-rotation honoured.
        crate::operations::did_webvh::state_from_jsonl_pub(&fx.log(&record.did).await)
            .expect("chain validates");

        // Audited, under this VTA's own maintenance identity.
        let added = fx.audit_rows(AUDIT_ACTION).await;
        assert_eq!(added.len(), 1, "{added:?}");
        assert_eq!(added[0]["actor"], "internal:did-host-sign-in");
        assert_eq!(added[0]["outcome"], "success");
        let update = fx.audit_rows("did.update:did-host-sign-in-services").await;
        assert_eq!(update.len(), 1, "{update:?}");
        assert_eq!(update[0]["actor"], "internal:did-host-sign-in");

        // Idempotent: a second pass finds them and publishes nothing.
        let again = upgrade_one(&fx.deps(), None, &record, false).await;
        assert_eq!(again.outcome, Outcome::NothingToAdd);
        assert_eq!(fx.log(&record.did).await.lines().count(), 2);
    }

    #[tokio::test]
    async fn a_wrong_entry_is_kept_and_only_the_other_is_added() {
        let fx = Fx::new().await;
        // A node published with a `TrustTaskHTTPS` that is not
        // `<origin>/api` (a by-hand edit, or a template from before the base
        // moved to the origin) and no portal.
        let url = "https://node.example.com/dids";
        let record = fx
            .mint_with(
                "did-host-http",
                url,
                &[
                    ("URL", json!(url)),
                    (
                        "SERVICE_TRUST_TASKS",
                        json!({ "id": "{DID}#trust-tasks", "type": "TrustTaskHTTPS",
                                "serviceEndpoint": "https://node.example.com/dids/api" }),
                    ),
                    ("SERVICE_SIGN_IN_PORTAL", Value::Null),
                ],
            )
            .await;
        let before = fx.document(&record.did).await;
        let had_portal = before["service"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["type"] == "SignInPortal");
        assert!(!had_portal, "{before}");

        let out = upgrade_one(&fx.deps(), None, &record, false).await;
        assert!(
            matches!(&out.outcome, Outcome::Added { services, .. }
                if services == &vec![SignInService::SignInPortal]),
            "{out:?}"
        );
        assert_eq!(
            out.wrong.iter().map(|w| w.service).collect::<Vec<_>>(),
            vec![SignInService::TrustTaskHttps]
        );
        let after = fx.document(&record.did).await;
        let tt: Vec<&Value> = after["service"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|s| s["type"] == "TrustTaskHTTPS")
            .collect();
        assert_eq!(tt.len(), 1, "never duplicated: {after}");
        assert_eq!(
            tt[0]["serviceEndpoint"],
            "https://node.example.com/dids/api"
        );
    }

    #[tokio::test]
    async fn a_dry_run_publishes_nothing() {
        let fx = Fx::new().await;
        let record = fx.mint("did-host-tsp", "https://node.example.com").await;
        let out = upgrade_one(&fx.deps(), None, &record, true).await;
        assert!(matches!(out.outcome, Outcome::WouldAdd { .. }), "{out:?}");
        assert_eq!(fx.log(&record.did).await.lines().count(), 1);
    }

    #[tokio::test]
    async fn dids_that_are_no_registered_node_or_not_published_by_it_are_untouched() {
        let fx = Fx::new().await;
        // `ai-agent` renders the very shape of `did-host-didcomm`: the shape
        // alone must not make it a node.
        let agent = fx.mint("ai-agent", "https://agents.example.com").await;
        let node = fx
            .mint("did-host-didcomm", "https://node.example.com")
            .await;
        // The node is registered as a hosting server, but its DID is
        // serverless here: this VTA would not publish the new version.
        webvh_store::store_server(&fx.ts.webvh_ks, &server("node", &node.did))
            .await
            .unwrap();

        let outcomes = ensure_did_host_sign_in_services(&fx.deps(), None, false)
            .await
            .unwrap();
        assert_eq!(outcomes.len(), 1, "{outcomes:?}");
        assert_eq!(outcomes[0].did, node.did);
        assert!(
            matches!(outcomes[0].outcome, Outcome::Skipped(_)),
            "{outcomes:?}"
        );
        assert_eq!(fx.log(&agent.did).await.lines().count(), 1);
        assert_eq!(fx.log(&node.did).await.lines().count(), 1);
    }

    #[tokio::test]
    async fn switched_off_nothing_happens() {
        let fx = Fx::new().await;
        let node = fx
            .mint("did-host-didcomm", "https://node.example.com")
            .await;
        webvh_store::store_server(&fx.ts.webvh_ks, &server("node", &node.did))
            .await
            .unwrap();
        let mut config = test_app_config(fx.ts.data_dir.clone());
        config.dids.did_host_sign_in_services = false;
        assert_eq!(
            run_configured_pass(&config, &fx.deps()).await.unwrap(),
            None
        );
        assert_eq!(fx.log(&node.did).await.lines().count(), 1);

        // On by default.
        let config = test_app_config(fx.ts.data_dir.clone());
        assert!(config.dids.did_host_sign_in_services);
        assert!(
            run_configured_pass(&config, &fx.deps())
                .await
                .unwrap()
                .is_some()
        );
    }

    #[tokio::test]
    async fn a_deactivated_did_is_skipped() {
        let fx = Fx::new().await;
        let record = fx
            .mint("did-host-didcomm", "https://node.example.com")
            .await;
        // Mark the stored head deactivated, as a deactivation entry would.
        let log = fx.log(&record.did).await;
        let mut entry: Value = serde_json::from_str(log.lines().next().unwrap()).unwrap();
        entry["parameters"]["deactivated"] = json!(true);
        webvh_store::store_did_log(&fx.ts.webvh_ks, &record.did, &entry.to_string())
            .await
            .unwrap();
        let out = upgrade_one(&fx.deps(), None, &record, false).await;
        assert!(matches!(out.outcome, Outcome::Skipped(_)), "{out:?}");
    }

    #[test]
    fn only_a_node_did_published_on_its_own_node_is_eligible() {
        let servers = [
            server("orbis", DID),
            server("storm", "did:webvh:QmS:webvh.storm.ws"),
        ];
        assert_eq!(eligibility(&record(DID, "orbis"), &servers), Ok(()));
        // Not any hosting node's DID: not reported at all.
        assert_eq!(
            eligibility(
                &record("did:webvh:QmA:webvh.storm.ws:agent", "storm"),
                &servers
            ),
            Err(None)
        );
        // A node DID this VTA does not publish, or publishes elsewhere.
        assert!(matches!(
            eligibility(&record(DID, "serverless"), &servers),
            Err(Some(_))
        ));
        assert!(matches!(
            eligibility(&record(DID, "storm"), &servers),
            Err(Some(_))
        ));
    }
}
