//! libFuzzer target for what an HCP agent client sends **before it has any
//! authority** (docs/05-design-notes/hcp.md §4.3): a sender with no ACL entry
//! is admitted on a zero-authority claim for `hcp/grants/request`,
//! `hcp/entries/query`, the `hcp/grants/revoked` acknowledgement and
//! `trust-task-discovery/0.4`, so their payloads are read before any grant or
//! person stands behind them.
//!
//! The input is the Trust Task document as received. Each is taken the way the
//! VTA takes it: [`vta_sdk::inbound::names_a_reply`]; the payload checked
//! against its pinned schema ([`vta_sdk::schema_cache::check_payload`]) and
//! parsed into the generated type; then, for a grant request, the consent
//! effects the person is shown are built from it
//! ([`vta_hcp::request::effects`], with the hold keyed by the document's own
//! `threadId` and `issuer`), and for a query, the presented token is hashed
//! ([`vta_hcp::AccessToken::presented`]) as the per-request check does.
//!
//! The invariant is totality: every input is accepted or refused with a typed
//! error, never a panic.
//!
//! Seed corpus: `seeds/hcp-admission/`.
#![no_main]

use libfuzzer_sys::fuzz_target;
use serde_json::Value;
use vta_hcp::model::{HoldKey, HoldRecord, HoldState};
use vta_hcp::wire::{entries_query, grants_request};
use vta_hcp::{AccessToken, HcpPolicy, Vid};
use vta_sdk::schema_cache::check_payload;

const GRANTS_REQUEST: &str = "https://trusttasks.org/spec/hcp/grants/request/0.2";
const ENTRIES_QUERY: &str = "https://trusttasks.org/spec/hcp/entries/query/0.1";

fuzz_target!(|data: &[u8]| {
    let Ok(doc) = serde_json::from_slice::<Value>(data) else {
        return;
    };
    let _ = vta_sdk::inbound::names_a_reply(&doc);
    let Some(type_uri) = doc.get("type").and_then(Value::as_str) else {
        return;
    };
    let payload = doc.get("payload").cloned().unwrap_or(Value::Null);
    let text = |member: &str| {
        doc.get(member)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned()
    };
    match type_uri.split('#').next().unwrap_or(type_uri) {
        GRANTS_REQUEST => {
            if check_payload::<grants_request::Payload>(&payload).is_err() {
                return;
            }
            let Ok(parsed) = serde_json::from_value::<grants_request::Payload>(payload) else {
                return;
            };
            let now = std::time::SystemTime::now();
            let hold = HoldRecord {
                key: HoldKey {
                    thread_id: text("threadId"),
                    issuer: Vid::new(text("issuer")),
                },
                payload_digest: String::new(),
                payload: parsed,
                received_at: now,
                expires_at: now,
                elect_by: None,
                state: HoldState::Pending,
            };
            let _ = vta_hcp::request::shown_client_name(&hold.key);
            let _ = vta_hcp::request::effects(&HcpPolicy::default(), &hold, None);
        }
        ENTRIES_QUERY => {
            if check_payload::<entries_query::Payload>(&payload).is_err() {
                return;
            }
            let Ok(parsed) = serde_json::from_value::<entries_query::Payload>(payload) else {
                return;
            };
            let _ = AccessToken::presented(&parsed.access_token.to_string())
                .hash()
                .to_hex();
        }
        _ => {}
    }
});
