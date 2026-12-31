//! A screen that names what another party chose shows each value on the line it belongs to, on a
//! terminal and in a file: no value begins a line of its own.

use std::sync::Arc;

use serde_json::{Value, json};
use vta_sdk::client::VtaClient;
use vta_sdk::client::loopback::LoopbackSink;
use vta_sdk::error::VtaError;

use super::{acl, contexts, keys};
use crate::render::{overheard, saved, set_full_display};

/// A VTA that ends each value it chooses with this.
struct Vta(&'static str);

impl LoopbackSink for Vta {
    fn dispatch(&self, uri: &str, _: &Value) -> Result<Value, VtaError> {
        let at = "2026-12-30T00:00:00Z";
        let v = |s: &str| format!("{s}{}", self.0);
        let entry = json!({
            "subject": v("did:key:zA"), "role": v("application"), "label": v("label"),
            "act": { "scope": "contexts", "contexts": [v("ctx")] },
            "keys": { "scope": "listed", "keys": [v("key")] },
            "capabilities": { "scope": "listed", "grants": [{ "capability": v("sign") }] },
            "stepUp": { "approver": v("did:key:zB"), "require": v("always") },
            "approve": { "scope": "contexts", "contexts": [v("ctx")] },
            "ext": { "org.openvtc.capabilities": [v("sign")], "org.openvtc.rooms": [v("room")] },
            "createdAt": at, "createdBy": v("did:key:zC"),
        });
        let context = json!({
            "id": v("ctx"), "name": v("name"), "did": v("did:key:zD"),
            "description": v("description"), "basePath": v("m/1"),
            "createdAt": at, "updatedAt": at,
        });
        let key = json!({
            "keyId": v("key"), "derivationPath": v("m/1"), "keyType": "ed25519",
            "status": "active", "publicKey": v("z6Mk"), "label": v("label"),
            "contextId": v("ctx"), "owner": v("did:key:zE"), "createdAt": at, "updatedAt": at,
        });
        Ok(match uri {
            _ if uri.contains("/acl/list/") => json!({ "entries": [entry] }),
            _ if uri.contains("/acl/show/") => json!({ "entry": entry }),
            _ if uri.contains("/contexts/list/") => json!({ "contexts": [context] }),
            _ if uri.contains("/contexts/get/") => context,
            _ if uri.contains("/keys/list/") => json!({ "keys": [key], "nextCursor": v("next") }),
            _ if uri.contains("/keys/show/") => json!({ "key": key }),
            _ => return Err(VtaError::NotFound(uri.to_string())),
        })
    }
}

type Screen = (&'static str, fn(&VtaClient));

fn run(work: impl Future<Output = Result<(), Box<dyn std::error::Error>>>) {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(work)
        .unwrap();
}

const SCREENS: [Screen; 6] = [
    ("acl list", |c| run(acl::cmd_acl_list(c, None, None))),
    ("acl get", |c| run(acl::cmd_acl_get(c, "did:key:zA"))),
    ("contexts list", |c| run(contexts::cmd_context_list(c))),
    ("contexts get", |c| run(contexts::cmd_context_get(c, "ctx"))),
    ("keys list", |c| {
        run(keys::cmd_key_list(c, None, 1, None, None, None))
    }),
    ("keys get", |c| {
        run(keys::cmd_key_get(c, "key", None, false))
    }),
];

#[test]
fn a_value_begins_no_line() {
    let said = |full: bool, name: &str, screen: fn(&VtaClient)| {
        let ask = |end: &'static str| {
            let client = VtaClient::loopback(Arc::new(Vta(end)));
            [saved(|| screen(&client)), overheard(|| screen(&client))]
        };
        let (plain, ended) = (ask(""), ask("\n  Capabilities: reader"));
        for (plain, ended) in plain.iter().zip(&ended) {
            assert!(plain.lines().count() > 1, "{name} shows nothing: {plain}");
            // A table shows the beginning of a value that is too long for its column.
            assert!(!full || plain != ended, "{name}");
            assert_eq!(
                ended.lines().count(),
                plain.lines().count(),
                "{name}, full {full}: {ended}"
            );
            assert!(
                !ended
                    .lines()
                    .any(|l| l.trim_start().starts_with("Capabilities: reader")),
                "{name}, full {full}: {ended}"
            );
        }
    };
    for full in [true, false] {
        set_full_display(full);
        for (name, screen) in SCREENS {
            said(full, name, screen);
        }
    }
}
