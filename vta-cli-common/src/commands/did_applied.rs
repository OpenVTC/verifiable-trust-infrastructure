//! What pnm says of an applied change to a key-role (level 2) identity
//! (`vta/dids/*`). The VTA publishes it, except where the DID is self-hosted
//! and served by someone else: there it is only written until the operator
//! installs the log (VTI-KEY-180).

use serde_json::Value;
use vta_sdk::prelude::*;

use super::services::{print_redeploy_hint, print_serverless_hint};
use crate::render::{GREEN, RESET, YELLOW, shown};

/// Who serves a DID's log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ServedBy {
    /// The VTA: as its own DID's, or through a hosting server.
    Vta,
    /// Someone else, who has to be given it.
    Elsewhere,
    /// Self-hosted, and which DID is the VTA's own could not be learned.
    Unknown,
}

impl ServedBy {
    /// For a DID that is `self_hosted`, as the VTA's answer says.
    async fn of(client: &VtaClient, did: &str, self_hosted: bool) -> Self {
        if !self_hosted {
            return Self::Vta;
        }
        // A client over REST does not know the VTA's DID.
        let own = match client.vta_did() {
            Some(own) => Some(own.to_string()),
            None => client
                .get_config()
                .await
                .ok()
                .and_then(|config| config.vta_did().map(str::to_string)),
        };
        match own {
            Some(own) if log_did(&own) == log_did(did) => Self::Vta,
            Some(_) => Self::Elsewhere,
            None => Self::Unknown,
        }
    }

    fn print_hint(self, self_hosted: bool, did: &str) {
        match self {
            Self::Vta => print_serverless_hint(self_hosted, did),
            Self::Elsewhere => print_redeploy_hint(self_hosted, did),
            Self::Unknown => {
                println!();
                println!("  If this VTA does not serve the DID itself, fetch the updated log and");
                println!("  install it where the DID's log is served from:");
                println!(
                    "    pnm did-mgmt dids get-log {} --out did.jsonl",
                    shown(did)
                );
            }
        }
    }
}

/// The `did:webvh` whose log `did` names: a `did:scid` with a `src` is another
/// name of it. To know which log it is, and for nothing else: as identities
/// the two are not the same (VTI-KEY-164).
fn log_did(did: &str) -> String {
    vta_sdk::did_scid::webvh_did(did).unwrap_or_else(|| vta_sdk::did_scid::identity(did))
}

/// Where the log of `did` has to go after a change, if the VTA does not put it
/// there.
pub(super) async fn print_log_hint(client: &VtaClient, self_hosted: bool, did: &str) {
    ServedBy::of(client, did, self_hosted)
        .await
        .print_hint(self_hosted, did);
}

fn self_hosted(answer: &Value) -> bool {
    answer["publication"]["selfPublish"] == true
}

/// An applied response, and whose DID it is about.
pub(super) struct Applied<'a> {
    did: &'a str,
    answer: &'a Value,
    served_by: ServedBy,
}

impl<'a> Applied<'a> {
    pub(super) async fn new(client: &VtaClient, did: &'a str, answer: &'a Value) -> Self {
        Self {
            did,
            answer,
            served_by: ServedBy::of(client, did, self_hosted(answer)).await,
        }
    }

    fn version(&self) -> String {
        shown(
            self.answer["newVersionId"]
                .as_str()
                .unwrap_or("(unchanged)"),
        )
    }

    /// That the change is published, or only written.
    pub(super) fn line(&self) -> String {
        let version = self.version();
        match self.served_by {
            ServedBy::Vta => format!("{GREEN}Published{RESET} at {version}."),
            ServedBy::Elsewhere => {
                format!("{YELLOW}Written{RESET} as {version}, and not published yet.")
            }
            ServedBy::Unknown => format!("{YELLOW}Written{RESET} as {version}."),
        }
    }

    /// `state` ("hybrid", "at key assurance level 2"), which the new document
    /// declares.
    pub(super) fn declares(&self, state: &str) -> String {
        let did = shown(self.did);
        let version = self.version();
        match self.served_by {
            ServedBy::Vta => {
                format!("{GREEN}{did} is {state}{RESET} at {version}: the document declares it.")
            }
            ServedBy::Elsewhere => format!(
                "{} {did} will be {state} once its log is installed: the new document declares it.",
                self.line()
            ),
            ServedBy::Unknown => format!(
                "{} The new document declares {did} {state}, for everybody once its log is served.",
                self.line()
            ),
        }
    }

    /// Where the log has to go, if the VTA does not put it there.
    pub(super) fn print_hint(&self) {
        self.served_by
            .print_hint(self_hosted(self.answer), self.did);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::sync::{Arc, Mutex};

    const DID: &str = "did:webvh:QmScid:host.example";

    /// A VTA that says which DID is its own, or refuses to.
    #[derive(Default)]
    struct Vta {
        own: Option<String>,
        asked: Mutex<Vec<String>>,
    }

    impl vta_sdk::client::loopback::LoopbackSink for Vta {
        fn dispatch(&self, uri: &str, _: &Value) -> Result<Value, VtaError> {
            self.asked.lock().unwrap().push(uri.to_string());
            match &self.own {
                Some(own) => Ok(json!({ "fields": [{ "key": "vta_did", "value": own,
                    "source": "toml", "requiresRestart": true }] })),
                None => Err(VtaError::Protocol("no answer".into())),
            }
        }
    }

    /// As over REST: the client does not know the VTA's DID and asks for it.
    /// A self-hosted DID is published by whoever serves it: the VTA only its
    /// own, by either of its names. Unknown, pnm claims neither.
    #[tokio::test]
    async fn a_self_hosted_did_is_called_published_only_where_the_vta_serves_it() {
        let scid = vta_sdk::did_scid::scid_forms(DID).unwrap().1;
        let other = "did:webvh:QmVta:host.example";
        let answer = json!({ "newVersionId": "4-QmNew",
            "publication": { "selfPublish": true } });
        for (own, did, served_by) in [
            (Some(DID), DID, ServedBy::Vta),
            (Some(scid.as_str()), DID, ServedBy::Vta),
            (Some(DID), scid.as_str(), ServedBy::Vta),
            (Some(other), DID, ServedBy::Elsewhere),
            (Some(other), scid.as_str(), ServedBy::Elsewhere),
            (None, DID, ServedBy::Unknown),
        ] {
            let client = VtaClient::loopback(Arc::new(Vta {
                own: own.map(str::to_string),
                ..Default::default()
            }));
            assert_eq!(client.vta_did(), None);
            let applied = Applied::new(&client, did, &answer).await;
            assert_eq!(applied.served_by, served_by, "{own:?} {did}");
            assert_eq!(
                applied.line().contains("Published"),
                served_by == ServedBy::Vta
            );
            for line in [applied.line(), applied.declares("hybrid")] {
                assert!(line.contains("4-QmNew"), "{line}");
                let elsewhere = served_by == ServedBy::Elsewhere;
                assert_eq!(line.contains("not published yet"), elsewhere, "{line}");
            }
            assert_eq!(
                applied.declares("hybrid").contains(" is hybrid"),
                served_by == ServedBy::Vta
            );
        }
    }

    /// A DID on a hosting server is published, whosever it is.
    #[tokio::test]
    async fn a_hosted_did_needs_no_question() {
        let vta = Arc::new(Vta::default());
        let client = VtaClient::loopback(vta.clone());
        let answer = json!({ "newVersionId": "4-QmNew",
            "publication": { "selfPublish": false } });
        let applied = Applied::new(&client, DID, &answer).await;
        assert!(applied.line().contains("Published"));
        assert!(vta.asked.lock().unwrap().is_empty());
    }
}
