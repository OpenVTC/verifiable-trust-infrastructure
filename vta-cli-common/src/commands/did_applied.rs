//! What pnm says of an applied change to a key-role (level 2) identity
//! (`vta/dids/*`). The VTA publishes it, except where the DID is self-hosted
//! and served by someone else: there it is only written until the operator
//! installs the log (VTI-KEY-180).

use serde_json::Value;
use vta_sdk::prelude::*;

use super::services::{print_redeploy_hint, print_serverless_hint};
use crate::render::{GREEN, RESET, YELLOW, shown};

/// An applied response, and whose DID it is about.
pub(super) struct Applied<'a> {
    did: &'a str,
    answer: &'a Value,
    /// The VTA's own DID, whose log it serves itself.
    own: bool,
}

impl<'a> Applied<'a> {
    pub(super) fn new(client: &VtaClient, did: &'a str, answer: &'a Value) -> Self {
        Self {
            did,
            answer,
            own: client.vta_did() == Some(did),
        }
    }

    fn version(&self) -> String {
        shown(
            self.answer["newVersionId"]
                .as_str()
                .unwrap_or("(unchanged)"),
        )
    }

    fn self_published(&self) -> bool {
        self.answer["publication"]["selfPublish"] == true
    }

    /// Whether resolvers can read the change without the operator's doing.
    fn published(&self) -> bool {
        self.own || !self.self_published()
    }

    /// That the change is published, or only written.
    pub(super) fn line(&self) -> String {
        let version = self.version();
        if self.published() {
            format!("{GREEN}Published{RESET} at {version}.")
        } else {
            format!("{YELLOW}Written{RESET} as {version}, and not published yet.")
        }
    }

    /// `state` ("hybrid", "at key assurance level 2"), which the new document
    /// declares.
    pub(super) fn declares(&self, state: &str) -> String {
        let did = shown(self.did);
        let version = self.version();
        if self.published() {
            format!("{GREEN}{did} is {state}{RESET} at {version}: the document declares it.")
        } else {
            format!(
                "{} {did} will be {state} once its log is installed: the new document declares it.",
                self.line()
            )
        }
    }

    /// Where the log has to go, if the VTA does not put it there.
    pub(super) fn print_hint(&self) {
        if self.own {
            print_serverless_hint(self.self_published(), self.did);
        } else {
            print_redeploy_hint(self.self_published(), self.did);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// A self-hosted DID is published by whoever serves it, not by the VTA.
    #[test]
    fn a_self_hosted_did_is_not_called_published() {
        for (self_publish, own, published) in [
            (true, false, false),
            (true, true, true),
            (false, false, true),
        ] {
            let answer = json!({ "newVersionId": "4-QmNew",
                "publication": { "selfPublish": self_publish } });
            let applied = Applied {
                did: "did:webvh:QmScid:host.example",
                answer: &answer,
                own,
            };
            for line in [applied.line(), applied.declares("hybrid")] {
                assert!(line.contains("4-QmNew"), "{line}");
                assert_eq!(line.contains("not published yet"), !published, "{line}");
            }
            assert_eq!(applied.declares("hybrid").contains(" is hybrid"), published);
        }
    }
}
