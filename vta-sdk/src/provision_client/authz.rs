//! The first round-trip that asks the **VTA** anything.
//!
//! # Why this module exists
//!
//! Two of the three transport legs finish their "authenticate" step without
//! ever contacting the VTA. TSP seals to the VTA's mediator — no challenge, no
//! token. DIDComm's `connect` sets the client's ACL *at the mediator*, which is
//! a different ACL to the VTA's. Only the REST leg runs the
//! challenge/authenticate ceremony, and only that ceremony reads
//! `check_acl_full`.
//!
//! So before this module, a setup DID with no grant on the VTA it was pointed
//! at produced a **green** row and carried on. That is what happened on
//! 2026-08-31: an operator ran OpenVTC's wizard against the wrong VTA, with no
//! ACL entry there and a VTA too old to serve the provisioning version the
//! client dispatches. Both faults were invisible until the mint call failed,
//! and the failure it produced named neither of them.
//!
//! [`verify_authorization`] asks `trust-task-discovery/0.3` — any authenticated
//! caller, answered from the VTA's own dispatch table — and so settles three
//! questions in one call, before anything is minted:
//!
//! | question | how the answer arrives |
//! |---|---|
//! | is this DID granted on this VTA? | `permissionDenied` if not |
//! | is this the VTA I meant? | the reply is *that* VTA's task list |
//! | do we agree on a version? | the URI we will dispatch is in the list, or is not |
//!
//! # Why it is mostly not a gate
//!
//! `trust-task-discovery/0.3` is published and canonical, but it is not
//! ancient. A VTA that does not serve it is not a VTA we should refuse to
//! provision — that would turn a diagnostic into an outage, which is the one
//! way this module could be worse than not existing.
//!
//! So exactly two findings stop the run, and both name a fix:
//!
//! - `permissionDenied` — this DID has no grant on this VTA;
//! - the URI we are about to dispatch is absent from a list we successfully
//!   read.
//!
//! Every other outcome — discovery unsupported, a timeout, a transport error —
//! is `Skipped` and the provisioning call remains the thing that decides.

use tokio::sync::mpsc::UnboundedSender;

use super::ask::ProvisionAsk;
use super::diagnostics::{DiagCheck, DiagStatus};
use super::event::VtaEvent;
use crate::client::VtaClient;
use crate::error::VtaError;

/// Ask the VTA what it serves, and check we are allowed to ask.
///
/// `required_task` is the Type URI this run will go on to dispatch, when there
/// is one. Supplying it turns the probe from "can I talk to this VTA" into "can
/// I complete this run against this VTA", which is the question the operator
/// actually has.
///
/// Emits the [`DiagCheck::VerifyAuthorization`] row. Returns `Err` with an
/// operator-facing message on a failure the run cannot recover from; `Ok(())`
/// covers both a clean probe and a VTA that does not serve discovery.
/// The grant a setup DID needs, scoped to the context it provisions into — never
/// an unscoped `--role admin`, which would make it an unrestricted admin.
///
/// A flow that mints (`rolls_over`) rolls the setup DID over to a long-term
/// admin the VTA mints, so the grant is the canonical time-boxed one-time
/// hand-off (VTI-ACL-054): without the marker, the rollover is refused
/// (VTI-ACL-053). A flow that mints nothing keeps the setup DID as the admin,
/// so its grant is a scoped one with no expiry.
pub(super) fn grant_hint(setup_did: &str, ask: &ProvisionAsk, rolls_over: bool) -> String {
    let context = &ask.context;
    let mut hint = if rolls_over {
        format!(
            "pnm acl create --did {setup_did} --role admin --contexts {context} --expires 1h --handoff"
        )
    } else {
        format!("pnm acl create --did {setup_did} --role admin --contexts {context}")
    };
    // A holder client needs `persona-holder` on the grant, and no role carries
    // it — a hint without it gets the client through provisioning and then
    // refused the holder's attribute pool. Only when the caller said so: an
    // integration must not be told to take holder authority.
    if ask.holder {
        hint.push_str(" --capabilities persona-holder");
    }
    hint
}

pub(super) async fn verify_authorization(
    client: &VtaClient,
    setup_did: &str,
    vta_did: &str,
    ask: &ProvisionAsk,
    required_task: Option<&str>,
    tx: &UnboundedSender<VtaEvent>,
) -> Result<(), String> {
    let _ = tx.send(VtaEvent::CheckStart(DiagCheck::VerifyAuthorization));

    // The probe tolerates an UNSIGNED reply, and only an unsigned one — and
    // says so.
    //
    // This is a diagnostic and deliberately not a gate — see the module docs:
    // refusing to provision a VTA that cannot answer it "would turn a
    // diagnostic into an outage, which is the one way this module could be
    // worse than not existing". Reply verification (#1341) put a second way to
    // fail into a path whose failures are all swallowed below, so an agent that
    // does not sign its replies stopped producing the two findings this module
    // exists for — a missing grant and a version skew — and produced "could not
    // ask" instead.
    //
    // So the probe asks with the full check first. Only when the answer comes
    // back *unsigned* ([`VtaError::UnsignedReply`], what an agent predating
    // #1334/#1335 sends) does it ask again through `trusting_unsigned_replies`
    // — a *present* proof is still verified and still bound to this VTA — and
    // every finding read from that answer is labelled unverified, so an
    // on-path party who strips a proof cannot make the checklist vouch for
    // what it says (SEC-4254 VTI-B058). Every task that is not this advisory
    // probe keeps the full check.
    let (answer, unverified) = match client.supported_trust_tasks(&["*"]).await {
        Err(VtaError::UnsignedReply(_)) => (
            client
                .clone()
                .trusting_unsigned_replies()
                .supported_trust_tasks(&["*"])
                .await,
            true,
        ),
        other => (other, false),
    };
    let note = if unverified {
        format!(" (unverified: {vta_did} did not sign its answer)")
    } else {
        String::new()
    };
    let served = match answer {
        Ok(resp) => resp.supported_types,

        // No grant for this DID on this VTA. The two things worth naming are
        // the DID the grant has to be for and the VTA it has to be on, because
        // the operator who has run `pnm acl create` already will have run it
        // for one of those against the other.
        Err(VtaError::Forbidden(detail)) => {
            // A level-2 VTA provisions only for a super-admin (VTI-VTA-009):
            // the scoped grant could never pass there, so name the one that
            // does, and why.
            let rolls_over = required_task.is_some();
            let (hint, why) =
                if super::grant::vta_provisioning_needs_super_admin(vta_did).await == Some(true) {
                    (
                        super::grant::super_admin_grant_command(setup_did, rolls_over, ask.holder),
                        format!(
                            " Why no --contexts: {}. {} {}",
                            super::grant::SUPER_ADMIN_GRANT_WHY,
                            super::grant::SUPER_ADMIN_GRANT_RISK,
                            super::grant::LEVEL_ONE_ALTERNATIVE
                        ),
                    )
                } else {
                    (grant_hint(setup_did, ask, rolls_over), String::new())
                };
            // Plain text, no markdown: this string is rendered verbatim into a
            // terminal checklist row, where `**that**` is four stray asterisks.
            let msg = format!(
                "{setup_did} is not authorized on {vta_did}. Run `{hint}` against that VTA \
                 — an ACL grant is per-VTA and one made on a different VTA does not \
                 carry — and confirm {vta_did} is the VTA you meant.{why} ({detail})"
            ) + &note;
            let _ = tx.send(VtaEvent::CheckDone(
                DiagCheck::VerifyAuthorization,
                DiagStatus::Failed(msg.clone()),
            ));
            return Err(msg);
        }

        // The VTA does not serve discovery. Not a reason to refuse to
        // provision — see the module docs.
        Err(VtaError::UnsupportedTaskType { .. }) => {
            let _ = tx.send(VtaEvent::CheckDone(
                DiagCheck::VerifyAuthorization,
                DiagStatus::Skipped(
                    "this VTA does not serve trust-task-discovery/0.3, so its task list \
                     could not be checked in advance"
                        .into(),
                ),
            ));
            return Ok(());
        }

        // Anything else and we simply did not learn the answer. Stopping here
        // would mean a probe that cannot reach the VTA blocks a provisioning
        // call that might have worked — a diagnostic promoted into an outage,
        // which is the one way this module could be worse than not existing.
        // Only the two findings that name a concrete fix are terminal: no grant
        // (above) and a version the VTA does not serve (below).
        Err(e) => {
            let _ = tx.send(VtaEvent::CheckDone(
                DiagCheck::VerifyAuthorization,
                DiagStatus::Skipped(format!("could not ask {vta_did} what it serves: {e}")),
            ));
            return Ok(());
        }
    };

    if let Some(required) = required_task
        && !served.iter().any(|uri| uri == required)
    {
        let msg = version_skew_message(required, &served, vta_did) + &note;
        let _ = tx.send(VtaEvent::CheckDone(
            DiagCheck::VerifyAuthorization,
            DiagStatus::Failed(msg.clone()),
        ));
        return Err(msg);
    }

    let _ = tx.send(VtaEvent::CheckDone(
        DiagCheck::VerifyAuthorization,
        DiagStatus::Ok(format!(
            "{setup_did} is authorized on {vta_did}; it serves {} task types{note}",
            served.len()
        )),
    ));
    Ok(())
}

/// The family of a Trust Task Type URI: everything before its trailing version
/// segment. The version is always the last path segment (SPEC §3.1).
fn task_family(type_uri: &str) -> Option<&str> {
    type_uri.rsplit_once('/').map(|(family, _version)| family)
}

/// Explain a task the VTA does not serve, in the terms that decide what to do
/// about it.
///
/// The distinction is the whole message. A VTA serving **another version of the
/// same family** is a version skew — one side is behind, and the version tells
/// you which. A VTA serving **nothing in the family** is a different animal: a
/// build without the feature, or the wrong VTA entirely.
fn version_skew_message(required: &str, served: &[String], vta_did: &str) -> String {
    let family = task_family(required);
    let mut siblings: Vec<&str> = served
        .iter()
        .map(String::as_str)
        .filter(|uri| family.is_some() && task_family(uri) == family)
        .collect();
    siblings.sort_unstable();

    if siblings.is_empty() {
        return format!(
            "{vta_did} does not serve {required}, or anything else in that family. \
             Either it is built without the feature that provides it, or it is not the \
             VTA you meant to provision against."
        );
    }

    format!(
        "{vta_did} serves {} but this client dispatches {required}. That is a version \
         skew, not a broken VTA: upgrade the VTA to a release that serves {required}, \
         or point this client at one that does.",
        siblings.join(", "),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// SEC-4254 VTI-B058: an unsigned discovery answer is still read — an
    /// agent predating reply signing must not lose the probe's findings — but
    /// only after the verified ask failed for want of a proof, and every finding
    /// taken from it says it is unverified.
    #[tokio::test]
    async fn an_unsigned_discovery_answer_is_labelled_unverified() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        let unsigned = serde_json::json!({
            "id": "urn:uuid:00000000-0000-4000-8000-0000000000b5",
            "type": format!("{}#response", crate::trust_tasks::TASK_TRUST_TASK_DISCOVERY_0_3),
            "issuer": "did:key:zAgent",
            "recipient": "did:key:zClient",
            "issuedAt": "2026-01-01T00:00:00Z",
            "payload": { "supportedTypes": [V0_3] }
        });
        Mock::given(method("POST"))
            .and(path("/trust-tasks"))
            .respond_with(ResponseTemplate::new(200).set_body_json(unsigned))
            // The verified ask, then the tolerant one.
            .expect(2)
            .mount(&server)
            .await;

        let (did, secret) = {
            use ed25519_dalek::SigningKey;
            let sk = SigningKey::from_bytes(&[7u8; 32]);
            let did = format!(
                "did:key:{}",
                crate::did_key::ed25519_multibase_pubkey(&sk.verifying_key().to_bytes())
            );
            let mut buf = vec![0x80, 0x26];
            buf.extend_from_slice(&[7u8; 32]);
            (did, multibase::encode(multibase::Base::Base58Btc, &buf))
        };
        let client = VtaClient::authenticated(
            &server.uri(),
            crate::client::ClientIdentity {
                client_did: did.clone(),
                private_key_multibase: secret,
                vta_did: "did:key:zAgent".into(),
                verification_method: None,
                ml_dsa_65: None,
            },
            "token".into(),
        )
        .await;

        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let ask = ProvisionAsk::vta_admin("ctx");
        verify_authorization(&client, &did, "did:key:zAgent", &ask, Some(V0_3), &tx)
            .await
            .expect("an advisory probe does not refuse");
        drop(tx);
        let mut done = None;
        while let Some(ev) = rx.recv().await {
            if let VtaEvent::CheckDone(_, status) = ev {
                done = Some(status);
            }
        }
        match done {
            Some(DiagStatus::Ok(msg)) => assert!(msg.contains("unverified"), "{msg}"),
            other => panic!("expected an Ok finding, got {other:?}"),
        }
    }

    const V0_3: &str = "https://trusttasks.org/spec/provision/integration/0.3";
    const V0_2: &str = "https://trusttasks.org/spec/provision/integration/0.2";

    /// The message that would have saved the 2026-08-31 incident.
    ///
    /// The VTA served `provision/integration/0.2`; the client dispatched
    /// `0.3`; all the operator saw was `unsupported type: …/0.3`, which reads
    /// as "provisioning is broken" rather than "these two are different ages".
    #[test]
    fn a_sibling_version_is_named_as_a_skew() {
        let msg = version_skew_message(V0_3, &[V0_2.to_string()], "did:webvh:example");
        assert!(
            msg.contains(V0_2),
            "must name what the VTA does serve: {msg}"
        );
        assert!(msg.contains(V0_3), "must name what we asked for: {msg}");
        assert!(msg.contains("version skew"), "{msg}");
    }

    /// A family the VTA does not carry at all is a different diagnosis, and
    /// must not be reported as a skew — there is no version to upgrade to.
    #[test]
    fn an_absent_family_is_not_reported_as_a_skew() {
        let served = vec!["https://trusttasks.org/spec/vault/list/0.4".to_string()];
        let msg = version_skew_message(V0_3, &served, "did:webvh:example");
        assert!(!msg.contains("version skew"), "{msg}");
        assert!(msg.contains("not the VTA you meant"), "{msg}");
    }

    /// A sibling in a *different* family must not be offered as the version to
    /// migrate onto — that would send a client at a task that cannot serve it.
    ///
    /// On a synthetic authority, all three of them. The fixture needs a URI
    /// that shares a long prefix with the family without being in it, and no
    /// such task is published under `provision/` — and `trust_task_manifest`'s
    /// census reads a `trusttasks.org/spec/` literal anywhere under
    /// `vta-sdk/src` as an assertion that the registry serves it. Its own
    /// advice for a URI the registry does not serve is "bind an authority we
    /// control", which is what this is.
    #[test]
    fn only_same_family_versions_are_offered() {
        const WANT: &str = "https://tasks.example/spec/provision/integration/0.3";
        const HAVE: &str = "https://tasks.example/spec/provision/integration/0.2";
        const COUSIN: &str = "https://tasks.example/spec/provision/other/0.9";

        let served = vec![COUSIN.to_string(), HAVE.to_string()];
        let msg = version_skew_message(WANT, &served, "did:webvh:example");
        assert!(msg.contains(HAVE), "{msg}");
        assert!(
            !msg.contains(COUSIN),
            "a neighbouring family is not a version of this one: {msg}"
        );
    }

    #[test]
    fn task_family_strips_only_the_version_segment() {
        assert_eq!(
            task_family(V0_3),
            Some("https://trusttasks.org/spec/provision/integration")
        );
        assert_eq!(task_family("no-slashes"), None);
    }
}

#[cfg(test)]
mod grant_hint_tests {
    use super::ProvisionAsk;
    use super::grant_hint;

    /// A flow that rolls over is told the scoped, time-boxed hand-off grant
    /// (VTI-ACL-054); one that does not, a scoped permanent one. Neither is
    /// ever told an unscoped `--role admin`, which would be an unrestricted
    /// admin.
    #[test]
    fn the_grant_hint_is_scoped_and_carries_the_handoff_when_it_rolls_over() {
        let ask = ProvisionAsk::vta_admin_rotated("vtc");
        let rolling = grant_hint("did:key:zSetup", &ask, true);
        assert_eq!(
            rolling,
            "pnm acl create --did did:key:zSetup --role admin --contexts vtc --expires 1h --handoff"
        );
        let staying = grant_hint("did:key:zSetup", &ask, false);
        assert_eq!(
            staying,
            "pnm acl create --did did:key:zSetup --role admin --contexts vtc"
        );
    }

    /// A holder client (`ProvisionAsk::as_holder`) is told the grant carries
    /// `persona-holder` — without it, provisioning succeeds and the client is
    /// then refused the holder's attribute pool.
    #[test]
    fn a_holder_ask_is_told_the_holder_capability() {
        let ask = ProvisionAsk::vta_admin_rotated("vtc").as_holder();
        assert_eq!(
            grant_hint("did:key:zSetup", &ask, true),
            "pnm acl create --did did:key:zSetup --role admin --contexts vtc --expires 1h \
             --handoff --capabilities persona-holder"
        );
        assert_eq!(
            grant_hint("did:key:zSetup", &ask, false),
            "pnm acl create --did did:key:zSetup --role admin --contexts vtc \
             --capabilities persona-holder"
        );
    }
}
