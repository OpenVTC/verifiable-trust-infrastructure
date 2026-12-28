//! The document types the general signing doors (`keys/sign-document`,
//! `keys/derive-and-sign-document`) never sign (VTI-KEY-089, item 7a).
//!
//! Some document types carry a person's decision — an approver's consent, a
//! step-up approval, a wallet sign-in — and a receiver cannot tell one signed
//! by a general signing door from one the person made. Each is listed once,
//! here, and both general doors read this table. A persona signs them only
//! through `vault/sign-trust-task`.
//!
//! Any other type may be signed for a holder of the capability; **as whom** is a
//! second question. A document addressed to this VTA acts here as its signer,
//! so every door also asks [`standing_documents`](super::standing_documents),
//! which reads [`acts_here`]: a task acts with its signer's standing unless
//! [`COUNTERPARTY_TASKS`] says why it does not, and the census
//! `every_served_task_is_placed` holds each served task to one or the other.
//!
//! Matched by **slug**, in every version, with or without a `#request` /
//! `#response` fragment, and under any authority, so no spelling of one
//! reaches a general signer.

use serde_json::Value;
use trust_tasks_rs::TypeUri;

/// The slugs the general signing doors refuse, each with why.
pub(crate) const GATED: &[(&str, &str)] = &[
    (
        "auth/step-up/approve-response",
        "an approver's decision on a step-up (VTI-KEY-089)",
    ),
    (
        "task-consent/decision",
        "an approver's decision on a parked task (VTI-KEY-089)",
    ),
    (
        "auth/oob/grant",
        "the member's decision on a wallet sign-in; the vault's sign-in gate",
    ),
    (
        "auth/oob/identify",
        "proves who is signing in; the vault's sign-in gate",
    ),
    (
        "auth/signing-key/authorize",
        "lets a key sign as the identity at a community",
    ),
    (
        "auth/step-up/approver/attest",
        "an approver's signed statement backing a step-up or a consent decision",
    ),
    (
        "consent/decision",
        "an approver allows or denies an agent's access to a conversation",
    ),
    (
        "confirm/response",
        "a subject's signed confirmation, an approval document to vta-sdk",
    ),
    (
        "git-ns/right/ratify",
        "a ratifier's approval of a namespace right; signed with the ratifier's own key",
    ),
];

/// The gated slugs `vault/sign-trust-task` hands to its wallet sign-in gate
/// (`oob_sign_in::authorize`), which holds them to the device's approval.
const VAULT_SIGN_IN: &[&str] = &["auth/oob/grant", "auth/oob/identify"];

/// The approvals `vault/sign-trust-task` signs only when they decline, each
/// with its declining `payload.decision`: approving needs the principal's user
/// verification (VTI-KEY-089), which no version this release serves can carry.
const VAULT_DECLINE_ONLY: &[(&str, &str)] = &[
    ("auth/step-up/approve-response", "denied"),
    ("task-consent/decision", "deny"),
];

/// Why `vault/sign-trust-task` must refuse `envelope`, when it must.
///
/// A gated slug (in any version, fragment or host) is refused, except:
/// - a wallet sign-in document on the registry, left to the sign-in gate;
/// - an approval in [`VAULT_DECLINE_ONLY`] on the registry, as a request, whose
///   `payload.decision` is exactly its declining value.
///
/// Every other gated document — an approval that approves, an approver's
/// attestation, a consent decision, a confirmation, a signing-key
/// authorization — is one this release's vault cannot sign on the person's
/// user verification, and is not signed.
pub(crate) fn vault_refusal(envelope: &Value) -> Option<String> {
    let type_uri = envelope
        .get("type")
        .and_then(Value::as_str)
        .and_then(|t| t.parse::<TypeUri>().ok())?;
    let slug = gated_slug(envelope)?;
    // Exactly the registry's spelling: the sign-in gate matches exactly, so a
    // case variant of the authority is never handed to it, and falls to a
    // refusal below.
    let on_registry = !type_uri.is_response()
        && TypeUri::canonical(type_uri.slug(), type_uri.major(), type_uri.minor())
            .is_ok_and(|c| c == type_uri.bare());
    if on_registry && VAULT_SIGN_IN.contains(&slug) {
        return None;
    }
    if on_registry && let Some((_, declining)) = VAULT_DECLINE_ONLY.iter().find(|(s, _)| *s == slug)
    {
        let decision = envelope
            .pointer("/payload/decision")
            .and_then(Value::as_str);
        if decision == Some(*declining) {
            return None;
        }
        return Some(format!(
            "vault/sign-trust-task does not sign a {slug} that does not decline: it needs the \
             principal's user verification (VTI-KEY-089)"
        ));
    }
    Some(format!(
        "vault/sign-trust-task does not sign {slug} documents; the member signs them with \
         their own device's key"
    ))
}

/// The gated slug `document`'s `type` names, when it names one.
pub(crate) fn gated_slug(document: &Value) -> Option<&'static str> {
    let type_uri = document
        .get("type")
        .and_then(Value::as_str)
        .and_then(|t| t.parse::<TypeUri>().ok())?;
    GATED
        .iter()
        .map(|(slug, _)| *slug)
        .find(|slug| type_uri.slug() == *slug)
}

/// The families of task that open, raise or hand over standing at the VTA they
/// are addressed to: a sign-in, a change of an access-control entry, an
/// enrolment of a device or a key, a release of an identity's keys. Matched by
/// slug prefix, so a new task of a family is in it the day it is pinned.
///
/// Every task served here acts with its signer's standing unless
/// [`COUNTERPARTY_TASKS`] names it. These are held to that whether or not this
/// build serves the version, or the task, in question. `(prefix, why)`.
pub const STANDING_FAMILIES: &[(&str, &str)] = &[
    (
        "auth/",
        "sign-in, sessions, passkeys, signing keys, step-up",
    ),
    (
        "acl/",
        "the access-control entries, a rotation of one included",
    ),
    ("device/", "a device's enrolment under its holder's entry"),
    (
        "provision/",
        "makes an integration's identities and entries",
    ),
    (
        "vta/passkey-vms/",
        "a passkey that signs in as the DID it is added to",
    ),
    (
        "vta/collection/",
        "a claim to hold, or a release of, an identity's keys",
    ),
    ("vta/contexts/secrets", "releases an identity's keys"),
    ("keys/export-secret", "releases a key"),
    ("consent/approver-", "names who may approve for the signer"),
    ("backup/", "releases or replaces the VTA's whole state"),
    ("vta/backup/", "releases or replaces the VTA's whole state"),
    ("vta/attestation/mnemonic-export", "releases the VTA's seed"),
];

/// The tasks this VTA serves to a sender with no access-control entry: a
/// counterparty's step, or a request whose authority is what it carries.
/// `(slug, why)`.
///
/// Its handler reads the signer as the party to answer, never as one of this
/// VTA's subjects, so a DID with no entry here may have one signed by whoever
/// holds its key. Every other served task acts with its signer's standing.
pub const COUNTERPARTY_TASKS: &[(&str, &str)] = &[
    (
        "credential-exchange/offer",
        "an issuer's step; answered to the issuer",
    ),
    (
        "credential-exchange/issue",
        "an issuer's step; the credential is judged by its own proof",
    ),
    (
        "credential-exchange/query",
        "a verifier's step; answered to the verifier under the holder's policy",
    ),
    (
        "notifications/notify",
        "an originator's notice; the acceptance policy decides",
    ),
    (
        "notifications/relay",
        "a relayed notice; the acceptance policy decides",
    ),
    ("rooms/changed", "a room host's signal for a watch held"),
    ("vta/health/details", "a public task"),
    ("vta/attestation/status", "a public task"),
    ("vta/attestation/report", "a public task"),
    ("vta/attestation/config-report", "a public task"),
    (
        "trust-task-discovery",
        "what the sender may invoke, no more than it could try",
    ),
];

/// How a document of a task acts at this VTA when it is addressed here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActsHere {
    /// With its signer's standing: the default of every task served here.
    AsSigner,
    /// As a party with no standing here: one of [`COUNTERPARTY_TASKS`], or an
    /// answer to a request this VTA made.
    Counterparty,
    /// Not served here: at most evidence another request carries.
    NotServed,
}

/// How a document of `type_uri` acts at this VTA. By slug, in every version
/// and under any authority. A type held to its member's own decision acts as
/// its signer: its gate says who decided, not as whom.
#[must_use]
pub fn acts_here(type_uri: &TypeUri) -> ActsHere {
    let slug = type_uri.slug();
    if is_gated(slug) {
        ActsHere::AsSigner
    } else if type_uri.is_response() || COUNTERPARTY_TASKS.iter().any(|(s, _)| *s == slug) {
        ActsHere::Counterparty
    } else if is_served(slug) || STANDING_FAMILIES.iter().any(|(p, _)| slug.starts_with(p)) {
        ActsHere::AsSigner
    } else {
        ActsHere::NotServed
    }
}

/// Whether `slug` is one [`GATED`] names.
fn is_gated(slug: &str) -> bool {
    GATED.iter().any(|(s, _)| *s == slug)
}

/// Whether this VTA serves `slug`, in any version, on any transport.
fn is_served(slug: &str) -> bool {
    static SERVED: std::sync::LazyLock<std::collections::BTreeSet<String>> =
        std::sync::LazyLock::new(served_slugs);
    SERVED.contains(slug)
}

/// The slugs of every task this build serves: the dispatch table's, and the
/// sign-in tasks answered before a session.
fn served_slugs() -> std::collections::BTreeSet<String> {
    crate::trust_tasks::dispatched_uris()
        .into_iter()
        .chain(crate::trust_tasks::auth::PRE_SESSION_URIS.iter().copied())
        .filter_map(|u| u.parse::<TypeUri>().ok())
        .map(|u| u.slug().to_string())
        .collect()
}

/// Refuse a document whose `expiresAt` is not an RFC 3339 time or has passed,
/// as `vault/sign-trust-task` does.
pub(crate) fn refuse_expired(document: &Value) -> Result<(), String> {
    let Some(expires) = document.get("expiresAt") else {
        return Ok(());
    };
    let text = expires
        .as_str()
        .ok_or_else(|| "expiresAt is not an RFC 3339 time".to_string())?;
    let at = chrono::DateTime::parse_from_rfc3339(text)
        .map_err(|e| format!("expiresAt is not an RFC 3339 time: {e}"))?;
    if at < chrono::Utc::now() {
        return Err(format!("the document expired at {text}; it is not signed"));
    }
    Ok(())
}

#[cfg(test)]
/// Whether some pinned version has `slug`, or it is a framework
/// specification (`trust-task-error`, `trust-task-discovery`, …), which
/// cannot be pinned and stays in `trust_tasks_rs` — none carries a decision.
fn slug_is_pinned(slug: &str) -> bool {
    if slug.starts_with("trust-task-") {
        return true;
    }
    static PINNED: std::sync::LazyLock<std::collections::HashSet<String>> =
        std::sync::LazyLock::new(|| {
            vti_specs::schema_index::type_uris()
                .filter_map(|u| u.parse::<TypeUri>().ok())
                .map(|u| u.slug().to_string())
                .collect()
        });
    PINNED.contains(slug)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// A case variant of the registry's authority never reaches the sign-in
    /// gate, nor signs as a declining approval: the vault refuses it. The
    /// member's own-device slugs (and `auth/signing-key/authorize`, which
    /// this release's vault never signs) are refused in every spelling.
    #[test]
    fn a_case_variant_of_a_gated_type_is_refused_by_the_vault() {
        for (slug, version) in [
            ("auth/oob/grant", "0.3"),
            ("auth/oob/identify", "0.1"),
            ("auth/signing-key/authorize", "0.1"),
            ("auth/step-up/approve-response", "0.7"),
            ("task-consent/decision", "0.2"),
            ("auth/step-up/approver/attest", "0.1"),
            ("consent/decision", "1.0"),
            ("confirm/response", "0.1"),
            ("git-ns/right/ratify", "0.2"),
        ] {
            for authority in ["HTTPS://TRUSTTASKS.ORG", "https://TrustTasks.org"] {
                let t = format!("{authority}/spec/{slug}/{version}");
                t.parse::<TypeUri>()
                    .expect("a case variant of the authority parses as a Type URI");
                for decision in ["deny", "denied"] {
                    let envelope = json!({ "type": t, "payload": { "decision": decision } });
                    assert!(vault_refusal(&envelope).is_some(), "{t} must be refused");
                }
            }
        }
        let exact = json!({
            "type": "https://trusttasks.org/spec/auth/oob/grant/0.3",
            "payload": {},
        });
        assert_eq!(
            vault_refusal(&exact),
            None,
            "the exact spelling goes to the gate"
        );
        for slug in [
            "auth/signing-key/authorize",
            "auth/step-up/approver/attest",
            "consent/decision",
            "confirm/response",
            "git-ns/right/ratify",
        ] {
            let exact = json!({
                "type": format!("https://trusttasks.org/spec/{slug}/0.1"),
                "payload": {},
            });
            assert!(vault_refusal(&exact).is_some(), "{slug} must be refused");
        }
    }

    /// The approval documents `vta_sdk`'s proof-purpose rule knows are gated.
    #[test]
    fn every_vta_sdk_approval_slug_is_gated() {
        for slug in vta_sdk::trust_task_proof::ATTESTATION_SLUGS {
            assert!(GATED.iter().any(|(s, _)| *s == slug), "{slug}");
        }
    }

    #[test]
    fn gated_slugs_are_refused_in_every_spelling() {
        for (slug, _) in GATED {
            for spelling in [
                format!("https://trusttasks.org/spec/{slug}/0.1"),
                format!("https://trusttasks.org/spec/{slug}/9.42#request"),
                format!("https://trusttasks.org/spec/{slug}/0.3#response"),
                format!("https://registry.example/spec/{slug}/0.1"),
            ] {
                assert_eq!(
                    gated_slug(&json!({ "type": spelling })),
                    Some(*slug),
                    "{spelling}"
                );
            }
        }
        assert_eq!(
            gated_slug(&json!({ "type": "https://trusttasks.org/spec/auth/authenticate/0.3" })),
            None
        );
        assert_eq!(
            gated_slug(&json!({ "type": ["VerifiableCredential"] })),
            None
        );
    }

    /// Every served task that acts with its signer's standing. The rule treats
    /// one missing here the same way; the list is what makes the author of a
    /// new task decide.
    const ACTS_AS_SIGNER: &[&str] = &[
        "acl/change-role",
        "acl/grant",
        "acl/list",
        "acl/revoke",
        "acl/show",
        "acl/swap-key",
        "acl/update",
        "audit/list",
        "audit/verify",
        "auth/authenticate",
        "auth/challenge",
        "auth/refresh",
        "auth/revoke-session",
        "auth/sessions/list",
        "auth/whoami",
        "config/patch",
        "config/show",
        "consent/approver-list",
        "consent/approver-set",
        "consent/list",
        "consent/request",
        "consent/revoke",
        "credential-exchange/pending/approve",
        "credential-exchange/pending/deny",
        "credential-exchange/pending/list",
        "device/disable",
        "device/heartbeat",
        "device/list",
        "device/register",
        "device/set-wake",
        "device/wipe",
        "external/accounts/archive",
        "external/accounts/bindings/grant",
        "external/accounts/bindings/revoke",
        "external/accounts/create",
        "external/accounts/delete",
        "external/accounts/get",
        "external/accounts/keys/rotate",
        "external/accounts/list",
        "external/accounts/probe",
        "external/accounts/restore",
        "external/accounts/resume",
        "external/accounts/secret/set",
        "external/accounts/setup",
        "external/accounts/suspend",
        "external/accounts/update",
        "external/credentials/issue",
        "keys/create",
        "keys/derive-and-sign",
        "keys/derive-and-sign-document",
        "keys/export-secret",
        "keys/import",
        "keys/import-wrapping-key",
        "keys/list",
        "keys/rename",
        "keys/revoke",
        "keys/set-exportability",
        "keys/show",
        "keys/sign",
        "keys/sign-csr",
        "keys/sign-document",
        "keys/sign-jws",
        "keys/sign-sshsig",
        "messaging/ping",
        "persona/attribute/delete",
        "persona/attribute/get",
        "persona/attribute/list",
        "persona/attribute/promote",
        "persona/attribute/purge-version",
        "persona/attribute/put",
        "persona/binding/get",
        "persona/binding/list",
        "persona/binding/set",
        "persona/claim-types/list",
        "persona/contact/delete",
        "persona/contact/get",
        "persona/contact/list",
        "persona/contact/lists/delete",
        "persona/contact/lists/list",
        "persona/contact/lists/put",
        "persona/contact/lists/show",
        "persona/contact/put",
        "persona/correlation/analyze",
        "persona/disclosure/history",
        "persona/disclosure/present",
        "persona/disclosure/preview",
        "persona/local/binding/set",
        "persona/local/profile/delete",
        "persona/local/profile/get",
        "persona/local/profile/list",
        "persona/local/profile/put",
        "persona/profile/compose",
        "persona/profile/delete",
        "persona/profile/get",
        "persona/profile/list",
        "persona/profile/put",
        "persona/profile/reinstate",
        "persona/profile/retire",
        "persona/profile/timeline",
        "persona/profile/usage",
        "persona/renderers/list",
        "persona/world/delete",
        "persona/world/list",
        "persona/world/put",
        "policy/delete",
        "policy/get",
        "policy/list",
        "policy/upsert",
        "provision/integration",
        "rooms/keys/act",
        "rooms/keys/backfill",
        "rooms/keys/browse",
        "rooms/keys/chain",
        "rooms/keys/commit",
        "rooms/keys/file-key",
        "rooms/keys/key-package",
        "rooms/keys/label",
        "rooms/keys/list",
        "rooms/keys/open",
        "rooms/keys/present",
        "rooms/keys/profile/read",
        "rooms/keys/profile/write",
        "rooms/keys/read",
        "rooms/keys/read-marker/set",
        "rooms/keys/seal",
        "rooms/keys/watch",
        "rooms/keys/welcome",
        "rooms/owner/anchor",
        "rooms/owner/group/add",
        "rooms/owner/group/create",
        "rooms/owner/group/remove",
        "rooms/owner/group/renew",
        "rooms/owner/invite",
        "rooms/owner/issue-authority",
        "rooms/owner/issue-membership",
        "rooms/owner/register",
        "rooms/owner/revoke",
        "vault/archive",
        "vault/credentials/archive",
        "vault/credentials/delete",
        "vault/credentials/get",
        "vault/credentials/present",
        "vault/credentials/purge",
        "vault/credentials/query",
        "vault/credentials/receive",
        "vault/credentials/restore",
        "vault/credentials/unarchive",
        "vault/delete",
        "vault/get",
        "vault/list",
        "vault/proxy-login",
        "vault/purge",
        "vault/release",
        "vault/restore",
        "vault/sign-trust-task",
        "vault/unarchive",
        "vault/upsert",
        "vta/app-state/delete",
        "vta/app-state/get",
        "vta/app-state/get-many",
        "vta/app-state/list",
        "vta/app-state/put",
        "vta/app-state/put-many",
        "vta/attestation/mnemonic-export",
        "vta/attestation/mnemonic-status",
        "vta/audit/get-retention",
        "vta/audit/update-retention",
        "vta/backup/abort",
        "vta/backup/complete-export",
        "vta/backup/finalize-import",
        "vta/backup/get-chunk",
        "vta/backup/initiate-export",
        "vta/backup/initiate-import",
        "vta/backup/put-chunk",
        "vta/collection/claim",
        "vta/collection/list",
        "vta/collection/release",
        "vta/collection/settings/set",
        "vta/collection/settings/show",
        "vta/contexts/create",
        "vta/contexts/delete",
        "vta/contexts/get",
        "vta/contexts/list",
        "vta/contexts/preview-delete",
        "vta/contexts/secrets",
        "vta/contexts/update",
        "vta/contexts/update-did",
        "vta/credentials/issue",
        "vta/credentials/list",
        "vta/credentials/revoke",
        "vta/did-templates/create",
        "vta/did-templates/delete",
        "vta/did-templates/get",
        "vta/did-templates/list",
        "vta/did-templates/render",
        "vta/did-templates/update",
        "vta/dids/get",
        "vta/dids/list",
        "vta/dids/methods/list",
        "vta/management/reload-services",
        "vta/memory/delete",
        "vta/memory/get",
        "vta/memory/list",
        "vta/memory/put",
        "vta/metrics/show",
        "vta/notifications/deposit",
        "vta/notifications/dismiss",
        "vta/notifications/list",
        "vta/notifications/show",
        "vta/passkey-vms/enroll-challenge",
        "vta/passkey-vms/enroll-submit",
        "vta/passkey-vms/list",
        "vta/passkey-vms/revoke",
        "vta/pcs/applications/create",
        "vta/pcs/applications/delete",
        "vta/pcs/applications/show",
        "vta/pcs/attest",
        "vta/pcs/prove",
        "vta/pcs/root-accept",
        "vta/pcs/root-request",
        "vta/pcs/tokens/abandon",
        "vta/pcs/tokens/accept",
        "vta/pcs/tokens/request",
        "vta/pcs/trustee/deal",
        "vta/pcs/trustee/decrypt",
        "vta/pcs/trustee/enrol",
        "vta/pcs/trustee/justify",
        "vta/pcs/trustee/keys",
        "vta/pcs/trustee/read",
        "vta/pcs/verify-attestation",
        "vta/pcs/vetter/recover",
        "vta/pcs/vetter/show",
        "vta/pcs/vote",
        "vta/pcs/vote-encrypted",
        "vta/pcs/voter/accept",
        "vta/pcs/voter/read",
        "vta/pcs/voter/receipt",
        "vta/pcs/voter/receipts/list",
        "vta/pcs/voter/register",
        "vta/restore/status",
        "vta/seeds/list",
        "vta/seeds/rotate",
        "vta/services/disable",
        "vta/services/drain/cancel",
        "vta/services/drain/list",
        "vta/services/enable",
        "vta/services/get",
        "vta/services/list",
        "vta/services/report",
        "vta/services/rollback",
        "vta/services/update",
        "vta/webs/dids/create",
        "vta/webs/dids/delete",
        "vta/webs/dids/get",
        "vta/webs/dids/rotate-keys",
        "vta/webs/dids/update",
        "vta/webvh/agent-name/check",
        "vta/webvh/agent-name/disable",
        "vta/webvh/agent-name/enable",
        "vta/webvh/agent-name/list",
        "vta/webvh/agent-name/remove",
        "vta/webvh/agent-name/set",
        "vta/webvh/dids/create",
        "vta/webvh/dids/delete",
        "vta/webvh/dids/get",
        "vta/webvh/dids/realign-keys",
        "vta/webvh/dids/register-with-server",
        "vta/webvh/dids/rotate-keys",
        "vta/webvh/dids/update",
        "vta/webvh/servers/domains",
        "vta/webvh/servers/list",
        "vta/webvh/servers/reconcile",
        "vta/webvh/servers/register",
        "vta/webvh/servers/remove",
        "vta/webvh/servers/retire-orphan",
        "vta/witness/accept",
        "vta/witness/list",
        "vta/witness/open",
        "vta/witness/present",
    ];

    /// Every task served here is in [`ACTS_AS_SIGNER`], in
    /// [`COUNTERPARTY_TASKS`] or gated, whatever it is called, so a new one
    /// fails here until it is placed.
    #[test]
    fn every_served_task_is_placed() {
        let gated = is_gated;
        let counterparty = |slug: &str| COUNTERPARTY_TASKS.iter().any(|(s, _)| *s == slug);
        let unplaced: Vec<String> = served_slugs()
            .into_iter()
            .filter(|s| !gated(s) && !counterparty(s) && !ACTS_AS_SIGNER.contains(&s.as_str()))
            .collect();
        assert!(
            unplaced.is_empty(),
            "these served tasks are not placed. Does the handler use what the signer may do \
             here (its entry, its role, what it owns)? Then add the slug to ACTS_AS_SIGNER. Only \
             a task a sender with no entry may send belongs in COUNTERPARTY_TASKS, with the \
             reason: {unplaced:#?}"
        );
        for slug in ACTS_AS_SIGNER {
            assert!(
                !counterparty(slug) && !gated(slug),
                "{slug} is placed twice"
            );
        }
    }

    /// A counterparty's task is one a sender with no entry is admitted to, by
    /// the messaging intake's own rule.
    #[cfg(any(feature = "didcomm", feature = "tsp"))]
    #[test]
    fn a_counterparty_task_is_one_a_sender_with_no_entry_may_send() {
        for uri in crate::trust_tasks::dispatched_uris() {
            let slug = uri.parse::<TypeUri>().unwrap().slug().to_string();
            if COUNTERPARTY_TASKS.iter().any(|(s, _)| *s == slug) {
                assert!(
                    crate::messaging::auth::admits_without_entry(uri),
                    "{uri} needs an entry"
                );
            }
        }
        for (slug, why) in COUNTERPARTY_TASKS {
            assert!(!why.is_empty());
            assert!(slug_is_pinned(slug) || is_served(slug), "{slug} is no task");
        }
    }

    #[test]
    fn the_standing_families_name_what_they_must() {
        let acts = |slug: &str| {
            acts_here(
                &format!("https://trusttasks.org/spec/{slug}/0.1")
                    .parse()
                    .unwrap(),
            )
        };
        for slug in [
            "auth/authenticate",
            "auth/challenge",
            "auth/refresh",
            "auth/passkey/login/finish",
            "auth/passkey/enroll/finish",
            "auth/step-up/approver/enroll",
            "acl/swap-key",
            "acl/grant",
            "device/register",
            "vta/passkey-vms/enroll-submit",
            "vta/collection/claim",
            "provision/integration",
        ] {
            assert!(slug_is_pinned(slug), "{slug} is not pinned");
            assert_eq!(acts(slug), ActsHere::AsSigner, "{slug}");
        }
        // Held to the member's own decision besides.
        for slug in [
            "auth/oob/grant",
            "auth/step-up/approve-response",
            "task-consent/decision",
        ] {
            assert_eq!(acts(slug), ActsHere::AsSigner, "{slug}");
        }
        // This VTA answers no wallet sign-in: `auth/oob` is a relying party's.
        assert!(
            served_slugs()
                .iter()
                .all(|slug| !slug.starts_with("auth/oob/"))
        );
        for slug in ["keys/sign", "vta/contexts/update", "vault/release"] {
            assert_eq!(acts(slug), ActsHere::AsSigner, "{slug}");
        }
        for slug in ["vtc/join-requests/decide", "authority/x"] {
            assert_eq!(acts(slug), ActsHere::NotServed, "{slug}");
        }
        let answer: TypeUri = "https://trusttasks.org/spec/keys/list/0.2#response"
            .parse()
            .unwrap();
        assert_eq!(acts_here(&answer), ActsHere::Counterparty);
        for (prefix, why) in STANDING_FAMILIES {
            assert!(!why.is_empty());
            assert!(
                vti_specs::schema_index::type_uris()
                    .filter_map(|u| u.parse::<TypeUri>().ok())
                    .any(|u| u.slug().starts_with(prefix)),
                "{prefix} names no pinned task"
            );
        }
    }
}
