//! The document types the general signing doors (`keys/sign-document`,
//! `keys/derive-and-sign-document`) never sign (VTI-KEY-089, item 7a).
//!
//! Some document types carry a person's decision — an approver's consent, a
//! step-up approval, a wallet sign-in — and a receiver cannot tell one signed
//! by a general signing door from one the person made. Each is listed once,
//! here, and both general doors read this table. A persona signs them only
//! through `vault/sign-trust-task`.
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
}
