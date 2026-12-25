//! `acl/revoke/0.4` `{kind: entry}`: removing an entry while stating what
//! becomes of its dependants — the entries and grants it wrote (VTI-ACL-074 –
//! VTI-ACL-076).

use serde_json::{Value, json};

/// What becomes of a removed entry's dependants (VTI-ACL-076).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum RevokeDisposition {
    /// Transfer each dependant the named administrator could write to it,
    /// and suspend the rest.
    Adopt(String),
    /// Suspend every dependant until an administrator re-establishes it.
    Suspend,
}

/// The `acl/revoke/0.4` payload removing `subject`'s entry.
pub fn revoke_entry_payload(
    subject: &str,
    disposition: Option<&RevokeDisposition>,
    compromised: bool,
    reason: Option<&str>,
) -> Value {
    let mut revocation = json!({ "kind": "entry" });
    match disposition {
        Some(RevokeDisposition::Adopt(adopter)) => {
            revocation["disposition"] = json!({ "kind": "adopt", "adopter": adopter });
        }
        Some(RevokeDisposition::Suspend) => {
            revocation["disposition"] = json!({ "kind": "suspend" });
        }
        None => {}
    }
    if compromised {
        revocation["compromised"] = json!(true);
    }
    let mut payload = json!({ "subject": subject, "revocation": revocation });
    if let Some(r) = reason {
        payload["reason"] = json!(r);
    }
    payload
}

/// The `acl/revoke/0.4` response: the generated type, so the SDK never
/// restates the specification's shape.
#[cfg(feature = "specs-core")]
pub type RevokeEntryResult = vti_specs::acl::revoke::v0_4::Response;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payload_states_the_disposition() {
        let p = revoke_entry_payload(
            "did:key:zA",
            Some(&RevokeDisposition::Adopt("did:key:zB".into())),
            false,
            Some("left"),
        );
        assert_eq!(
            p,
            json!({"subject": "did:key:zA", "reason": "left", "revocation": {
                "kind": "entry", "disposition": {"kind": "adopt", "adopter": "did:key:zB"}}})
        );
        let p = revoke_entry_payload("did:key:zA", Some(&RevokeDisposition::Suspend), true, None);
        assert_eq!(
            p["revocation"],
            json!({"kind": "entry", "disposition": {"kind": "suspend"}, "compromised": true})
        );
    }
}
