//! The grant a setup DID needs on a VTA whose own identity is at key
//! assurance level 2 or 3.
//!
//! At level 1 a setup DID provisions on a grant scoped to the context it
//! provisions into ([`super::authz`]'s hint). At level 2 or 3 it cannot: the
//! integration's authorization credential is signed through `vta/dids/attest`
//! as the VTA's own identity (VTI-VTA-009), which needs `sign-attestation` for
//! that identity — held only by an administrator with unrestricted act scope,
//! a super-admin. A grant scoped to one context can never pass, so a setup
//! wizard printing one sends the operator round a loop that ends in
//! "Provisioning failed after auth".
//!
//! This module tells the two apart from the VTA's DID document, before the
//! operator runs anything, and recognises the VTA's refusal afterwards, so
//! every setup that provisions through this SDK can print the grant that
//! works.

use serde_json::Value;

use crate::error::VtaError;
use crate::key_assurance::{KeyAssuranceLevel, read_declaration};

/// Why a level-2 VTA needs a super-admin grant, in one line an operator
/// reads beside the command.
pub const SUPER_ADMIN_GRANT_WHY: &str = "this VTA's own identity is at key assurance level 2, \
    so the integration's authorization credential is signed as the VTA's own identity \
    (VTI-VTA-009), which needs sign-attestation for it: only a super-admin grant (no \
    --contexts) carries that, and a grant scoped to one context is refused";

/// The risk a super-admin grant carries, in one line an operator reads beside
/// the command (#3382 review, S1).
///
/// Why the grant is not narrowed with `--capabilities` to what provisioning
/// itself checks (`key-export`, `sign-attestation`, and `persona-holder` for
/// a holder): a capability narrowing does not bound a super-admin's
/// role-and-scope powers, and the claim rotation carries it to the successor
/// (VTI-CLT-029, the same entry on a new key), so the integration's
/// long-term administrator would keep only that set and lose what it uses
/// afterwards (a VTC's `keys/sign-jws`, for one). So the grant stays whole,
/// and the operator is told plainly what it is.
pub const SUPER_ADMIN_GRANT_RISK: &str = "Until it is claimed or its claim deadline \
    passes, this setup key is a super-admin of the whole VTA: run the setup promptly, on a \
    trusted host.";

/// The alternative to a super-admin grant, for the same operator.
pub const LEVEL_ONE_ALTERNATIVE: &str = "Alternatively, provision against a VTA at key \
    assurance level 1 (vta setup's default), where a grant scoped to the context is enough.";

/// Whether provisioning from the VTA whose own DID document is `vta_document`
/// needs a super-admin: the document is a key-role identity, with `keyRoles`
/// or a `keyAssurance` that is not a well-formed level 1.
///
/// The negation of `vta_key_roles::is_single_key_identity`, the classifier
/// the VTA itself gates on, which sits above this crate. A malformed
/// declaration reads as key-role, as it does there: a document that claims
/// more than level 1 is never treated as level 1.
#[must_use]
pub fn provisioning_needs_super_admin(vta_document: &Value) -> bool {
    vta_document.get("keyRoles").is_some()
        || !read_declaration(vta_document).is_ok_and(|d| d.level == KeyAssuranceLevel::SingleKey)
}

/// Resolve `vta_did` and answer [`provisioning_needs_super_admin`] for its
/// document. `None` when the document cannot be resolved: the caller then
/// prints what it printed before and lets the VTA's refusal decide (see
/// [`is_attestation_refusal`]).
pub async fn vta_provisioning_needs_super_admin(vta_did: &str) -> Option<bool> {
    let resolver = crate::resolver::shared_did_resolver_from_env().await.ok()?;
    let resolved = resolver.resolve(vta_did).await.ok()?;
    let doc = serde_json::to_value(&resolved.doc).ok()?;
    Some(provisioning_needs_super_admin(&doc))
}

/// The super-admin grant for `setup_did`: `--role admin` with no
/// `--contexts`, which is an unrestricted administrator.
///
/// A flow that mints (`rolls_over`) gets a bootstrap entry with a claim
/// deadline (VTI-ACL-053, VTI-CLT-014), as the scoped form does; a holder client
/// (`holder`) also needs `persona-holder`, which no role carries.
#[must_use]
pub fn super_admin_grant_command(setup_did: &str, rolls_over: bool, holder: bool) -> String {
    let mut hint = if rolls_over {
        format!("pnm acl create --did {setup_did} --role admin --claim-by 1h")
    } else {
        format!("pnm acl create --did {setup_did} --role admin")
    };
    if holder {
        hint.push_str(" --capabilities persona-holder");
    }
    hint
}

/// Whether `err` is the VTA refusing a provisioning because the caller lacks
/// `sign-attestation` for its own identity (a level-2 or level-3 VTA,
/// `provision_integration::vta_keys::provisioning_refusal`): a `Forbidden`
/// whose detail names the capability.
#[must_use]
pub fn is_attestation_refusal(err: &VtaError) -> bool {
    matches!(err, VtaError::Forbidden(detail) if detail.contains("sign-attestation"))
}

/// Stands for the DID of the setup key the next run makes.
const NEW_SETUP_DID: &str = "<new setup DID>";

/// What an operator runs after [`is_attestation_refusal`]: `setup_did`
/// already holds a grant (the scoped one the VTA refused). `pnm acl create`
/// refuses a DID that has an entry, and one whose entry was deleted
/// (VTI-ACL-086), so the wider grant goes to a new setup DID. Plain text, the
/// commands verbatim, one per line.
///
/// The delete drops the whole entry, so the fix is stated for a setup DID
/// scoped to one context (the runners' ephemeral key), as the VTA's own
/// refusal states it: a standing administrator that followed it would lose
/// its narrowings (#3382 review, L3).
#[must_use]
pub fn attestation_refusal_fix(setup_did: &str, rolls_over: bool, holder: bool) -> String {
    format!(
        "Why: {SUPER_ADMIN_GRANT_WHY}. Fix, for a setup DID scoped to one context: remove \
         {setup_did}'s grant, start the setup again with a new setup key (a DID whose grant was \
         removed cannot be granted again), and give the new DID the super-admin form:\n  \
         pnm acl delete {setup_did}\n  {}\n{SUPER_ADMIN_GRANT_RISK}\n{LEVEL_ONE_ALTERNATIVE}",
        super_admin_grant_command(NEW_SETUP_DID, rolls_over, holder)
    )
}

/// The fix to append to a provisioning failure: a newline and
/// [`attestation_refusal_fix`] when `err` is [`is_attestation_refusal`],
/// else empty. Every provisioning flow rolls the setup DID over, so the
/// grant is the bootstrap (`--claim-by`) form.
pub(crate) fn refusal_fix_suffix(err: &VtaError, setup_did: &str, holder: bool) -> String {
    if is_attestation_refusal(err) {
        format!("\n{}", attestation_refusal_fix(setup_did, true, holder))
    } else {
        String::new()
    }
}

/// [`refusal_fix_suffix`] for a [`ProvisionError`](super::error::ProvisionError),
/// which carries the VTA's refusal as `Rpc`.
pub(crate) fn provision_refusal_fix_suffix(
    err: &super::error::ProvisionError,
    setup_did: &str,
    holder: bool,
) -> String {
    match err {
        super::error::ProvisionError::Rpc(e) => refusal_fix_suffix(e, setup_did, holder),
        _ => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_level_one_document_needs_no_super_admin() {
        let doc = json!({ "id": "did:webvh:Qm:vta.example" });
        assert!(!provisioning_needs_super_admin(&doc));
        let doc = json!({ "id": "did:webvh:Qm:vta.example", "keyAssurance": { "level": 1 } });
        assert!(!provisioning_needs_super_admin(&doc));
    }

    #[test]
    fn a_key_role_document_needs_a_super_admin() {
        for doc in [
            json!({ "id": "did:webvh:Qm:vta.example", "keyAssurance": { "level": 2 } }),
            json!({ "id": "did:webvh:Qm:vta.example", "keyRoles": {} }),
            // A malformed declaration is never read as level 1.
            json!({ "id": "did:webvh:Qm:vta.example", "keyAssurance": { "level": 9 } }),
        ] {
            assert!(provisioning_needs_super_admin(&doc), "{doc}");
        }
    }

    #[test]
    fn the_super_admin_grant_has_no_contexts() {
        assert_eq!(
            super_admin_grant_command("did:key:zSetup", true, false),
            "pnm acl create --did did:key:zSetup --role admin --claim-by 1h"
        );
        assert_eq!(
            super_admin_grant_command("did:key:zSetup", false, true),
            "pnm acl create --did did:key:zSetup --role admin --capabilities persona-holder"
        );
    }

    #[test]
    fn the_attestation_refusal_is_recognised_and_fixed_verbatim() {
        let refusal = VtaError::Forbidden(
            "provisioning an integration issues its authorization credential as this VTA's \
             own identity (did:webvh:Qm:vta.example), which is at key assurance level 2 or 3, \
             so the caller must hold sign-attestation for it"
                .into(),
        );
        assert!(is_attestation_refusal(&refusal));
        assert!(!is_attestation_refusal(&VtaError::Forbidden(
            "not authorized".into()
        )));
        let fix = attestation_refusal_fix("did:key:zSetup", true, false);
        assert!(fix.contains("VTI-VTA-009"), "{fix}");
        assert!(
            fix.contains(
                "\n  pnm acl delete did:key:zSetup\n  pnm acl create --did <new setup DID> \
                 --role admin --claim-by 1h\n"
            ),
            "{fix}"
        );
        // The commands carry no `--contexts` value (the why names the flag).
        assert!(
            fix.lines()
                .filter(|l| l.trim_start().starts_with("pnm "))
                .all(|l| !l.contains("--contexts")),
            "{fix}"
        );
        assert!(fix.contains("key assurance level 1"), "{fix}");
        assert!(
            fix.contains("Fix, for a setup DID scoped to one context:"),
            "{fix}"
        );
        assert!(fix.contains(SUPER_ADMIN_GRANT_RISK), "{fix}");
    }
}
