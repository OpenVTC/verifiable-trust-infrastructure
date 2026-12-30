//! Sealed marker type representing operations-layer internal authority.
//!
//! Some operations need to load the VTA's own signing material (e.g. the
//! provision-integration flow needs `{vta_did}#key-0` and
//! `{vta_did}#sealed-transfer-0` to issue VCs and sign producer
//! assertions). The user-facing caller has already been authorised
//! upstream as a context admin; loading the VTA's own keys is a
//! server-internal step, not an action attributable to the user.
//!
//! Historically this was expressed by synthesising a fake "super admin"
//! `AuthClaims` via `AuthClaims::server_internal_super_admin`. That had
//! two problems:
//!
//! 1. The synthesised claim was *byte-indistinguishable* from a genuine
//!    super-admin claim except for a `did: "internal:..."` prefix, which
//!    is a naming convention not a type-system guarantee.
//! 2. Any future call site — including a route handler introduced by an
//!    unrelated refactor — could call `server_internal_super_admin` and
//!    fully bypass the JWT/session/ACL pipeline. Auditors had to grep
//!    every `_super_admin` call to confirm intent.
//!
//! [`InternalAuthority`] replaces that pattern with a sealed marker
//! type. The constructor `InternalAuthority::new` is `pub(super)`, so
//! only sibling modules under `crate::operations::*` can construct one.
//! Route handlers (`crate::routes::*`) cannot. Operations that previously
//! took `&AuthClaims` and synthesised a super-admin claim now take an
//! `InternalAuthority` by value, making the elevation explicit at the
//! call site and unforgeable from outside the operations layer.

/// Marker type proving the caller is an operations-layer internal step.
///
/// Construct via `InternalAuthority::new`, which is `pub(super)` so
/// only `crate::operations::*` siblings can instantiate. Carries a
/// purpose tag for audit logging.
///
/// `Debug` is hand-implemented so the purpose surfaces in audit logs
/// without leaking any other field. `Clone` is intentionally **not**
/// derived — passing the authority by value once forces the call site
/// to be intentional about each elevation.
pub struct InternalAuthority {
    purpose: &'static str,
}

impl InternalAuthority {
    /// Construct an internal-authority token tagged with the operation
    /// that's elevating. `pub(super)` so only sibling modules under
    /// `crate::operations::*` can call this — route handlers cannot.
    ///
    /// `purpose` is used for audit logging (`actor = "internal:<purpose>"`)
    /// so an auditor can grep operation names from access logs.
    #[must_use]
    pub(super) fn new(purpose: &'static str) -> Self {
        Self { purpose }
    }

    /// [`Self::new`] for tests outside `operations` that walk the
    /// internal-authority doors (the retired-key door census).
    #[cfg(test)]
    #[must_use]
    pub(crate) fn for_tests(purpose: &'static str) -> Self {
        Self { purpose }
    }

    /// The purpose tag passed at construction. Used by callers to render
    /// an audit-log actor field in the form `internal:<purpose>`.
    #[must_use]
    pub fn purpose(&self) -> &'static str {
        self.purpose
    }

    /// Render the audit-log actor string for this authority.
    /// Mirrors the `did: "internal:..."` shape of the legacy
    /// `server_internal_super_admin` so existing log queries still match.
    #[must_use]
    pub fn audit_actor(&self) -> String {
        format!("internal:{}", self.purpose)
    }

    /// The claims for a step this VTA takes **on its own initiative** over
    /// the records of one context, where no caller exists to authorise it —
    /// a maintenance pass at start, say.
    ///
    /// Least privilege, not the super-admin claim this type replaced: admin of
    /// `context_id` alone, so an operation that checks `require_context`
    /// against any other context still refuses. The subject is
    /// [`Self::audit_actor`] (`internal:<purpose>`), never a `did:`, so every
    /// audit row the operation writes names this VTA's own maintenance as the
    /// actor (VTI-AUD-002) and cannot be mistaken for a caller's. Consumes the
    /// authority, like every other elevation.
    ///
    /// `None` for an empty `context_id`: an empty scope reads as unrestricted.
    #[must_use]
    pub fn context_admin_claims(self, context_id: &str) -> Option<crate::auth::AuthClaims> {
        if context_id.is_empty() {
            return None;
        }
        Some(claims_in(&self.audit_actor(), context_id))
    }
}

/// The claims for a background step this VTA takes as `actor`: an administrator
/// of `context_id` alone. The step has no caller whose entry could be read, and
/// these claims say so ([`AuthClaims::is_internal_principal`]). Each file that
/// makes them is listed in `tests/it/internal_claims_census.rs`.
///
/// [`AuthClaims::is_internal_principal`]: crate::auth::AuthClaims::is_internal_principal
pub(crate) fn claims_in(actor: &str, context_id: &str) -> crate::auth::AuthClaims {
    let mut claims = claims_everywhere(actor);
    if context_id.is_empty() {
        // An empty list would be every context: none instead.
        claims.role = crate::acl::Role::Monitor;
    } else {
        claims.allowed_contexts = vec![context_id.to_string()];
    }
    claims
}

/// [`claims_in`] for a step over records of every context, or of none.
pub(crate) fn claims_everywhere(actor: &str) -> crate::auth::AuthClaims {
    crate::auth::AuthClaims {
        did: actor.to_string(),
        role: crate::acl::Role::Admin,
        allowed_contexts: Vec::new(),
        // No session and no wire factor: the authority is this process.
        session_id: if actor.starts_with("internal:") {
            actor.to_string()
        } else {
            format!("internal:{actor}")
        },
        access_expires_at: 0,
        issued_at: 0,
        amr: vec!["internal".to_string()],
        acr: String::new(),
    }
}

impl std::fmt::Debug for InternalAuthority {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InternalAuthority")
            .field("purpose", &self.purpose)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::InternalAuthority;

    #[test]
    fn maintenance_claims_reach_one_context_and_name_the_vta_as_actor() {
        let claims = InternalAuthority::new("did-host-sign-in")
            .context_admin_claims("ops")
            .unwrap();
        assert_eq!(claims.did, "internal:did-host-sign-in");
        assert!(claims.require_admin().is_ok());
        assert!(claims.has_context_access("ops"));
        assert!(!claims.has_context_access("payroll"));
        assert!(!claims.is_super_admin());
        assert!(claims.stands_without_entry());
    }

    #[test]
    fn background_claims_keep_their_actor_and_never_widen() {
        let scoped = super::claims_in("vta:step", "ops");
        assert_eq!(scoped.did, "vta:step");
        assert!(scoped.is_internal_principal());
        assert!(scoped.has_context_access("ops") && !scoped.has_context_access("payroll"));
        assert!(super::claims_everywhere("vta:step").is_super_admin());
        let none = super::claims_in("vta:step", "");
        assert!(none.require_admin().is_err() && !none.has_context_access("ops"));
    }

    #[test]
    fn an_empty_context_is_never_widened_to_every_context() {
        assert!(
            InternalAuthority::new("did-host-sign-in")
                .context_admin_claims("")
                .is_none()
        );
    }
}
