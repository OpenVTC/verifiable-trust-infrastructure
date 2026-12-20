//! The two `__Host-` cookies the provider sets: the authorization cookie and
//! the provider-session cookie.
//!
//! Built with `format!`, as `vtc-service/src/member_portal/cookies.rs` builds
//! its own (plan §2.4): no cookie crate. The `__Host-` prefix makes a browser
//! refuse the cookie unless it is `Secure`, has `Path=/` and no `Domain`, so a
//! sibling subdomain cannot set or shadow it.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;

/// The authorization cookie: the id of the authorization request the browser
/// started (note §3.2 rule 2).
pub const AUTHZ_COOKIE: &str = "__Host-oidc_authz";
/// The provider-session cookie (note §3.7).
pub const SESSION_COOKIE: &str = "__Host-oidc_session";

/// A `Set-Cookie` value: `Secure`, `HttpOnly`, `SameSite=Lax`, path `/`, ending
/// after `max_age_secs` (at least one second).
pub fn set_cookie(name: &str, value: &str, max_age_secs: u64) -> String {
    format!(
        "{name}={value}; Max-Age={}; Path=/; Secure; HttpOnly; SameSite=Lax",
        max_age_secs.max(1)
    )
}

/// A `Set-Cookie` value that removes the cookie.
pub fn clear_cookie(name: &str) -> String {
    format!("{name}=; Max-Age=0; Path=/; Secure; HttpOnly; SameSite=Lax")
}

/// A fresh authorization request id: 128 random bits, unpadded base64url.
pub fn new_authz_id() -> String {
    B64.encode(rand::random::<[u8; 16]>())
}

/// A fresh session id: 256 random bits, unpadded base64url.
pub fn new_session_id() -> String {
    B64.encode(rand::random::<[u8; 32]>())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_cookie_is_host_prefixed_secure_httponly_and_lax() {
        let c = set_cookie(SESSION_COOKIE, "v", 90);
        assert!(c.starts_with("__Host-oidc_session=v;"), "{c}");
        for part in ["Max-Age=90", "Path=/", "Secure", "HttpOnly", "SameSite=Lax"] {
            assert!(c.contains(part), "{c}");
        }
        assert!(!c.contains("Domain"), "{c}");
        assert!(set_cookie("n", "v", 0).contains("Max-Age=1"));
    }

    #[test]
    fn ids_have_the_expected_shape_and_differ() {
        let (a, b) = (new_authz_id(), new_authz_id());
        assert!(crate::store::is_authz_id(&a), "{a}");
        assert_ne!(a, b);
        assert_eq!(new_session_id().len(), 43);
    }
}
