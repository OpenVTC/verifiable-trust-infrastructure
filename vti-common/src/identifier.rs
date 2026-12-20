//! Server-side re-export of the canonical identifier validator.
//!
//! The pure rules now live in [`vta_sdk::identifier`] so **clients** can apply
//! the same security-relevant gate without depending on this server-only crate
//! (see issue #392). This module is a thin wrapper that maps the SDK's
//! dependency-light [`ValidationError`](vta_sdk::identifier::ValidationError)
//! onto the server's [`AppError`] for `?`-ergonomics at the route handlers.
//!
//! See [`vta_sdk::identifier`] for the rationale behind the narrow
//! `[A-Za-z0-9._-]` character class and 64-byte cap.

use crate::error::AppError;

pub use vta_sdk::identifier::MAX_IDENTIFIER_LEN;

/// Validate a caller-supplied identifier (context ID, template name, slug).
///
/// Thin wrapper over [`vta_sdk::identifier::validate_identifier`] that converts
/// the SDK [`ValidationError`](vta_sdk::identifier::ValidationError) into an
/// [`AppError::Validation`]; the message is preserved verbatim. See the SDK
/// function for the accepted character class and the injection shapes it
/// rejects.
pub fn validate_identifier(label: &str, value: &str) -> Result<(), AppError> {
    vta_sdk::identifier::validate_identifier(label, value).map_err(|e| AppError::Validation(e.0))
}

/// Maximum accepted DID length, in bytes: the Trust Task suite's convention,
/// 8,192 (trust-tasks-tf #1648), which a post-quantum `did:peer:2` client
/// identity fits. Still a bound: a DID lands as a store key, in log lines and
/// in in-memory maps, so an unbounded "DID" would be an abuse / DoS lever. And
/// [`MAX_DID_URL_LEN`], 16,384, for the one DID URL [`validate_did`] admits (a
/// `did:scid` with its `src` locator).
pub use vta_sdk::identifier::{MAX_DID_LEN, MAX_DID_URL_LEN};

/// Validate a caller-supplied DID before it's used as a store key (or
/// resolved). Unlike [`validate_identifier`] (slug rules), a DID
/// legitimately contains `:` separators, so this accepts the DID-Core
/// method-specific-id character class (`ALPHA / DIGIT / "." / "-" /
/// "_" / pct-encoded / ":"`) and a `did:` prefix — but still rejects
/// control characters, whitespace, NUL, `/`, and non-ASCII, any of
/// which would let a caller inject into logs or traverse adjacent
/// store-keyspace prefixes when the value lands as a key.
///
/// One shape more is accepted: a `did:scid` DID URL whose only query is the
/// `src` locator (`did:scid:vh:1:<scid>?src=example.com/alice`, VTI-KEY-160).
/// `src` names a host and path, so it may carry `/`; the DID before it is held
/// to the class above, and nothing else may follow `?`. A caller that keys a
/// store by the DID keys it by [`vta_sdk::did_scid::identity`], which has no
/// `src`.
pub fn validate_did(label: &str, value: &str) -> Result<(), AppError> {
    if value.is_empty() {
        return Err(AppError::Validation(format!("{label} must not be empty")));
    }
    // Bounded before anything else reads it: the whole value as a DID URL,
    // then the DID within it as a DID.
    if value.len() > MAX_DID_URL_LEN {
        return Err(AppError::Validation(format!(
            "{label} is {} bytes; maximum is {MAX_DID_URL_LEN}",
            value.len()
        )));
    }
    if !value.starts_with("did:") {
        return Err(AppError::Validation(format!(
            "{label} is not a DID (must start with 'did:')"
        )));
    }
    let (did, src) = match vta_sdk::did_scid::src(value) {
        Some(src) => (&value[..value.len() - src.len() - "?src=".len()], Some(src)),
        None => (value, None),
    };
    if did.len() > MAX_DID_LEN {
        return Err(AppError::Validation(format!(
            "{label} is {} bytes; maximum is {MAX_DID_LEN}",
            did.len()
        )));
    }
    for (i, ch) in did.chars().enumerate() {
        let ok = ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_' | ':' | '%');
        if !ok {
            return Err(AppError::Validation(format!(
                "{label} contains an invalid character {ch:?} at position {i}"
            )));
        }
    }
    if let Some(src) = src {
        let offset = did.len() + "?src=".len();
        for (i, ch) in src.chars().enumerate() {
            let ok = ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_' | ':' | '%' | '/');
            if !ok {
                return Err(AppError::Validation(format!(
                    "{label} contains an invalid character {ch:?} at position {}",
                    offset + i
                )));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_common_identifier_shapes() {
        for ok in [
            "myapp",
            "My-App_1",
            "context.v2",
            "a",
            "0",
            "didcomm-mediator",
            "_private",
            "CamelCase",
        ] {
            validate_identifier("id", ok).unwrap_or_else(|e| panic!("{ok:?} rejected: {e:?}"));
        }
    }

    #[test]
    fn rejects_empty() {
        let err = validate_identifier("id", "").expect_err("empty must be rejected");
        assert!(matches!(err, AppError::Validation(_)), "got {err:?}");
    }

    #[test]
    fn rejects_separator_injection() {
        // These are the concrete attack shapes: a caller who can inject
        // `:` can collide with or escape adjacent store namespaces.
        for bad in [
            "global:evil",     // collides with tpl:global: prefix
            "../../etc",       // path traversal shape
            "a:b:c",           // keyspace separator
            "my/ctx",          // path separator
            "with space",      // whitespace
            "tab\there",       // control chars
            "with\nnewline",   // newline injection
            "null\0byte",      // null byte
            "unicode:§§",      // non-ASCII
            "quote\"injected", // quote shape
        ] {
            validate_identifier("id", bad).expect_err(&format!("{bad:?} must be rejected"));
        }
    }

    #[test]
    fn rejects_too_long() {
        let long = "a".repeat(MAX_IDENTIFIER_LEN + 1);
        let err = validate_identifier("id", &long).expect_err("overlong must be rejected");
        assert!(matches!(err, AppError::Validation(_)), "got {err:?}");
    }

    #[test]
    fn accepts_exactly_at_limit() {
        let edge = "a".repeat(MAX_IDENTIFIER_LEN);
        validate_identifier("id", &edge).expect("exactly-at-limit must pass");
    }

    #[test]
    fn error_message_names_the_field() {
        let err = validate_identifier("context_id", "bad:id").expect_err("rejected");
        let msg = format!("{err:?}");
        assert!(
            msg.contains("context_id"),
            "error must name the field it is validating — got {msg}"
        );
    }

    #[test]
    fn validate_did_accepts_real_dids() {
        for ok in [
            "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
            "did:webvh:QmSCID:example.com",
            "did:web:example.com:user:alice",
            "did:peer:2.Ez6LS",
            "did:scid:vh:1:QmSCID",
            "did:scid:vh:1:QmSCID?src=example.com/alice",
            "did:scid:vh:1:QmSCID?src=localhost%3A8000",
        ] {
            validate_did("did", ok).unwrap_or_else(|e| panic!("{ok:?} rejected: {e:?}"));
        }
    }

    /// The `src` locator is the only query a DID may carry here, and only on a
    /// did:scid (VTI-KEY-160).
    #[test]
    fn validate_did_admits_only_a_scid_src_query() {
        for bad in [
            "did:webvh:Qm:example.com?src=a",
            "did:scid:vh:1:Qm?versionId=1",
            "did:scid:vh:1:Qm?src=a&x=1",
            "did:scid:vh:1:Qm?src=a#key-1",
            "did:scid:vh:1:Q/m?src=a",
            "did:scid:vh:1:Qm?src=a b",
            "did:scid:vh:1:Qm?src=",
        ] {
            validate_did("did", bad).expect_err(&format!("{bad:?} must be rejected"));
        }
    }

    #[test]
    fn validate_did_rejects_malicious_or_malformed() {
        for bad in [
            "",                  // empty
            "z6MkNotADid",       // missing did: prefix
            "did:key:z\0null",   // NUL byte
            "did:key:a/b",       // path separator
            "did:key:a b",       // whitespace
            "did:key:tab\there", // control char
            "did:key:§§",        // non-ASCII
        ] {
            validate_did("did", bad).expect_err(&format!("{bad:?} must be rejected"));
        }
        // Over-cap.
        let long = format!("did:key:{}", "a".repeat(MAX_DID_LEN));
        validate_did("did", &long).expect_err("overlong must be rejected");
    }

    /// A DID of up to 8,192 characters passes, one of 8,193 does not
    /// (trust-tasks-tf #1648).
    #[test]
    fn validate_did_admits_exactly_the_conventions_did_bound() {
        let at = format!("did:key:z{}", "a".repeat(MAX_DID_LEN - "did:key:z".len()));
        assert_eq!(at.len(), 8_192);
        validate_did("did", &at).expect("an 8,192-character DID passes");
        let over = format!("{at}a");
        assert_eq!(over.len(), 8_193);
        validate_did("did", &over).expect_err("an 8,193-character DID is refused");
    }

    /// Passkey login, member operations and the rest refused an ML-DSA-87
    /// `did:key` (3,552 characters) at the old 1,024-byte cap.
    #[test]
    fn validate_did_admits_an_ml_dsa_87_did_key() {
        use vta_signing::Signer as _;
        let did =
            vta_signing::SigningSecret::ml_dsa_from_seed(vta_signing::Algorithm::MlDsa87, &[9; 32])
                .expect("ML-DSA-87 key")
                .public_key()
                .to_did_key();
        assert!(did.len() > 3_400, "an ML-DSA-87 did:key: {}", did.len());
        validate_did("did", &did).expect("an ML-DSA-87 did:key passes");
    }

    /// The one DID URL admitted — a `did:scid` with its `src` — is bounded at
    /// 16,384 as a whole, and the DID inside it at 8,192.
    #[test]
    fn validate_did_bounds_a_scid_src_url_as_a_did_url() {
        let prefix = "did:scid:vh:1:Qm?src=";
        let at = format!("{prefix}{}", "a".repeat(MAX_DID_URL_LEN - prefix.len()));
        assert_eq!(at.len(), 16_384);
        validate_did("did", &at).expect("a 16,384-character DID URL passes");
        let over = format!("{at}a");
        assert_eq!(over.len(), 16_385);
        validate_did("did", &over).expect_err("a 16,385-character DID URL is refused");

        let did = format!(
            "did:scid:vh:1:Q{}",
            "m".repeat(MAX_DID_LEN - "did:scid:vh:1:Q".len())
        );
        assert_eq!(did.len(), 8_192);
        validate_did("did", &format!("{did}?src=example.com")).expect("an 8,192-character DID");
        validate_did("did", &format!("{did}m?src=example.com"))
            .expect_err("an 8,193-character DID is refused inside a DID URL too");
    }
}
