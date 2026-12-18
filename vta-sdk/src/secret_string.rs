//! [`SecretString`]: private key text a type has to clone or store.

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// Private key material as text (multibase), for a type that must be
/// `Clone` or `Serialize` — a client identity, a stored session.
///
/// Every copy is zeroized when dropped, `Debug` prints `<redacted>`, and its
/// `Clone`, `Serialize` and `Deserialize` are written by hand so the secret
/// census (`vta-sdk/tests/secret_debug_census.rs`) sees no derive over a
/// `String`: the same shape as
/// `sealed_transfer::template_bootstrap::SealedPrivateKey`, for carriers
/// outside a sealed payload.
pub struct SecretString(Zeroizing<String>);

impl SecretString {
    /// Take ownership of the secret text.
    pub fn new(secret: impl Into<String>) -> Self {
        Self(Zeroizing::new(secret.into()))
    }

    /// The text, borrowed, at the moment it is used.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }
}

/// Written by hand: the copy is a [`Zeroizing`] buffer, cleared on drop.
impl Clone for SecretString {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl PartialEq for SecretString {
    fn eq(&self, other: &Self) -> bool {
        *self.0 == *other.0
    }
}

impl Eq for SecretString {}

/// Written by hand so the secret never reaches a log.
impl std::fmt::Debug for SecretString {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("<redacted>")
    }
}

/// Written by hand, not derived: serialized as the plain string, only where
/// the carrier itself is a secret store.
impl Serialize for SecretString {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for SecretString {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer).map(Self::new)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_is_redacted_and_round_trips_as_a_plain_string() {
        let s = SecretString::new("z6MkSecret");
        assert_eq!(format!("{s:?}"), "<redacted>");
        let json = serde_json::to_string(&s).unwrap();
        assert_eq!(json, "\"z6MkSecret\"");
        let back: SecretString = serde_json::from_str(&json).unwrap();
        assert_eq!(back.expose(), "z6MkSecret");
        assert_eq!(back.clone(), s);
    }
}
