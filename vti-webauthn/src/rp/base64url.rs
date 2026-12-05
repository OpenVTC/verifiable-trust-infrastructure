//! Binary data carried in JSON as base64url.
//!
//! WebAuthn's JSON serialisations (WebAuthn L3 §5.1.8, §5.4) carry every
//! `ArrayBuffer` member as base64url without padding, and that is what
//! [`Base64UrlData`] writes. It reads more than it writes, because the
//! records and requests it must accept were written by other code:
//!
//! - base64url **or** standard base64, padded or not — a client that used
//!   `btoa` rather than a base64url encoder still round-trips;
//! - a JSON array of byte values — the shape some stored records hold
//!   (an RSA exponent, for one).

use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use serde::de::{self, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Bytes that serialise as unpadded base64url and deserialise from any
/// base64 alphabet (padded or not) or from an array of byte values.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct Base64UrlData(Vec<u8>);

impl Base64UrlData {
    /// The bytes.
    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }

    /// The bytes, owned.
    pub fn into_vec(self) -> Vec<u8> {
        self.0
    }

    /// Unpadded base64url, as it serialises.
    pub fn to_base64url(&self) -> String {
        URL_SAFE_NO_PAD.encode(&self.0)
    }
}

/// Decode `s` from base64url or standard base64, padded or not.
pub fn decode_lenient(s: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD
        .decode(s)
        .or_else(|_| URL_SAFE.decode(s))
        .or_else(|_| STANDARD.decode(s))
        .or_else(|_| STANDARD_NO_PAD.decode(s))
        .ok()
}

impl fmt::Debug for Base64UrlData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Base64UrlData({})", self.to_base64url())
    }
}

impl fmt::Display for Base64UrlData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_base64url())
    }
}

impl AsRef<[u8]> for Base64UrlData {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl std::ops::Deref for Base64UrlData {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl From<Vec<u8>> for Base64UrlData {
    fn from(v: Vec<u8>) -> Self {
        Self(v)
    }
}

impl From<&[u8]> for Base64UrlData {
    fn from(v: &[u8]) -> Self {
        Self(v.to_vec())
    }
}

impl From<Base64UrlData> for Vec<u8> {
    fn from(v: Base64UrlData) -> Self {
        v.0
    }
}

impl Serialize for Base64UrlData {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_base64url())
    }
}

impl<'de> Deserialize<'de> for Base64UrlData {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Base64UrlData;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a base64url string or an array of bytes")
            }

            fn visit_str<E: de::Error>(self, s: &str) -> Result<Self::Value, E> {
                decode_lenient(s)
                    .map(Base64UrlData)
                    .ok_or_else(|| E::custom("invalid base64"))
            }

            fn visit_bytes<E: de::Error>(self, b: &[u8]) -> Result<Self::Value, E> {
                Ok(Base64UrlData(b.to_vec()))
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut out = Vec::with_capacity(seq.size_hint().unwrap_or(0).min(4096));
                while let Some(b) = seq.next_element::<u8>()? {
                    out.push(b);
                }
                Ok(Base64UrlData(out))
            }
        }
        deserializer.deserialize_any(V)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serialises_unpadded_base64url() {
        let d = Base64UrlData::from(vec![0xfb, 0xff, 0x01]);
        assert_eq!(serde_json::to_string(&d).unwrap(), "\"-_8B\"");
    }

    #[test]
    fn reads_every_base64_alphabet_and_byte_arrays() {
        let want = vec![0xfbu8, 0xff, 0x01, 0x02];
        for s in [
            "\"-_8BAg\"",
            "\"-_8BAg==\"",
            "\"+/8BAg==\"",
            "\"+/8BAg\"",
            "[251,255,1,2]",
        ] {
            let d: Base64UrlData = serde_json::from_str(s).unwrap_or_else(|e| panic!("{s}: {e}"));
            assert_eq!(d.as_slice(), want.as_slice(), "{s}");
        }
    }

    #[test]
    fn refuses_garbage() {
        assert!(serde_json::from_str::<Base64UrlData>("\"!!!\"").is_err());
        assert!(serde_json::from_str::<Base64UrlData>("[256]").is_err());
        assert!(serde_json::from_str::<Base64UrlData>("12").is_err());
    }
}
