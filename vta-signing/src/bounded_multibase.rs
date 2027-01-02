//! Multibase text read from somebody else.
//!
//! Decoding base58, base36 and base10 takes time that grows with the square of
//! the length, and the text arrives before any signature on it is checked. A
//! text longer than any key, digest or signature in those bases is refused
//! before it is decoded. The other bases are decoded in linear time and are
//! bounded by what carries them.

use multibase::{Base, Error};

/// The longest text in base58, base36 or base10 that [`decode`] reads. The
/// longest value in use is an SLH-DSA-128s signature, of about 10,730
/// characters in base58. `affinidi-data-integrity` holds a `proofValue` to the
/// same number.
pub const MAX_QUADRATIC_LEN: usize = 16_384;

/// [`multibase::decode`], refusing a text over [`MAX_QUADRATIC_LEN`] in a base
/// that takes quadratic time.
pub fn decode(text: impl AsRef<str>) -> Result<(Base, Vec<u8>), Error> {
    let text = text.as_ref();
    // base58btc, base58flickr, base36 lower and upper, base10.
    if text.len() > MAX_QUADRATIC_LEN && text.starts_with(['z', 'Z', 'k', 'K', '9']) {
        return Err(Error::InvalidBaseString);
    }
    multibase::decode(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_text_in_a_quadratic_base_is_held_to_a_length() {
        for base in [
            Base::Base58Btc,
            Base::Base58Flickr,
            Base::Base36Lower,
            Base::Base36Upper,
            Base::Base10,
        ] {
            // Longer than an SLH-DSA-128s signature is in base58; not in base10.
            let bytes = vec![0xa5; if base == Base::Base10 { 6_000 } else { 7_856 }];
            let text = multibase::encode(base, &bytes);
            assert_eq!(decode(&text), Ok((base, bytes)), "{base:?}");
            let started = std::time::Instant::now();
            let long = format!("{}{}", base.code(), "2".repeat(1_000_000));
            assert_eq!(decode(long), Err(Error::InvalidBaseString), "{base:?}");
            assert!(started.elapsed().as_secs() < 2, "{base:?}");
        }
    }

    #[test]
    fn the_longest_text_is_read_and_one_more_character_is_not() {
        let longest = format!("z{}", "2".repeat(MAX_QUADRATIC_LEN - 1));
        assert!(decode(&longest).is_ok());
        assert!(decode(format!("{longest}2")).is_err());
    }

    #[test]
    fn base64url_is_not_held_to_it() {
        let bytes = vec![0xa5; 48 * 1024];
        let text = multibase::encode(Base::Base64Url, &bytes);
        assert_eq!(decode(text), Ok((Base::Base64Url, bytes)));
    }
}
