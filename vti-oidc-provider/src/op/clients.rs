//! `clients new-secret`: make a client secret and the digest to configure.
//!
//! A client secret is 256 random bits, base64url without padding; only its
//! SHA-256 goes in `provider.toml` (`client_secret_sha256`), so the file holds no
//! secret and no password hash is needed (the secret is as strong as any key).
//! The secret is shown once, on standard output, and kept nowhere.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use zeroize::Zeroizing;

use super::rows::digest_hex;

/// A fresh client secret and the lowercase-hex SHA-256 to configure for it.
pub fn new_secret() -> (Zeroizing<String>, String) {
    let secret = Zeroizing::new(B64.encode(rand::random::<[u8; 32]>()));
    let digest = digest_hex(&secret);
    (secret, digest)
}

/// Print a new secret and its digest for the operator.
pub fn run_new_secret(client_id: Option<&str>) {
    let (secret, digest) = new_secret();
    println!("client_secret = {}", *secret);
    println!();
    println!("Give the client_secret to the application's administrator now: it is not stored.");
    println!("Put this in provider.toml:");
    if let Some(id) = client_id {
        println!("  # [[clients]] client_id = \"{id}\"");
    }
    println!("  client_secret_sha256 = \"{digest}\"");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_new_secret_is_256_random_bits_and_its_digest_is_what_to_configure() {
        let (a, digest) = new_secret();
        let (b, _) = new_secret();
        assert_ne!(*a, *b);
        assert_eq!(a.len(), 43, "32 bytes, unpadded base64url");
        assert_eq!(digest.len(), 64);
        assert_eq!(digest, digest_hex(&a));
        assert!(!digest.contains(&*a));
    }
}
