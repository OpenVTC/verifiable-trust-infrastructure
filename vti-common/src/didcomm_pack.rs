//! Packing an outbound DIDComm message: authcrypt, never sign-then-encrypt.
//!
//! Every DIDComm message a VTI service sends as its own DID — a reply, a push,
//! a sealed vault secret, a message sent as one of its identities — is
//! **authcrypt only** (ECDH-1PU, `authcrypt(plaintext)`). It is never signed
//! first (`authcrypt(sign(plaintext))`).
//!
//! # Why
//!
//! - **The specification says so.** DIDComm Messaging v2.1
//!   (<https://identity.foundation/didcomm-messaging/spec/v2.1/>), *Media
//!   Types*: `authcrypt(plaintext)` "is the default wrapping choice, and SHOULD
//!   be used unless a different goal is clearly identified";
//!   `authcrypt(sign(plaintext))` "Adds no useful guarantees over the previous
//!   choice … SHOULD NOT be emitted by conforming implementations. However,
//!   implementations MAY accept it." *DIDComm Signed Messages*: signing is
//!   "only necessary when the origin of plaintext has to be provable to third
//!   parties". VTI receivers keep accepting `authcrypt(sign(plaintext))` (the
//!   SDK's default unpack policy does); VTI senders never emit it.
//! - **Authcrypt already authenticates the sender.** The key agreement binds
//!   the message to the sender's key-agreement key (`skid`), and a receiver
//!   checks that the plaintext `from` names that key's DID. A signature inside
//!   adds nothing a VTI receiver uses: no receiver reads
//!   `UnpackMetadata::sign_from` or `non_repudiation`.
//! - **Interoperability.** A DIDComm v2 authcrypt receiver binds the
//!   plaintext's `from` to the JWE's `skid`. Under sign-then-encrypt the
//!   decrypted plaintext is a JWS object (`payload`, `signatures`) with no
//!   `from`, so a receiver that does not unwrap a JWS inside a JWE refuses it.
//!   The browser wallet's JS DIDComm library is one: it fails with
//!   `unpack: authcrypt from (undefined) is not the DID of skid (…)`.
//! - **Non-repudiation is not wanted by default.** DIDComm v2.1 notes that
//!   sign-then-encrypt puts the sender "on the record". Where a VTI flow needs
//!   proof a third party can check, it uses a Data Integrity proof on the
//!   document itself (a Trust Task proof, a VC), not the transport.
//!
//! # If a flow ever needs a non-repudiable DIDComm message
//!
//! Use `anoncrypt(sign(plaintext))` — `pack_encrypted(message, to, None,
//! Some(signer))` — the form DIDComm v2.1 designates for confidential,
//! non-repudiable messages. Never `authcrypt(sign(plaintext))`: the census
//! refuses any production `pack_encrypted` / `pack_encrypted_signed` call that
//! names both a sender (`from`) and a signer.
//!
//! # How this broke
//!
//! `ATM::pack_encrypted(message, to, from, sign_by)` ignored its fourth
//! argument through affinidi-messaging-sdk 0.55, and VTI passed its own DID
//! there. From 0.57 (#3377) the SDK honours it, so every such message silently
//! became `authcrypt(sign(plaintext))`, the form the specification says not to
//! emit. Go through [`pack_authcrypt`]; the census
//! `vta-service/tests/it/authcrypt_only_census.rs` fails on any production
//! `pack_encrypted` call that names a sender and a signer.

use affinidi_tdk::didcomm::Message;
use affinidi_tdk::messaging::ATM;
use affinidi_tdk::messaging::errors::ATMError;

/// Authcrypt `message` from `from` to `to` and return the packed JWE.
///
/// Never signs the plaintext (see the [module docs](self)): once decrypted,
/// the plaintext is the DIDComm message itself, with its `from`.
pub async fn pack_authcrypt(
    atm: &ATM,
    message: &Message,
    to: &str,
    from: &str,
) -> Result<String, ATMError> {
    let (packed, _) = atm.pack_encrypted(message, to, Some(from), None).await?;
    Ok(packed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::authcrypt_test_support::{DidKeyParty, offline_atm_with};
    use affinidi_secrets_resolver::secrets::Secret;
    use affinidi_tdk::didcomm::jwe::decrypt::{SenderKey, decrypt_bound};

    fn reply(from: &DidKeyParty, to: &DidKeyParty) -> Message {
        Message::build(
            "urn:uuid:3f1c2b8e-authcrypt-only".to_string(),
            "https://trusttasks.org/binding/didcomm/1.0/envelope".to_string(),
            serde_json::json!({ "hello": "wallet" }),
        )
        .from(from.did.clone())
        .to(to.did.clone())
        .finalize()
    }

    /// The plaintext of `jwe` as `recipient` decrypts it, the authcrypt
    /// sender bound to `sender`'s key-agreement key.
    fn decrypt(jwe: &str, sender: &DidKeyParty, recipient: &DidKeyParty) -> serde_json::Value {
        let sender_public = sender.public();
        let decrypted = decrypt_bound(
            jwe,
            &recipient.kid,
            &recipient.private(),
            Some(SenderKey::new(&sender.kid, &sender_public)),
        )
        .expect("decrypt the authcrypt layer");
        assert!(decrypted.authenticated, "authcrypt, not anoncrypt");
        assert_eq!(decrypted.sender_kid.as_deref(), Some(sender.kid.as_str()));
        serde_json::from_slice(&decrypted.plaintext).expect("plaintext is JSON")
    }

    /// The Ed25519 signing secret behind `party`, as `did:key` names it, so
    /// the SDK could sign as the party if asked to.
    fn signing_secret(seed: [u8; 32], party: &DidKeyParty) -> Secret {
        let mut signing = Secret::generate_ed25519(None, Some(&seed));
        let mb = party.did.trim_start_matches("did:key:").to_string();
        signing.id = format!("{}#{mb}", party.did);
        signing
    }

    /// The regression: a VTA reply decrypts to a plain DIDComm message whose
    /// `from` is the VTA, not to a JWS — what a JS DIDComm receiver (the
    /// browser wallet) needs to bind `from` to the authcrypt `skid`.
    #[tokio::test]
    async fn a_packed_reply_decrypts_to_a_plain_message_from_the_sender() {
        let vta_seed = [7u8; 32];
        let vta = DidKeyParty::from_seed(vta_seed);
        let wallet = DidKeyParty::from_seed([9u8; 32]);
        // The VTA's signing key is in the resolver too, as it is in a running
        // VTA: authcrypt-only must hold even when signing would be possible.
        let atm = offline_atm_with(&[
            vta.key_agreement.clone(),
            signing_secret(vta_seed, &vta),
            wallet.key_agreement.clone(),
        ])
        .await;

        let jwe = pack_authcrypt(&atm, &reply(&vta, &wallet), &wallet.did, &vta.did)
            .await
            .expect("pack");
        let plaintext = decrypt(&jwe, &vta, &wallet);

        assert_eq!(plaintext["from"], vta.did, "{plaintext}");
        assert!(plaintext.get("payload").is_none(), "a JWS: {plaintext}");
        assert!(plaintext.get("signatures").is_none(), "a JWS: {plaintext}");
        assert_eq!(plaintext["body"]["hello"], "wallet");
    }

    /// Pins the SDK behaviour the helper exists for: naming a signer in
    /// `pack_encrypted` makes the authcrypt plaintext a JWS with no `from`.
    /// If this ever stops holding, the census is still right but this note
    /// is stale.
    #[tokio::test]
    async fn naming_a_signer_makes_the_plaintext_a_jws_without_from() {
        let vta_seed = [7u8; 32];
        let vta = DidKeyParty::from_seed(vta_seed);
        let wallet = DidKeyParty::from_seed([9u8; 32]);
        let atm = offline_atm_with(&[
            vta.key_agreement.clone(),
            signing_secret(vta_seed, &vta),
            wallet.key_agreement.clone(),
        ])
        .await;

        let (jwe, _) = atm
            .pack_encrypted(
                &reply(&vta, &wallet),
                &wallet.did,
                Some(&vta.did),
                Some(&vta.did),
            )
            .await
            .expect("pack signed");
        let plaintext = decrypt(&jwe, &vta, &wallet);

        assert!(plaintext.get("from").is_none(), "{plaintext}");
        assert!(plaintext.get("signatures").is_some(), "{plaintext}");
    }
}
