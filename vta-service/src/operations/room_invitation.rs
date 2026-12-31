//! Verifying a room invitation, and consuming it exactly once.
//!
//! This is the gate `rooms/keys/welcome` puts its weight on. A Welcome carries a group's
//! secrets, so anyone able to reach a VTA could otherwise push group state into it — filling
//! its storage at best, and at worst making it hold keys for a room nobody agreed to join.
//!
//! The answer was already in the design and only needed connecting: **joining a room is a
//! two-party act, and the invitation is the consent artefact**. This module is where that
//! stops being ceremonial. A VTA that accepted an uninvited Welcome would have made the
//! invitation decorative.
//!
//! # Six checks, and none of them is optional
//!
//! 1. It parses as a DTG credential, and it is an **invitation** — not some other credential
//!    the sender had lying around.
//! 2. The **issuer is the room**. An invitation to a different room is not an invitation to
//!    this one, however valid.
//! 3. The **subject is us**: a persona this agent holds that the caller may act as
//!    ([`crate::operations::persona`]). The subject is the member's identity in the room —
//!    their MLS leaf carries it and their credentials name it — so it is never the interface
//!    client that happens to be calling. An invitation issued to somebody else is not
//!    transferable, and accepting one would let a third party place a member into a room
//!    they were invited to.
//! 4. The proof's key **belongs to the issuer**. A proof that verifies only means *somebody*
//!    signed it, which is equally true of a forgery; this is what makes that somebody the
//!    room.
//! 5. Its **proof verifies**. Everything above is a claim until this holds; a well-formed
//!    invitation naming anyone is trivial to write.
//! 6. It is **within its validity window**, and **not already consumed**.
//!
//! Dropping any one of them leaves a way in. The order is deliberate too: the cheap
//! structural checks come before the signature verification, which comes before the storage
//! reads, so a malformed or irrelevant credential costs nothing. The subject (3) is asked
//! about only once the credential is known to be the room's: until then what it says about
//! its subject is anybody's claim, and `rooms/keys/key-package/0.2` refuses an invitation
//! that does not verify (`notInvited`) before one the caller may not act on
//! (`permissionDenied`). [`Refused`] keeps the two apart.
//!
//! Check 4 was absent until it was found by porting this module to a browser and writing a
//! test per clause rather than one "a bad invitation is refused" case — which passes with
//! any five of six, and did.

use dtg_credentials::{DTGCredential, DTGCredentialType};
use vti_common::error::AppError;
use vti_common::store::KeyspaceHandle;
use vti_rooms_dtg::VerificationKeys;

/// A verified, not-yet-consumed invitation.
///
/// Constructible only by [`verify`], so a caller cannot reach the consumption step with an
/// invitation nobody checked — the same typestate discipline the workspace uses for verified
/// wire forms.
#[derive(Debug)]
pub struct VerifiedInvitation {
    credential_id: String,
    subject: String,
}

impl VerifiedInvitation {
    /// The credential's own id, which is what consumption records.
    pub fn credential_id(&self) -> &str {
        &self.credential_id
    }
    /// The party invited — established by the credential, not claimed by the sender.
    pub fn subject(&self) -> &str {
        &self.subject
    }
}

/// Why [`verify`] refused an invitation, for each task to answer with the code its own
/// specification declares.
#[derive(Debug, thiserror::Error)]
pub enum Refused {
    /// It is not a valid invitation from this room: another room's, forged, altered, outside
    /// its window, or unreadable. A fresh invitation is the remedy.
    #[error("{0}")]
    NotInvited(String),
    /// It is the room's, and names a party the caller may not act as.
    #[error("{0}")]
    NotTheSubject(String),
    /// It could not be judged: a store failed, or the room's DID could not be looked up.
    #[error(transparent)]
    App(#[from] AppError),
}

/// Verify an invitation for `room_id` whose subject `is_ours` accepts.
///
/// `is_ours` answers whether the named subject is a party this agent holds and the caller
/// may act as — in service, a persona ([`crate::operations::persona::persona_signing_key`]).
/// It is asked last, of an invitation the room is known to have issued, and a `false` reads
/// the same whether the subject is unknown here or held for somebody else.
///
/// `keys` resolves the issuer's verification method. Failing to resolve is a refusal, never
/// a pass: a VTA that treated an unresolvable issuer as "probably fine" would have stopped
/// checking signatures. A DID that could not be looked up is [`Refused::App`], since that
/// says nothing about the invitation.
pub async fn verify(
    encoded: &str,
    room_id: &str,
    is_ours: impl AsyncFnOnce(&str) -> Result<bool, AppError>,
    keys: &dyn VerificationKeys,
) -> Result<VerifiedInvitation, Refused> {
    let credential: DTGCredential = decode(encoded)?;

    if !matches!(credential.type_(), DTGCredentialType::Invitation) {
        return Err(Refused::NotInvited(format!(
            "the presented credential is a {}, not an invitation",
            credential.type_()
        )));
    }
    if credential.issuer() != room_id {
        return Err(Refused::NotInvited(format!(
            "the invitation was issued by `{}`, not by room `{room_id}`",
            credential.issuer()
        )));
    }
    let now = crate::clock::now();
    let common = credential.credential();
    if common.valid_from() > now {
        return Err(Refused::NotInvited(
            "the invitation is not valid yet".into(),
        ));
    }
    if let Some(until) = common.valid_until()
        && until < now
    {
        return Err(Refused::NotInvited("the invitation has expired".into()));
    }

    // Everything above is a claim until this holds.
    let proof = common
        .proof
        .as_ref()
        .ok_or_else(|| Refused::NotInvited("the invitation carries no proof".into()))?;

    // The proof's key must belong to the **issuer**, and nothing above implies it.
    //
    // Resolving whatever verification method the proof names and verifying against it
    // proves only that *somebody* signed the credential — which is equally true of a
    // forgery. Without this, an attacker mints an invitation naming the room as issuer,
    // signs it with their own key, points the proof at their own verification method, and
    // checks 1–4 above all pass: the room is right, the subject is right, the window is
    // right, and the signature verifies against the attacker's own key.
    //
    // Cheap, and deliberately before the resolver call: a credential that cannot be the
    // room's own is refused without a network round trip.
    let vm_controller = proof
        .verification_method
        .split('#')
        .next()
        .unwrap_or(&proof.verification_method);
    if vm_controller != credential.issuer() {
        tracing::warn!(
            issuer = %credential.issuer(),
            signer = %vm_controller,
            "an invitation claiming a room as issuer was signed by another party"
        );
        return Err(Refused::NotInvited(format!(
            "the invitation says room `{}` issued it but is signed by `{vm_controller}`",
            credential.issuer()
        )));
    }

    // An invitation is the room's attestation, so its key must be one the room
    // authorised for assertionMethod (VTI-KEY-022).
    if proof.proof_purpose != "assertionMethod" {
        tracing::warn!("an invitation's proof does not declare proofPurpose assertionMethod");
        return Err(Refused::NotInvited(
            "the invitation could not be verified".into(),
        ));
    }
    // `verify_proof_with_public_key` builds its own verify options, so the
    // accepted cryptosuites are checked here, before it.
    if !vta_sdk::data_integrity_suites::is_accepted(&proof.cryptosuite) {
        tracing::warn!(cryptosuite = %proof.cryptosuite,
            "an invitation's proof uses a cryptosuite this verifier does not accept");
        return Err(Refused::NotInvited(
            "the invitation could not be verified".into(),
        ));
    }
    let key = keys
        .public_key(
            &proof.verification_method,
            vti_common::auth::ProofPurpose::AssertionMethod,
        )
        .await
        .map_err(|e| {
            tracing::warn!(
                verification_method = %proof.verification_method,
                error = %e,
                "could not resolve an invitation's verification method"
            );
            match e {
                AppError::ServiceError { .. } => Refused::App(e),
                _ => Refused::NotInvited("the invitation could not be verified".into()),
            }
        })?;
    credential.verify_proof_with_public_key(&key).map_err(|e| {
        tracing::warn!(error = %e, "an invitation's proof did not verify");
        Refused::NotInvited("the invitation could not be verified".into())
    })?;

    let credential_id = credential
        .id()
        .ok_or_else(|| {
            // Without an id there is nothing to record as consumed, so single-use
            // cannot be enforced — and an invitation that cannot be spent is one that
            // can be spent forever.
            Refused::NotInvited(
                "the invitation carries no id, so it cannot be recorded as used".into(),
            )
        })?
        .to_string();

    if !is_ours(credential.subject()).await? {
        return Err(Refused::NotTheSubject(format!(
            "the invitation names `{}`, which is not a persona you may act as here; an \
             invitation is not transferable, and the member it names is the DID this agent \
             holds for them, never the client asking",
            credential.subject()
        )));
    }

    Ok(VerifiedInvitation {
        credential_id,
        subject: credential.subject().to_string(),
    })
}

/// Accept base64url or bare JSON — the same profile the room verifier reads.
fn decode(encoded: &str) -> Result<DTGCredential, Refused> {
    use base64::Engine as _;
    let bytes = if encoded.trim_start().starts_with('{') {
        encoded.as_bytes().to_vec()
    } else {
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(encoded.trim())
            .map_err(|_| {
                Refused::NotInvited(
                    "the invitation is neither base64url nor JSON; one that cannot be read \
                     cannot be verified"
                        .into(),
                )
            })?
    };
    serde_json::from_slice(&bytes)
        .map_err(|e| Refused::NotInvited(format!("the invitation is not a DTG credential: {e}")))
}

/// Whether this invitation has already been spent.
pub async fn is_consumed(
    invitations: &KeyspaceHandle,
    credential_id: &str,
) -> Result<bool, AppError> {
    Ok(invitations
        .get_raw(super::room_groups::invitation_key(credential_id))
        .await
        .map_err(|e| AppError::Internal(format!("read the invitation record: {e}")))?
        .is_some())
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;

    /// Resolves a `did:key` verification method lexically — the key is the identifier, so
    /// there is nothing to look up. Enough to exercise this module without a network or a
    /// resolver cache, which is why it had no unit tests before.
    struct DidKeyOnly;

    #[async_trait::async_trait]
    impl vti_rooms_dtg::VerificationKeys for DidKeyOnly {
        async fn public_key(
            &self,
            verification_method: &str,
            _purpose: vti_common::auth::ProofPurpose,
        ) -> Result<Vec<u8>, AppError> {
            let did = verification_method
                .split('#')
                .next()
                .unwrap_or(verification_method);
            let mb = did
                .strip_prefix("did:key:")
                .ok_or_else(|| AppError::Validation(format!("not a did:key: {did}")))?;
            let (_, bytes) = multibase::decode(mb)
                .map_err(|e| AppError::Validation(format!("decode {did}: {e}")))?;
            Ok(bytes[2..].to_vec())
        }
    }

    /// The subject check, as a fixed DID: what a persona resolver answers for one persona.
    fn is(me: &str) -> impl AsyncFnOnce(&str) -> Result<bool, AppError> + '_ {
        async move |subject: &str| Ok(subject == me)
    }

    /// A `did:key` and the secret behind it.
    fn a_party(seed: u8) -> (String, affinidi_secrets_resolver::secrets::Secret) {
        let sk = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
        let pk = sk.verifying_key().to_bytes();
        let mut mc = vec![0xed, 0x01];
        mc.extend_from_slice(&pk);
        let did = format!(
            "did:key:{}",
            multibase::encode(multibase::Base::Base58Btc, &mc)
        );
        let secret = affinidi_secrets_resolver::secrets::Secret::from_jwk_value(
            &format!("{did}#{}", did.trim_start_matches("did:key:")),
            &serde_json::json!({
                "crv": "Ed25519",
                "d": B64.encode(sk.to_bytes()),
                "kty": "OKP",
                "x": B64.encode(pk),
            }),
        )
        .expect("build a signing secret");
        (did, secret)
    }

    /// An invitation from `issuer` to `subject`, signed by `signer`.
    ///
    /// `signer` is separate from `issuer` on purpose: a forgery is exactly the case where
    /// they differ, and a helper that could not express it could not test for it.
    async fn an_invitation(
        issuer: &str,
        signer: &affinidi_secrets_resolver::secrets::Secret,
        subject: &str,
        id: &str,
    ) -> String {
        let now = crate::clock::now();
        an_invitation_valid(
            issuer,
            signer,
            subject,
            id,
            now - std::time::Duration::from_secs(60),
            Some(now + std::time::Duration::from_secs(3600)),
        )
        .await
    }

    /// The same, with the window said explicitly.
    ///
    /// Split out because a window cannot be tested by a helper that hardcodes a good one —
    /// which is why it was not tested.
    async fn an_invitation_valid(
        issuer: &str,
        signer: &affinidi_secrets_resolver::secrets::Secret,
        subject: &str,
        id: &str,
        from: std::time::SystemTime,
        until: Option<std::time::SystemTime>,
    ) -> String {
        // A room invites as itself: `public`.
        let mut vic = DTGCredential::new_vic(
            issuer.to_string(),
            dtg_credentials::IssuerScope::Public,
            subject.to_string(),
            from,
            until,
        )
        .with_id(id);
        vic.sign(signer, None).await.expect("sign the invitation");
        serde_json::to_string(vic.credential()).expect("serialise")
    }

    /// **An invitation's window, which nothing was checking.**
    ///
    /// Both clauses were here and both were unexercised — on this side and in the browser
    /// member's copy of the same gate (`vti-rooms-wasm`). That is the failure mode worth
    /// naming: a regression here breaks nothing visibly. Expired invitations simply keep
    /// working, and the party who would care — whoever issued one and expected it to lapse —
    /// has no way to find out.
    #[tokio::test]
    async fn an_invitation_outside_its_window_is_refused() {
        let (room, room_secret) = a_party(0x47);
        let me = "did:key:zMember";
        let now = crate::clock::now();

        let expired = an_invitation_valid(
            &room,
            &room_secret,
            me,
            "urn:uuid:w-1",
            now - std::time::Duration::from_secs(2 * 3600),
            Some(now - std::time::Duration::from_secs(3600)),
        )
        .await;
        let err = verify(&expired, &room, is(me), &DidKeyOnly)
            .await
            .expect_err("an invitation that has run out must not still admit");
        assert!(format!("{err}").contains("expired"), "{err}");

        let premature = an_invitation_valid(
            &room,
            &room_secret,
            me,
            "urn:uuid:w-2",
            now + std::time::Duration::from_secs(3600),
            Some(now + std::time::Duration::from_secs(2 * 3600)),
        )
        .await;
        let err = verify(&premature, &room, is(me), &DidKeyOnly)
            .await
            .expect_err("nor one that has not started");
        assert!(format!("{err}").contains("not valid yet"), "{err}");

        // No `validUntil` at all: the credential type permits it, so a room *can* issue one
        // that never lapses. Asserted as accepted, because that is the issuer's decision and
        // not something a verifier should overrule on their behalf.
        let forever = an_invitation_valid(
            &room,
            &room_secret,
            me,
            "urn:uuid:w-3",
            now - std::time::Duration::from_secs(60),
            None,
        )
        .await;
        verify(&forever, &room, is(me), &DidKeyOnly)
            .await
            .expect("an open-ended invitation is the issuer's call, not this gate's");
    }

    #[tokio::test]
    async fn a_genuine_invitation_verifies() {
        let (room, room_secret) = a_party(0x41);
        let vic = an_invitation(&room, &room_secret, "did:key:zMember", "urn:uuid:i-1").await;

        let verified = verify(&vic, &room, is("did:key:zMember"), &DidKeyOnly)
            .await
            .expect("a genuine invitation must verify");
        assert_eq!(verified.credential_id(), "urn:uuid:i-1");
    }

    /// The check that was missing: an invitation naming the room as issuer but signed by
    /// somebody else.
    ///
    /// Every other clause passes here — it is an invitation, the issuer field is the room,
    /// the subject is the member, the window is open, and the proof verifies perfectly
    /// against the key it names. The only thing wrong is *whose* key that is, and without
    /// this check nothing looks at it: anyone could mint themselves an invitation to any
    /// room, join it, and hold its group keys.
    #[tokio::test]
    async fn an_invitation_signed_by_anyone_but_the_room_is_refused() {
        let (room, _room_secret) = a_party(0x42);
        let (_attacker, attacker_secret) = a_party(0x43);

        // Issuer says the room; the signature is the attacker's own.
        let forged =
            an_invitation(&room, &attacker_secret, "did:key:zMember", "urn:uuid:i-2").await;

        let err = verify(&forged, &room, is("did:key:zMember"), &DidKeyOnly)
            .await
            .expect_err("a forged invitation must be refused");
        assert!(
            format!("{err}").contains("is signed by"),
            "the refusal must name the mismatch rather than read as a bad signature: {err}"
        );
    }

    #[tokio::test]
    async fn an_invitation_to_another_room_is_refused() {
        let (room, _) = a_party(0x44);
        let (elsewhere, elsewhere_secret) = a_party(0x45);
        let vic = an_invitation(
            &elsewhere,
            &elsewhere_secret,
            "did:key:zMember",
            "urn:uuid:i-3",
        )
        .await;

        let err = verify(&vic, &room, is("did:key:zMember"), &DidKeyOnly)
            .await
            .expect_err("an invitation to another room is not one to this one");
        assert!(format!("{err}").contains("issued by"), "{err}");
    }

    #[tokio::test]
    async fn an_invitation_to_somebody_else_is_refused() {
        let (room, room_secret) = a_party(0x46);
        let vic = an_invitation(&room, &room_secret, "did:key:zSomeoneElse", "urn:uuid:i-4").await;

        let err = verify(&vic, &room, is("did:key:zMember"), &DidKeyOnly)
            .await
            .expect_err("an invitation is not transferable");
        assert!(matches!(err, Refused::NotTheSubject(_)), "{err:?}");
        assert!(format!("{err}").contains("not transferable"), "{err}");
    }

    /// The subject is asked about only for an invitation the room issued: a forgery is
    /// `NotInvited` whoever it names, and the store that would answer is not consulted.
    #[tokio::test]
    async fn a_forgery_is_refused_before_its_subject_is_looked_up() {
        let (room, _) = a_party(0x48);
        let (_, attacker) = a_party(0x49);
        let forged = an_invitation(&room, &attacker, "did:key:zAnyone", "urn:uuid:i-5").await;
        let err = verify(
            &forged,
            &room,
            async |_: &str| panic!("a forgery's subject must not be looked up"),
            &DidKeyOnly,
        )
        .await
        .expect_err("a forged invitation must be refused");
        assert!(matches!(err, Refused::NotInvited(_)), "{err:?}");
    }

    /// Being unable to look the room up is not a finding about the invitation.
    #[tokio::test]
    async fn an_unreachable_resolver_is_not_a_finding_about_the_invitation() {
        struct Unreachable;
        #[async_trait::async_trait]
        impl vti_rooms_dtg::VerificationKeys for Unreachable {
            async fn public_key(
                &self,
                _: &str,
                _: vti_common::auth::ProofPurpose,
            ) -> Result<Vec<u8>, AppError> {
                Err(vti_common::error::bad_gateway_error("resolver down"))
            }
        }
        let (room, secret) = a_party(0x4a);
        let vic = an_invitation(&room, &secret, "did:key:zMember", "urn:uuid:i-6").await;
        let err = verify(&vic, &room, is("did:key:zMember"), &Unreachable)
            .await
            .expect_err("unverified is still refused");
        assert!(matches!(err, Refused::App(_)), "{err:?}");
    }
}
