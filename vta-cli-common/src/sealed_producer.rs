//! CLI-side producer helper for `vta_sdk::sealed_transfer`.
//!
//! Used by commands that emit sensitive bundles (context provisioning, key
//! bundle export). The CLI sits on the admin's workstation, not inside the
//! VTA, so it has no persistent nonce store and no long-lived producer
//! identity to sign with. We mint a fresh ephemeral keypair per seal and
//! attach a `PinnedOnly` assertion — the operator communicates the producer
//! pubkey + digest out-of-band to the recipient, who verifies by pinning.
//!
//! This mirrors the `vta bootstrap seal` (offline Mode C) pattern from
//! `vta-service/src/bootstrap_cli.rs`; the difference is that context
//! provisioning composes seal + VTA REST calls into a single operator action,
//! whereas Mode C takes a pre-constructed payload file.
//!
//! Call pattern:
//!
//! ```ignore
//! use vta_cli_common::sealed_producer::{SealedRecipient, seal_for_recipient};
//!
//! let recipient = SealedRecipient::from_file(&path)?;  // or ::from_inline(...)
//! let sealed = seal_for_recipient(&recipient, &payload).await?;
//! print!("{}", sealed.armored);
//! eprintln!("SHA-256 digest: {}", sealed.digest);
//! ```

use std::path::Path;

use crate::render::{BOLD, RESET, YELLOW};
use vta_sdk::sealed_transfer::{
    AssertionProof, BootstrapRequest, InMemoryNonceStore, ProducerAssertion, Recipient,
    SealedPayloadV1, armor, bundle_digest, generate_ed25519_keypair, seal_payload_to,
};

/// Recipient of a sealed bundle — the key the bundle is sealed to, which
/// names the suite (the X-Wing key of a version 2 request, or the X25519 key
/// derived from the consumer's `did:key`), plus the bundle id (the
/// recipient's nonce) that anchors anti-replay.
///
/// Construct via [`Self::from_file`] (standard path: consumer ran
/// `pnm bootstrap request --out <file>`) or [`Self::from_inline`] (fallback:
/// consumer pasted did:key / nonce over chat, no file transfer available).
#[derive(Debug)]
#[non_exhaustive]
pub struct SealedRecipient {
    pub recipient: Recipient,
    pub bundle_id: [u8; 16],
    pub label: Option<String>,
    /// The recipient's own Ed25519 `did:key`, the request's `client_did`: a
    /// key the recipient minted and holds (VTI-CLT-001). The bundle is sealed
    /// to it (or, for a version 2 request, to the X-Wing key it signed), and
    /// a context reprovision can enrol it as the context's administrator,
    /// so no admin private key has to travel.
    pub client_did: String,
    /// Whether the request declared, under its own key's signature, that
    /// its consumer can take up a `context_admin_grant`
    /// (`BootstrapRequest::accepts`). Only then does a reprovision send the
    /// grant by default; an inline recipient never declares.
    pub accepts_admin_grant: bool,
}

impl SealedRecipient {
    /// Load from a `BootstrapRequest` JSON file (produced by
    /// `pnm bootstrap request --out <file>`).
    pub fn from_file(path: &Path) -> Result<Self, Box<dyn std::error::Error>> {
        let json =
            std::fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
        Self::from_json_str(&json)
            .map_err(|e| format!("parse BootstrapRequest at {}: {e}", path.display()).into())
    }

    /// Parse directly from a JSON string. Useful for tests and non-file
    /// transports (e.g. stdin).
    pub fn from_json_str(json: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let request: BootstrapRequest =
            serde_json::from_str(json).map_err(|e| format!("parse BootstrapRequest: {e}"))?;
        // Checks the version and, for version 2, that the X-Wing key is
        // bound to `client_did` — never a key read off the request by hand.
        let recipient = request
            .recipient()
            .map_err(|e| format!("BootstrapRequest version {}: {e}", request.version))?;
        // A declaration is read only once its signature verifies; one that
        // does not is a changed request, refused rather than ignored.
        let accepts = request
            .accepts()
            .map_err(|e| format!("BootstrapRequest accepts: {e}"))?;
        Ok(Self {
            recipient,
            bundle_id: request.decode_nonce()?,
            label: request.label,
            client_did: request.client_did,
            accepts_admin_grant: accepts
                .iter()
                .any(|a| a == vta_sdk::sealed_transfer::ACCEPTS_CONTEXT_ADMIN_GRANT),
        })
    }

    /// Construct from an inline `did:key` (Ed25519) and hex nonce.
    ///
    /// Seals under the version 1 (X25519-only) suite: a did:key cannot carry
    /// the 1216-byte X-Wing key. A consumer that asked for version 2 refuses
    /// the result, so prefer the request file ([`Self::from_file`]).
    ///
    /// `nonce_hex` must be 32 hex characters (16 bytes). Accepts either case.
    /// The `did:key` is decoded to an Ed25519 pubkey and converted to the
    /// X25519 pubkey HPKE uses.
    pub fn from_inline(
        client_did: &str,
        nonce_hex: &str,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let ed_pub = affinidi_crypto::did_key::did_key_to_ed25519_pub(client_did.trim())
            .map_err(|e| format!("invalid recipient did:key: {e}"))?;
        let pubkey = affinidi_crypto::did_key::ed25519_pub_to_x25519_bytes(&ed_pub)
            .map_err(|e| format!("recipient did:key X25519 derivation: {e}"))?;
        let nonce_bytes = decode_hex(nonce_hex.trim())?;
        let bundle_id: [u8; 16] = nonce_bytes
            .try_into()
            .map_err(|_| "recipient nonce must be 16 bytes (32 hex chars)".to_string())?;
        Ok(Self {
            recipient: Recipient::X25519(pubkey),
            bundle_id,
            label: None,
            client_did: affinidi_crypto::did_key::ed25519_pub_to_did_key(&ed_pub),
            accepts_admin_grant: false,
        })
    }
}

/// Resolve CLI `--recipient` / `--recipient-did` / `--recipient-nonce`
/// arguments into a [`SealedRecipient`].
///
/// Clap's `conflicts_with` + `requires` already enforce at most one mode
/// is populated; this helper enforces that at least one is and produces
/// a consistent error message. Shared between `pnm` (admin workstation)
/// and `vta` (on-host offline admin) CLIs — both accept the same
/// recipient-specification shape.
pub fn resolve_recipient(
    recipient: Option<&std::path::Path>,
    recipient_did: Option<&str>,
    recipient_nonce: Option<&str>,
) -> Result<SealedRecipient, Box<dyn std::error::Error>> {
    if let Some(path) = recipient {
        SealedRecipient::from_file(path)
    } else if let (Some(did), Some(nonce)) = (recipient_did, recipient_nonce) {
        SealedRecipient::from_inline(did, nonce)
    } else {
        Err(
            "a recipient is required: pass --recipient <file> or both --recipient-did and --recipient-nonce"
                .into(),
        )
    }
}

/// Output of a successful [`seal_for_recipient`] call.
pub struct SealedOutput {
    /// The armored sealed bundle (caller writes to stdout or file).
    pub armored: String,
    /// SHA-256 digest of the sealed ciphertext (lowercase hex).
    ///
    /// The recipient verifies this out-of-band to defeat producer
    /// impersonation — without it, `PinnedOnly` reduces to trust-on-first-use.
    pub digest: String,
    /// Ephemeral producer `did:key` (Ed25519). Communicated out-of-band
    /// alongside the digest so the recipient can confirm the assertion.
    pub producer_did: String,
    pub bundle_id: [u8; 16],
}

/// Seal a payload for the given recipient with a fresh ephemeral producer
/// keypair and a `PinnedOnly` assertion.
///
/// Uses an [`InMemoryNonceStore`] — the CLI is single-shot, so there is no
/// cross-run replay to defend against on the producer side.
pub async fn seal_for_recipient(
    recipient: &SealedRecipient,
    payload: &SealedPayloadV1,
) -> Result<SealedOutput, Box<dyn std::error::Error>> {
    if let Some(warning) = classical_seal_warning(&recipient.recipient, payload) {
        crate::tell_err!("{warning}");
    }
    let (_producer_seed, producer_pk) = generate_ed25519_keypair();
    let producer_did = affinidi_crypto::did_key::ed25519_pub_to_did_key(&producer_pk);
    let producer = ProducerAssertion {
        producer_did: producer_did.clone(),
        proof: AssertionProof::PinnedOnly,
    };
    let nonce_store = InMemoryNonceStore::new();
    let bundle = seal_payload_to(
        &recipient.recipient,
        recipient.bundle_id,
        producer,
        payload,
        &nonce_store,
    )
    .await?;
    let armored = armor::encode(&bundle);
    let digest = bundle_digest(&bundle);
    Ok(SealedOutput {
        armored,
        digest,
        producer_did,
        bundle_id: recipient.bundle_id,
    })
}

/// Seal a [`vta_sdk::did_secrets::DidSecretsBundle`] to the given recipient
/// and emit the armored output + stderr banner. Shared between
/// `pnm keys bundle` (online admin, reads state over REST) and
/// `vta keys bundle` (offline admin, reads state from the local store) —
/// both produce the same bundle shape, this helper handles seal + print.
///
/// When `out` is `Some(path)`, the armor is written to that file; when
/// `None`, it is printed to stdout. Either way the banner + digest +
/// producer DID go to stderr.
pub async fn emit_did_secrets_bundle(
    bundle: vta_sdk::did_secrets::DidSecretsBundle,
    recipient: &SealedRecipient,
    context_id: &str,
    out: Option<&std::path::Path>,
) -> Result<(), Box<dyn std::error::Error>> {
    let did = bundle.did.clone();
    let secret_count = bundle.secrets.len();
    let payload = SealedPayloadV1::DidSecrets(Box::new(bundle));
    let sealed = seal_for_recipient(recipient, &payload).await?;

    eprintln!();
    eprintln!("{BOLD}{YELLOW}╔══════════════════════════════════════════════════════════╗");
    eprintln!("║  DID secrets bundle (sealed — armored to the recipient)  ║");
    eprintln!("╚══════════════════════════════════════════════════════════╝{RESET}");
    eprintln!();
    eprintln!("  Context: {context_id}");
    eprintln!("  DID:     {did}");
    eprintln!("  Secrets: {secret_count}");
    if let Some(ref label) = recipient.label {
        eprintln!("  Recipient: {label}");
    }
    eprintln!();

    emit_sealed_output(&sealed, out)
}

/// Seal one raw private key ([`SealedPayloadV1::RawPrivateKey`]) to the given
/// recipient and emit the armored output + stderr banner. Used by
/// `pnm keys bundle-key` for a key no DID publishes.
pub async fn emit_raw_private_key_bundle(
    key_type: vta_sdk::keys::KeyType,
    key_bytes: &[u8],
    key_id: &str,
    recipient: &SealedRecipient,
    out: Option<&std::path::Path>,
) -> Result<(), Box<dyn std::error::Error>> {
    use base64::Engine as _;
    let payload = SealedPayloadV1::RawPrivateKey(vta_sdk::sealed_transfer::RawPrivateKey {
        key_type: key_type.to_string(),
        key_bytes_b64: base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(key_bytes),
    });
    let sealed = seal_for_recipient(recipient, &payload).await?;

    eprintln!();
    eprintln!("{BOLD}{YELLOW}╔══════════════════════════════════════════════════════════╗");
    eprintln!("║  Private key (sealed — armored to the recipient)         ║");
    eprintln!("╚══════════════════════════════════════════════════════════╝{RESET}");
    eprintln!();
    eprintln!("  Key:  {key_id}");
    eprintln!("  Type: {key_type}");
    if let Some(ref label) = recipient.label {
        eprintln!("  Recipient: {label}");
    }
    eprintln!();

    emit_sealed_output(&sealed, out)
}

/// Seal a [`vta_sdk::context_provision::ContextProvisionBundle`] to the
/// given recipient and emit the armored output + stderr banner. Shared
/// between `pnm contexts reprovision` and `vta context reprovision` —
/// both produce the same bundle shape from different transports.
///
/// When `out` is `Some(path)`, the armor is written to that file; when
/// `None`, it is printed to stdout. Either way the banner + digest +
/// producer DID go to stderr.
///
/// Its two halves are [`seal_context_provision_bundle`] and
/// [`emit_sealed_context_provision`], for a caller that must do something
/// between sealing the bundle and handing it out.
pub async fn emit_context_provision_bundle(
    bundle: vta_sdk::context_provision::ContextProvisionBundle,
    recipient: &SealedRecipient,
    out: Option<&std::path::Path>,
) -> Result<(), Box<dyn std::error::Error>> {
    let sealed = seal_context_provision_bundle(bundle, recipient).await?;
    emit_sealed_context_provision(&sealed, recipient, out)
}

/// A context provision bundle sealed to its recipient and not yet handed
/// out. Only the ciphertext and what the banner shows are kept, so no
/// private key outlives the seal.
#[non_exhaustive]
pub struct SealedContextProvision {
    /// The sealed, armored bundle.
    pub sealed: SealedOutput,
    /// The context the bundle provisions.
    pub context_id: String,
    /// That context's display name.
    pub context_name: String,
    /// The `did:key` of the admin credential inside the bundle.
    pub admin_did: String,
    /// The context's DID, when the bundle carries its material.
    pub did: Option<String>,
    /// When the admin is the recipient's own key
    /// ([`seal_context_admin_grant`]): the provisional entry's expiry, Unix
    /// seconds. `None` when the bundle carries the admin credential itself.
    pub provisional_until: Option<u64>,
}

/// Seal a context provision bundle to `recipient` without emitting it.
///
/// Sealing is local (HPKE to the recipient's key). The plaintext bundle,
/// and every private key in it, is dropped when this returns.
pub async fn seal_context_provision_bundle(
    bundle: vta_sdk::context_provision::ContextProvisionBundle,
    recipient: &SealedRecipient,
) -> Result<SealedContextProvision, Box<dyn std::error::Error>> {
    let context_id = bundle.context_id.clone();
    let context_name = bundle.context_name.clone();
    let admin_did = bundle.admin_did.clone();
    let did = bundle.did.as_ref().map(|d| d.id.clone());
    let payload = SealedPayloadV1::ContextProvision(Box::new(bundle));
    let sealed = seal_for_recipient(recipient, &payload).await?;
    Ok(SealedContextProvision {
        sealed,
        context_id,
        context_name,
        admin_did,
        did,
        provisional_until: None,
    })
}

/// Seal a [`vta_sdk::context_provision::ContextAdminGrantBundle`] — a context
/// handed to the recipient's own key, with no admin private key in it — to
/// `recipient`, without emitting it.
pub async fn seal_context_admin_grant(
    bundle: vta_sdk::context_provision::ContextAdminGrantBundle,
    recipient: &SealedRecipient,
) -> Result<SealedContextProvision, Box<dyn std::error::Error>> {
    let context_id = bundle.context_id.clone();
    let context_name = bundle.context_name.clone();
    let admin_did = bundle.admin_did.clone();
    let did = bundle.did.as_ref().map(|d| d.id.clone());
    let provisional_until = Some(bundle.expires_at);
    let payload = SealedPayloadV1::ContextAdminGrant(Box::new(bundle));
    let sealed = seal_for_recipient(recipient, &payload).await?;
    Ok(SealedContextProvision {
        sealed,
        context_id,
        context_name,
        admin_did,
        did,
        provisional_until,
    })
}

/// Print the banner of a sealed context provision bundle and emit its armor
/// to `out`, or to stdout when `out` is `None`.
pub fn emit_sealed_context_provision(
    sealed: &SealedContextProvision,
    recipient: &SealedRecipient,
    out: Option<&std::path::Path>,
) -> Result<(), Box<dyn std::error::Error>> {
    eprintln!();
    eprintln!("{BOLD}{YELLOW}╔══════════════════════════════════════════════════════════════╗");
    eprintln!("║  Context provision bundle (sealed — hand off armored output) ║");
    eprintln!("╚══════════════════════════════════════════════════════════════╝{RESET}");
    eprintln!();
    eprintln!(
        "  Context:   {} ({})",
        sealed.context_id, sealed.context_name
    );
    eprintln!("  Admin DID: {}", sealed.admin_did);
    if let Some(until) = sealed.provisional_until {
        eprintln!("             the recipient's own request key; this bundle carries no admin");
        eprintln!(
            "             private key. Provisional until {} unless the recipient takes it up.",
            crate::duration::format_local_time(until)
        );
    }
    if let Some(ref d) = sealed.did {
        eprintln!("  DID:       {d}");
    }
    if let Some(ref label) = recipient.label {
        eprintln!("  Recipient: {label}");
    }
    eprintln!();

    emit_sealed_output(&sealed.sealed, out)
}

/// Emit a sealed bundle. When `out` is `Some`, the armor is written to
/// that path; when `None`, it goes to stdout. The banner + digest +
/// producer DID always go to stderr so they don't contaminate a
/// redirected armor file.
pub fn emit_sealed_output(
    sealed: &SealedOutput,
    out: Option<&std::path::Path>,
) -> Result<(), Box<dyn std::error::Error>> {
    let bundle_id_hex = hex_lower(&sealed.bundle_id);

    match out {
        Some(path) => {
            std::fs::write(path, sealed.armored.as_bytes())
                .map_err(|e| format!("write {}: {e}", path.display()))?;
            eprintln!("Armored bundle written to {}", path.display());
        }
        None => {
            for line in sealed.armored.lines() {
                println!("{line}");
            }
        }
    }

    eprintln!();
    eprintln!("  Bundle-Id:       {bundle_id_hex}");
    eprintln!("  Producer DID:    {}", sealed.producer_did);
    eprintln!("  SHA-256 digest:  {}", sealed.digest);
    eprintln!();
    eprintln!(
        "Communicate the digest to the recipient out-of-band so they can run:\n  \
         pnm bootstrap open --bundle <file> --expect-digest {}",
        sealed.digest
    );
    Ok(())
}

use vta_sdk::hex::lower as hex_lower;

fn decode_hex(s: &str) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    if !s.len().is_multiple_of(2) {
        return Err(format!("hex string must have even length (got {})", s.len()).into());
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    for i in (0..bytes.len()).step_by(2) {
        let pair = std::str::from_utf8(&bytes[i..i + 2])
            .map_err(|e| format!("hex not UTF-8 at offset {i}: {e}"))?;
        let b = u8::from_str_radix(pair, 16)
            .map_err(|e| format!("invalid hex at offset {i} ('{pair}'): {e}"))?;
        out.push(b);
    }
    Ok(out)
}

/// Post-quantum private keys in `payload` that a classical `recipient` key
/// would protect no better than a classical one: whoever keeps the bundle and
/// later breaks X25519 has them.
fn classical_seal_warning(recipient: &Recipient, payload: &SealedPayloadV1) -> Option<String> {
    use vta_sdk::keys::KeyType;
    if !matches!(recipient, Recipient::X25519(_)) {
        return None;
    }
    let secrets = match payload {
        SealedPayloadV1::DidSecrets(bundle) => &bundle.secrets,
        SealedPayloadV1::ContextProvision(bundle) => &bundle.did.as_ref()?.secrets,
        _ => return None,
    };
    let classical = |t: &KeyType| matches!(t, KeyType::Ed25519 | KeyType::X25519 | KeyType::P256);
    let keys: Vec<&str> = secrets
        .iter()
        .filter(|s| !classical(&s.key_type))
        .map(|s| s.key_id.as_str())
        .collect();
    (!keys.is_empty()).then(|| {
        format!(
            "warning: the request asks for a classical seal (X25519), so these post-quantum \
             private keys are only as safe as that: {}. Ask the recipient for a new request made \
             without `--classical`",
            keys.join(", ")
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use vta_sdk::credentials::CredentialBundle;
    use vta_sdk::sealed_transfer::open_bundle;

    fn sample_payload() -> SealedPayloadV1 {
        SealedPayloadV1::AdminCredential(Box::new(CredentialBundle::new(
            "did:key:z6Mk123",
            "z1234567890",
            "did:key:z6MkVTA",
        )))
    }

    /// Whoever seals post-quantum keys to a classical request reads the warning.
    #[test]
    fn sealing_post_quantum_keys_to_a_classical_request_tells_the_operator() {
        use vta_sdk::{did_secrets::SecretEntry, keys::KeyType};
        let (_, client_pk) = generate_ed25519_keypair();
        let client_did = affinidi_crypto::did_key::ed25519_pub_to_did_key(&client_pk);
        let recipient =
            SealedRecipient::from_inline(&client_did, &"ab".repeat(16)).expect("recipient");
        let payload =
            SealedPayloadV1::DidSecrets(Box::new(vta_sdk::did_secrets::DidSecretsBundle {
                did: "did:web:a".into(),
                secrets: vec![SecretEntry {
                    key_id: "did:web:a#pq".into(),
                    key_type: KeyType::MlKem1024,
                    private_key_multibase: "z".into(),
                }],
            }));
        let told = crate::render::overheard(|| {
            tokio::runtime::Builder::new_current_thread()
                .build()
                .unwrap()
                .block_on(seal_for_recipient(&recipient, &payload))
                .expect("sealed");
        });
        assert!(told.contains("classical seal"), "{told:?}");
        assert!(told.contains("did:web:a#pq"), "{told:?}");
    }

    /// Post-quantum keys sealed to a classical request are named; nothing is
    /// said of classical keys, nor of a post-quantum seal.
    #[test]
    fn a_classical_seal_of_post_quantum_keys_is_warned_about() {
        use vta_sdk::{did_secrets::SecretEntry, keys::KeyType};
        let bundle = |types: &[KeyType]| {
            SealedPayloadV1::DidSecrets(Box::new(vta_sdk::did_secrets::DidSecretsBundle {
                did: "did:web:a".into(),
                secrets: types
                    .iter()
                    .map(|t| SecretEntry {
                        key_id: format!("did:web:a#{t}"),
                        key_type: t.clone(),
                        private_key_multibase: "z".into(),
                    })
                    .collect(),
            }))
        };
        let classical = Recipient::X25519([1; 32]);
        let (_, pk) = vta_sdk::sealed_transfer::generate_mlkem1024_keypair();
        let keys = bundle(&[KeyType::Ed25519, KeyType::MlDsa65, KeyType::MlKem1024]);
        let warning = classical_seal_warning(&classical, &keys).unwrap();
        for (key, named) in [
            (KeyType::Ed25519, false),
            (KeyType::MlDsa65, true),
            (KeyType::MlKem1024, true),
        ] {
            let id = format!("did:web:a#{key}");
            assert_eq!(warning.contains(&id), named, "{warning}");
        }
        assert_eq!(
            classical_seal_warning(&Recipient::MlKem1024(pk), &keys),
            None
        );
        let keys = bundle(&[KeyType::Ed25519, KeyType::X25519]);
        assert_eq!(classical_seal_warning(&classical, &keys), None);
    }

    #[test]
    fn hex_roundtrip_16_bytes() {
        let bytes: Vec<u8> = (0..16u8).collect();
        let hex = hex_lower(&bytes);
        assert_eq!(hex.len(), 32);
        let back = decode_hex(&hex).unwrap();
        assert_eq!(back, bytes);
    }

    #[test]
    fn decode_hex_rejects_odd_length() {
        assert!(decode_hex("abc").is_err());
    }

    #[test]
    fn decode_hex_rejects_non_hex() {
        assert!(decode_hex("gg").is_err());
    }

    #[test]
    fn recipient_from_inline_validates_sizes() {
        use vta_sdk::sealed_transfer::generate_ed25519_keypair;

        let (_seed, ed_pub) = generate_ed25519_keypair();
        let did = affinidi_crypto::did_key::ed25519_pub_to_did_key(&ed_pub);
        let nonce_hex = "00112233445566778899aabbccddeeff";
        let r = SealedRecipient::from_inline(&did, nonce_hex).unwrap();
        // Recipient-side pubkey is the derived X25519, not the raw Ed25519.
        let expected_x = affinidi_crypto::did_key::ed25519_pub_to_x25519_bytes(&ed_pub).unwrap();
        assert!(matches!(r.recipient, Recipient::X25519(x) if x == expected_x));
        assert_eq!(
            r.bundle_id,
            [
                0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
                0xee, 0xff,
            ]
        );

        // Wrong did:key prefix.
        assert!(SealedRecipient::from_inline("did:example:123", nonce_hex).is_err());

        // Wrong nonce size.
        assert!(SealedRecipient::from_inline(&did, "deadbeef").is_err());
    }

    #[tokio::test]
    async fn seal_round_trips_via_armor() {
        use vta_sdk::sealed_transfer::{ed25519_seed_to_x25519_secret, generate_ed25519_keypair};

        // Recipient generates Ed25519 keypair + nonce (simulating
        // `pnm bootstrap request`). The HPKE target is the derived X25519.
        let (recip_seed, recip_ed_pub) = generate_ed25519_keypair();
        let recip_pk =
            affinidi_crypto::did_key::ed25519_pub_to_x25519_bytes(&recip_ed_pub).unwrap();
        let recip_sk = ed25519_seed_to_x25519_secret(&recip_seed);
        let bundle_id: [u8; 16] = rand::random();
        let recipient = SealedRecipient {
            recipient: Recipient::X25519(recip_pk),
            bundle_id,
            label: Some("test".into()),
            client_did: affinidi_crypto::did_key::ed25519_pub_to_did_key(&recip_ed_pub),
            accepts_admin_grant: false,
        };

        // Producer seals.
        let sealed = seal_for_recipient(&recipient, &sample_payload())
            .await
            .unwrap();
        assert!(sealed.armored.contains("BEGIN VTA SEALED BUNDLE"));

        // Recipient opens.
        let parsed = armor::decode(&sealed.armored).unwrap();
        assert_eq!(parsed.len(), 1);
        let opened = open_bundle(&recip_sk, &parsed[0], Some(&sealed.digest)).unwrap();
        assert_eq!(opened.bundle_id, bundle_id);
        match opened.payload {
            SealedPayloadV1::AdminCredential(c) => {
                assert_eq!(c.did, "did:key:z6Mk123");
            }
            _ => panic!("wrong payload variant"),
        }

        // Producer assertion is PinnedOnly and the did:key matches what we
        // surfaced in the output.
        assert!(matches!(opened.producer.proof, AssertionProof::PinnedOnly));
        assert_eq!(opened.producer.producer_did, sealed.producer_did);
    }

    #[tokio::test]
    async fn seal_recipient_from_json_round_trip() {
        use vta_sdk::sealed_transfer::{ed25519_seed_to_x25519_secret, generate_ed25519_keypair};

        let (ed_seed, ed_pub) = generate_ed25519_keypair();
        let bundle_id: [u8; 16] = rand::random();
        let request = BootstrapRequest::new(ed_pub, bundle_id, Some("json-test".into()));
        let json = serde_json::to_string(&request).unwrap();

        let recipient = SealedRecipient::from_json_str(&json).unwrap();
        // Recipient carries the X25519 pubkey derived from the did:key; the
        // opener uses the X25519 secret derived from the same Ed25519 seed.
        let recip_x_sk = ed25519_seed_to_x25519_secret(&ed_seed);
        assert_eq!(recipient.bundle_id, bundle_id);
        assert_eq!(recipient.label.as_deref(), Some("json-test"));

        let sealed = seal_for_recipient(&recipient, &sample_payload())
            .await
            .unwrap();
        let parsed = armor::decode(&sealed.armored).unwrap();
        let opened = open_bundle(&recip_x_sk, &parsed[0], Some(&sealed.digest)).unwrap();
        assert_eq!(opened.bundle_id, bundle_id);
    }

    #[test]
    fn recipient_from_json_rejects_unknown_version() {
        // Manually craft an unsupported version — BootstrapRequest::new always
        // sets version=1, so there's no constructor for this.
        let json = r#"{"version": 99, "client_did": "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK", "nonce": "AAAAAAAAAAAAAAAAAAAAAA"}"#;
        let err = SealedRecipient::from_json_str(json)
            .unwrap_err()
            .to_string();
        assert!(err.contains("version"), "unexpected error: {err}");
    }

    /// A version 2 request file seals v2, opened with the X-Wing key the
    /// consumer's seed derives.
    #[tokio::test]
    async fn a_v2_request_file_seals_v2() {
        use vta_sdk::sealed_transfer::{
            PinnedOnlyPolicy, VERSION_V2, derive_xwing_keypair, open_bundle_v2,
        };

        let (seed, _) = generate_ed25519_keypair();
        let bundle_id: [u8; 16] = rand::random();
        let request = BootstrapRequest::new_v2(&seed, bundle_id, None);
        let recipient =
            SealedRecipient::from_json_str(&serde_json::to_string(&request).unwrap()).unwrap();
        assert_eq!(recipient.recipient.version(), VERSION_V2);
        let sealed = seal_for_recipient(&recipient, &sample_payload())
            .await
            .unwrap();
        assert!(sealed.armored.contains("Version: 2"));
        let parsed = armor::decode(&sealed.armored).unwrap();
        let (sk, _) = derive_xwing_keypair(&seed);
        let opened = open_bundle_v2(
            &sk,
            &parsed[0],
            Some(&sealed.digest),
            PinnedOnlyPolicy::RequireOobDigest,
        )
        .unwrap();
        assert_eq!(opened.bundle_id, bundle_id);
    }

    /// A version 2 request whose X-Wing key was swapped in transit is refused
    /// before anything is sealed.
    #[test]
    fn a_v2_request_with_a_substituted_key_is_refused() {
        use base64::Engine;
        let (seed, _) = generate_ed25519_keypair();
        let mut request = BootstrapRequest::new_v2(&seed, [1u8; 16], None);
        let (_, theirs) = vta_sdk::sealed_transfer::generate_xwing_keypair();
        request.kem_key =
            Some(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(theirs.as_bytes()));
        assert!(SealedRecipient::from_json_str(&serde_json::to_string(&request).unwrap()).is_err());
    }
}
