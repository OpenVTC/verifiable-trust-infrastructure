//! CLI-side consumer helpers for `vta_sdk::sealed_transfer`.
//!
//! Generates ephemeral Ed25519 keypairs (exposed as `did:key` on the wire)
//! and persists the seed under `<config_dir>/bootstrap-secrets/<bundle_id>.key`
//! (mode 0600 on Unix) so a subsequent open call can retrieve it. At open
//! time the secret for the suite the request asked for is derived from the
//! seed by [`vta_sdk::sealed_transfer::open_requested_bundle`].
//!
//! The pnm-cli and cnm-cli bootstrap subcommands both route through this
//! module — the only per-CLI concern is which `config_dir` to use.
//!
//! **Requests are version 2 by default** (X-Wing, post-quantum design note
//! §5.3): the seed of a v2 request is stored as `<bundle_id>.v2.key`, and the
//! name is the record that this host asked for v2 — a bundle for it that
//! arrives as v1 is refused, so whoever relays the request cannot downgrade
//! it. [`create_bootstrap_request_classical`] still makes a v1 request
//! (`<bundle_id>.key`) for a producer that cannot seal v2 yet, and
//! [`create_bootstrap_request_for`] a version 3 one (ML-KEM-1024,
//! `<bundle_id>.v3.key`) on request — opt-in, since a producer that does not
//! seal v3 yet refuses it.

use std::fs;
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use crate::render::{BOLD, GREEN, RESET, YELLOW, shown};
use vta_sdk::credentials::CredentialBundle;
use vta_sdk::sealed_transfer::verify::{
    VerifiedAssertion, verify_producer_assertion_v2_with_pubkey,
    verify_producer_assertion_v3_with_pubkey, verify_producer_assertion_with_pubkey,
};
use vta_sdk::sealed_transfer::{
    AssertionProof, BootstrapRequest, MlKem1024PublicKey, PinnedOnlyPolicy, RequestedSuite,
    SealedPayloadV1, SealedTransferError, XWingPublicKey, armor, bundle_digest,
    derive_mlkem1024_keypair, derive_xwing_keypair, generate_ed25519_keypair,
    open_requested_bundle,
};

const SECRETS_SUBDIR: &str = "bootstrap-secrets";

/// `--suite`: which sealed-transfer suite a request asks the producer for.
/// Version 2 is the default; version 3 is opt-in, since a producer that does
/// not seal it yet refuses the request.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, clap::ValueEnum)]
pub enum SuiteArg {
    /// Version 1: X25519 only. Not post-quantum; for a producer that takes
    /// only a did:key and a nonce.
    V1,
    /// Version 2: X-Wing (ML-KEM-768 + X25519), post-quantum hybrid.
    #[default]
    V2,
    /// Version 3: ML-KEM-1024 with HKDF-SHA384 and AES-256-GCM.
    V3,
}

impl SuiteArg {
    /// The suite the request names.
    pub fn requested(self) -> RequestedSuite {
        match self {
            Self::V1 => RequestedSuite::V1,
            Self::V2 => RequestedSuite::V2,
            Self::V3 => RequestedSuite::V3,
        }
    }

    /// One line for the banner a request command prints.
    pub fn describe(self) -> &'static str {
        match self {
            Self::V1 => "version 1 (X25519 only, not post-quantum)",
            Self::V2 => "version 2 (X-Wing, post-quantum hybrid)",
            Self::V3 => "version 3 (ML-KEM-1024, post-quantum)",
        }
    }
}

/// Resolve the per-config bootstrap secrets directory, creating it on first
/// use with owner-only permissions (0700 on Unix, user-only DACL on
/// Windows via `icacls`). See [`crate::secure_file::restrict_dir_to_owner`].
pub fn secrets_dir(config_dir: &Path) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let dir = config_dir.join(SECRETS_SUBDIR);
    if !dir.exists() {
        fs::create_dir_all(&dir)?;
        if let Err(e) = crate::secure_file::restrict_dir_to_owner(&dir) {
            eprintln!(
                "warning: could not restrict {} to owner ({e}) — contents may be \
                 accessible to other local users",
                dir.display()
            );
        }
    }
    Ok(dir)
}

fn secret_path(
    config_dir: &Path,
    bundle_id_hex: &str,
) -> Result<PathBuf, Box<dyn std::error::Error>> {
    secret_path_for(config_dir, bundle_id_hex, RequestedSuite::V1)
}

/// Where a version 2 request's seed is stored. A seed here means this host
/// asked for v2, so only a v2 bundle opens with it.
fn secret_path_v2(
    config_dir: &Path,
    bundle_id_hex: &str,
) -> Result<PathBuf, Box<dyn std::error::Error>> {
    secret_path_for(config_dir, bundle_id_hex, RequestedSuite::V2)
}

/// Where the seed of a request for `suite` is stored: `<bundle_id>.key` for
/// v1, `<bundle_id>.v2.key` and `<bundle_id>.v3.key` for the post-quantum
/// suites. The name is the record of what this host asked for, so only a
/// bundle of that version opens with the seed.
fn secret_path_for(
    config_dir: &Path,
    bundle_id_hex: &str,
    suite: RequestedSuite,
) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let name = match suite.version() {
        1 => format!("{bundle_id_hex}.key"),
        v => format!("{bundle_id_hex}.v{v}.key"),
    };
    Ok(secrets_dir(config_dir)?.join(name))
}

/// The suites a stored seed may record, newest first: the order the opener
/// looks for them in.
const STORED_SUITES: [RequestedSuite; 3] =
    [RequestedSuite::V3, RequestedSuite::V2, RequestedSuite::V1];

fn write_secret(path: &Path, secret: &[u8; 32]) -> Result<(), Box<dyn std::error::Error>> {
    let mut opts = fs::OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    // Unix: open with 0600 atomically so the file is never publicly
    // readable between create and chmod. Windows: we can't set a DACL
    // at open time via `OpenOptions`, so the file briefly exists with
    // the directory's inherited ACL (already owner-only courtesy of
    // `secrets_dir`). Post-open we tighten via `restrict_file_to_owner`.
    #[cfg(unix)]
    opts.mode(0o600);
    let mut file = opts.open(path)?;
    file.write_all(secret)?;
    drop(file);
    if let Err(e) = crate::secure_file::restrict_file_to_owner(path) {
        eprintln!(
            "warning: could not restrict {} to owner ({e}) — secret may be readable by \
             other local users",
            path.display()
        );
    }
    Ok(())
}

fn read_secret(path: &Path) -> Result<[u8; 32], Box<dyn std::error::Error>> {
    let bytes = fs::read(path)?;
    bytes
        .as_slice()
        .try_into()
        .map_err(|_| format!("secret file {} is not 32 bytes", path.display()).into())
}

/// Overwrite a file's bytes with zeros, fsync, then unlink.
///
/// This is a best-effort forensic-resistance measure: on rotating media
/// it overwrites the sectors that held the secret before we forget
/// where they are. On modern SSDs with wear-levelling the write may be
/// remapped rather than overwriting the physical cells — still no worse
/// than plain unlink, and meaningfully better on the platforms where
/// direct overwrite wins (HDDs, ramdisk, most filesystems on older
/// kernels). Defence-in-depth, not a hard guarantee.
///
/// Errors at any step are non-fatal for the surrounding flow: the
/// caller gets a `Result` so it can log, but the bundle has already
/// been consumed. Callers typically print a warning and continue.
pub fn zero_overwrite_and_remove(path: &Path) -> std::io::Result<()> {
    // Stat for size *before* we open to write — truncating via OpenOptions
    // would drop the old bytes before we get a chance to overwrite them.
    let metadata = fs::metadata(path)?;
    let len = metadata.len() as usize;

    if len > 0 {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .truncate(false)
            .open(path)?;
        // Stream zeros rather than allocating a `vec![0u8; len]` — a
        // single page buffer handles keys (32 B) and armored bundles
        // (~KB) without surprises on tiny embedded targets.
        const ZEROS: [u8; 4096] = [0u8; 4096];
        let mut remaining = len;
        while remaining > 0 {
            let chunk = remaining.min(ZEROS.len());
            file.write_all(&ZEROS[..chunk])?;
            remaining -= chunk;
        }
        file.flush()?;
        file.sync_all()?;
    }

    fs::remove_file(path)
}

/// The outcome of [`create_bootstrap_request`]: the serialized request body
/// and the bundle id (for the `secret stored at <path>` banner).
pub struct CreatedRequest {
    pub request: BootstrapRequest,
    pub bundle_id_hex: String,
    pub secret_path: PathBuf,
}

/// Generate a fresh Ed25519 keypair + nonce, persist the **seed** (not a
/// derived secret) under `config_dir`, and return a version 2
/// [`BootstrapRequest`] ready to hand to the producer: it carries the X-Wing
/// key derived from the seed, so the producer seals under the post-quantum
/// suite, and the bundle that comes back must be v2.
///
/// Persisting the Ed25519 seed means the same stored material derives both
/// the X-Wing key that opens the bundle and, if wanted, a signing identity.
pub fn create_bootstrap_request(
    config_dir: &Path,
    label: Option<String>,
) -> Result<CreatedRequest, Box<dyn std::error::Error>> {
    let (seed, _) = generate_ed25519_keypair();
    let nonce: [u8; 16] = rand::random();
    let bundle_id_hex = hex_lower(&nonce);
    let sp = secret_path_v2(config_dir, &bundle_id_hex)?;
    write_secret(&sp, &seed)?;
    let request = BootstrapRequest::new_v2(&seed, nonce, label);
    Ok(CreatedRequest {
        request,
        bundle_id_hex,
        secret_path: sp,
    })
}

/// [`create_bootstrap_request`] for the suite named: version 1 (X25519),
/// 2 (X-Wing, the default elsewhere) or 3 (ML-KEM-1024). The bundle that comes
/// back must be of that version.
pub fn create_bootstrap_request_for(
    config_dir: &Path,
    label: Option<String>,
    suite: RequestedSuite,
) -> Result<CreatedRequest, Box<dyn std::error::Error>> {
    create_bootstrap_request_accepting(config_dir, label, suite, &[])
}

/// A request for `suite` (as [`create_bootstrap_request_for`]) that also
/// declares, signed by the request key, the payload kinds this consumer can
/// take up (`BootstrapRequest::accepts`) — `pnm` declares
/// `context_admin_grant`, which its `bootstrap open --out` takes up.
pub fn create_bootstrap_request_accepting(
    config_dir: &Path,
    label: Option<String>,
    suite: RequestedSuite,
    accepts: &[&str],
) -> Result<CreatedRequest, Box<dyn std::error::Error>> {
    let (seed, public) = generate_ed25519_keypair();
    let nonce: [u8; 16] = rand::random();
    let bundle_id_hex = hex_lower(&nonce);
    let sp = secret_path_for(config_dir, &bundle_id_hex, suite)?;
    let request = match suite {
        RequestedSuite::V1 => BootstrapRequest::new(public, nonce, label),
        RequestedSuite::V2 => BootstrapRequest::new_v2(&seed, nonce, label),
        RequestedSuite::V3 => BootstrapRequest::new_v3(&seed, nonce, label),
        other => return Err(format!("no request can be made for suite {other:?}").into()),
    };
    let request = if accepts.is_empty() {
        request
    } else {
        request.declare_accepts(&seed, accepts)?
    };
    write_secret(&sp, &seed)?;
    Ok(CreatedRequest {
        request,
        bundle_id_hex,
        secret_path: sp,
    })
}

/// [`create_bootstrap_request`] as a version 1 (X25519-only) request, for a
/// producer that takes only a `did:key` and a nonce and so cannot seal v2 —
/// such as a VTA that serves only `vta/attestation/mnemonic-export/1.1`
/// (1.2 carries the v2 key).
pub fn create_bootstrap_request_classical(
    config_dir: &Path,
    label: Option<String>,
) -> Result<CreatedRequest, Box<dyn std::error::Error>> {
    let (seed, public) = generate_ed25519_keypair();
    let nonce: [u8; 16] = rand::random();
    let bundle_id_hex = hex_lower(&nonce);
    let sp = secret_path(config_dir, &bundle_id_hex)?;
    write_secret(&sp, &seed)?;
    let request = BootstrapRequest::new(public, nonce, label);
    Ok(CreatedRequest {
        request,
        bundle_id_hex,
        secret_path: sp,
    })
}

/// The result of [`open_armored_bundle`] — the full sealed payload plus the
/// producer assertion, ready for caller-specific trust verification.
#[derive(Debug)]
pub struct OpenedArmored {
    pub payload: SealedPayloadV1,
    pub producer: vta_sdk::sealed_transfer::ProducerAssertion,
    pub bundle_id: [u8; 16],
    pub bundle_id_hex: String,
    pub digest: String,
    /// Consumer's X25519 public key — the `client_x25519_pub` the
    /// producer signed over in a `DidSigned` assertion. Derived from the
    /// stored Ed25519 seed that opened the bundle
    /// (`ed25519_pub_to_x25519_bytes(ed25519_pub)`), captured here
    /// because the seed file is zeroized+removed on successful open.
    ///
    /// Downstream verification of the producer assertion feeds this
    /// into
    /// [`vta_sdk::sealed_transfer::verify::verify_producer_assertion_with_pubkey`].
    pub client_x25519_pub: [u8; 32],
    /// The X-Wing key the bundle was sealed to, when it is a v2 bundle: a v2
    /// `DidSigned` assertion binds it.
    pub kem_key: Option<XWingPublicKey>,
    /// The ML-KEM-1024 key the bundle was sealed to, when it is a v3 bundle: a
    /// v3 `DidSigned` assertion binds it.
    pub ml_kem_1024_key: Option<MlKem1024PublicKey>,
}

impl OpenedArmored {
    /// Dispatch the producer assertion under the rules of the bundle's
    /// version — v1's domain tag, v2's, which also binds [`Self::kem_key`], or
    /// v3's, which binds [`Self::ml_kem_1024_key`].
    pub fn verify_producer(
        &self,
        producer_ed25519_pubkey: Option<&[u8; 32]>,
    ) -> Result<VerifiedAssertion<'_>, SealedTransferError> {
        if let Some(ml_kem) = &self.ml_kem_1024_key {
            return verify_producer_assertion_v3_with_pubkey(
                &self.producer,
                &self.client_x25519_pub,
                ml_kem,
                &self.bundle_id,
                producer_ed25519_pubkey,
            );
        }
        match &self.kem_key {
            Some(kem_key) => verify_producer_assertion_v2_with_pubkey(
                &self.producer,
                &self.client_x25519_pub,
                kem_key,
                &self.bundle_id,
                producer_ed25519_pubkey,
            ),
            None => verify_producer_assertion_with_pubkey(
                &self.producer,
                &self.client_x25519_pub,
                &self.bundle_id,
                producer_ed25519_pubkey,
            ),
        }
    }
}

/// Read an armored sealed bundle from `bundle_path`, load the corresponding
/// secret from `config_dir`, open and verify. The caller is responsible for
/// passing an `expect_digest` unless `no_verify_digest` is set.
///
/// Best-effort removal of the used secret file on success — the bundle id is
/// single-use, and keeping the secret around only widens blast radius.
///
/// This checks the digest when one is given, but not who produced the
/// bundle. To install an admin credential, use [`open_admin_credential`].
pub fn open_armored_bundle(
    bundle_path: &Path,
    config_dir: &Path,
    expect_digest: Option<&str>,
    no_verify_digest: bool,
) -> Result<OpenedArmored, Box<dyn std::error::Error>> {
    let (opened, secret) = open_armored_bundle_keeping_secret(
        bundle_path,
        config_dir,
        expect_digest,
        no_verify_digest,
    )?;
    consume_secret(&secret);
    Ok(opened)
}

/// [`open_armored_bundle`] without the secret cleanup. Returns the secret's
/// path so the caller can remove it ([`consume_request_secret`]) once it has
/// installed what the bundle carries.
///
/// A command that only *shows* a bundle must use this, not
/// [`open_armored_bundle`]: the seed is the only key that opens the bundle,
/// so consuming it when nothing was written destroys the payload — for a
/// template bundle, the integration's keys (VTI-53).
pub fn open_armored_bundle_keeping_secret(
    bundle_path: &Path,
    config_dir: &Path,
    expect_digest: Option<&str>,
    no_verify_digest: bool,
) -> Result<(OpenedArmored, PathBuf), Box<dyn std::error::Error>> {
    if expect_digest.is_none() && !no_verify_digest {
        return Err(
            "--expect-digest <hex> is required (or pass --no-verify-digest to opt out)".into(),
        );
    }

    let armored = fs::read_to_string(bundle_path)
        .map_err(|e| format!("read {}: {e}", bundle_path.display()))?;
    let bundles = armor::decode(&armored)?;
    if bundles.len() != 1 {
        return Err(format!(
            "expected exactly one bundle in {}, found {}",
            bundle_path.display(),
            bundles.len()
        )
        .into());
    }
    let bundle = &bundles[0];
    let bundle_id_hex = hex_lower(&bundle.bundle_id);

    let mut found = None;
    for suite in STORED_SUITES {
        let path = secret_path_for(config_dir, &bundle_id_hex, suite)?;
        if path.exists() {
            found = Some((path, suite));
            break;
        }
    }
    let Some((sp, suite)) = found else {
        return Err(format!(
            "no stored secret for bundle_id {bundle_id_hex} (expected at {}). \
             Did you run `bootstrap request` on this host?",
            secret_path_v2(config_dir, &bundle_id_hex)?.display()
        )
        .into());
    };
    let ed_seed = read_secret(&sp)?;

    // Derive the consumer's X25519 pubkey — the producer signed over
    // this in its DidSigned assertion. Derived here (while we still
    // have the seed) rather than forcing the CLI caller to re-read
    // the secret file, which we're about to delete.
    let client_x25519_pub = {
        let signing = ed25519_dalek::SigningKey::from_bytes(&ed_seed);
        let ed_pub = signing.verifying_key().to_bytes();
        affinidi_crypto::did_key::ed25519_pub_to_x25519_bytes(&ed_pub).map_err(
            |e| -> Box<dyn std::error::Error> {
                format!("derive consumer X25519 pubkey from seed: {e}").into()
            },
        )?
    };

    let digest = bundle_digest(bundle);
    let opened = open_requested_bundle(
        &ed_seed,
        suite,
        bundle,
        expect_digest,
        PinnedOnlyPolicy::RequireOobDigest,
    )
    .map_err(|e| -> Box<dyn std::error::Error> {
        match e {
            SealedTransferError::Downgrade { got, .. } => format!(
                "this host asked for a post-quantum (version {asked}) bundle, but {} holds \
                 a version {got} one; refusing it, since a relay could have stripped or \
                 swapped the request's KEM key. Send the producer the request file itself \
                 (`--recipient <file>`), not its did:key and nonce, and have them seal \
                 again",
                bundle_path.display(),
                asked = suite.version(),
            )
            .into(),
            other => other.into(),
        }
    })?;
    // The KEM key the producer's v2 or v3 assertion binds, derived while the
    // seed is still at hand.
    let kem_key = (suite == RequestedSuite::V2).then(|| derive_xwing_keypair(&ed_seed).1);
    let ml_kem_1024_key =
        (suite == RequestedSuite::V3).then(|| derive_mlkem1024_keypair(&ed_seed).1);

    Ok((
        OpenedArmored {
            payload: opened.payload,
            producer: opened.producer,
            bundle_id: opened.bundle_id,
            bundle_id_hex,
            digest,
            client_x25519_pub,
            kem_key,
            ml_kem_1024_key,
        },
        sp,
    ))
}

/// Remove a used request secret.
///
/// Best-effort: if a later step fails, the secret is gone, which is fine
/// because the bundle id is single-use anyway and a retry needs a fresh
/// request. Overwrite-then-unlink so the old bytes aren't left sitting on
/// disk after unlink (see `zero_overwrite_and_remove`).
///
/// Call it only once the bundle's contents are installed somewhere: after
/// this, nothing can open the bundle again.
pub fn consume_request_secret(path: &Path) {
    consume_secret(path);
}

fn consume_secret(path: &Path) {
    if let Err(e) = zero_overwrite_and_remove(path) {
        eprintln!(
            "warning: could not remove used secret {}: {e}",
            path.display()
        );
    }
}

/// The outcome of [`create_provision_request`]: the signed VP plus the
/// bookkeeping fields callers need to hand to the operator / match the
/// returned sealed bundle.
pub struct CreatedProvisionRequest {
    /// Signed VP (VC Data Model 2.0 `VerifiablePresentation` +
    /// `BootstrapRequest` types) — serialize and hand to the VTA
    /// operator for `vta bootstrap provision-integration --request ...`.
    pub request: vta_sdk::provision_integration::BootstrapRequest,
    /// `did:key:z6Mk...` derived from the ephemeral keypair; mirrors
    /// `request.holder`.
    pub client_did: String,
    /// Hex-encoded 16-byte bundle id (== the VP's `nonce`). Also the
    /// filename stem under which the seed was persisted.
    pub bundle_id_hex: String,
    /// Absolute path to the persisted Ed25519 seed. Read-restricted to
    /// the owner (0600 on Unix).
    pub secret_path: PathBuf,
}

/// Generate a fresh ephemeral Ed25519 keypair, persist the seed under
/// `<config_dir>/bootstrap-secrets/<bundle_id_hex>.key`, and return a
/// signed VP-framed [`vta_sdk::provision_integration::BootstrapRequest`]
/// ready to hand to the VTA operator's
/// `vta bootstrap provision-integration` CLI.
///
/// Thin wrapper over
/// [`vta_sdk::provision_integration::ProvisionRequestBuilder::sign_ephemeral`]
/// that adds the CLI-common seed-persistence convention — matching the
/// layout used by the v1 [`create_bootstrap_request`] path, so the same
/// `<config_dir>` lets [`open_armored_bundle`] find the secret at
/// open-time regardless of which request flavour produced it.
pub async fn create_provision_request(
    config_dir: &Path,
    builder: vta_sdk::provision_integration::ProvisionRequestBuilder,
) -> Result<CreatedProvisionRequest, Box<dyn std::error::Error>> {
    let signed = builder.sign_ephemeral().await?;
    let bundle_id_hex = hex_lower(&signed.bundle_id);
    // A request carrying `kemKey` (`provision/integration/0.4`) asked for v2,
    // one carrying `mlKem1024Key` (`0.5`) for v3: the seed goes where
    // `open_armored_bundle` reads what this host asked for, so a bundle of any
    // other version is refused as the downgrade it would be.
    let sp = secret_path_for(config_dir, &bundle_id_hex, signed.request.requested_suite())?;
    write_secret(&sp, &signed.seed)?;
    Ok(CreatedProvisionRequest {
        request: signed.request,
        client_did: signed.client_did,
        bundle_id_hex,
        secret_path: sp,
    })
}

/// Extract the [`CredentialBundle`] from an opened payload.
///
/// Accepts `AdminCredential` directly and `ContextProvision` (unwrapping the
/// inner admin credential) — both are "install an admin identity" flows for a
/// consumer. Other variants are rejected with a descriptive error.
pub fn extract_admin_credential(
    payload: SealedPayloadV1,
) -> Result<CredentialBundle, Box<dyn std::error::Error>> {
    match payload {
        SealedPayloadV1::AdminCredential(c) => Ok(*c),
        SealedPayloadV1::ContextProvision(p) => Ok(p.credential),
        SealedPayloadV1::DidSecrets(_) => Err(
            "cannot install a DidSecrets bundle as an admin credential — use `bootstrap open` to inspect it"
                .into(),
        ),
        SealedPayloadV1::AdminKeySet(_) => Err(
            "cannot install an AdminKeySet bundle as an admin credential — use `bootstrap open` to inspect it"
                .into(),
        ),
        SealedPayloadV1::RawPrivateKey(_) => Err(
            "cannot install a RawPrivateKey bundle as an admin credential".into(),
        ),
        SealedPayloadV1::TemplateBootstrap(_) => Err(format!(
            "TemplateBootstrap payloads carry a VC-issued admin authorization, not a \
             CredentialBundle — open via `{bin} bootstrap open` and use the provision-integration \
             flow to install",
            bin = crate::render::bin_name()
        )
        .into()),
        SealedPayloadV1::TemplateBootstrapV2(_) => Err(format!(
            "TemplateBootstrapV2 payloads carry a VC-issued admin authorization, not a \
             CredentialBundle — open via `{bin} bootstrap open` and use the provision-integration \
             flow to install",
            bin = crate::render::bin_name()
        )
        .into()),
        SealedPayloadV1::TemplateBootstrapKeyRoles(_) => Err(format!(
            "TemplateBootstrapKeyRoles payloads carry a VC-issued admin authorization, not a \
             CredentialBundle — open via `{bin} bootstrap open` and use the provision-integration \
             flow to install",
            bin = crate::render::bin_name()
        )
        .into()),
        SealedPayloadV1::AdminRotation(_) => Err(format!(
            "AdminRotation payloads carry a VC-issued admin authorization, not a \
             CredentialBundle — open via `{bin} bootstrap open` and use the provision-integration \
             flow to install",
            bin = crate::render::bin_name()
        )
        .into()),
        SealedPayloadV1::IssuedCredential(_) => Err(
            "IssuedCredential payloads carry a holder credential, not an admin CredentialBundle \
             — receive it into the holder vault via the credential-exchange flow"
                .into(),
        ),
        SealedPayloadV1::MessagingBridgeCredentials(_) => Err(format!(
            "MessagingBridgeCredentials payloads carry a connector's platform secrets, not an \
             admin CredentialBundle — open via `{bin} bootstrap open` and load them into the \
             connector's secret store",
            bin = crate::render::bin_name()
        )
        .into()),
        SealedPayloadV1::SeedMnemonic(_) => Err(format!(
            "SeedMnemonic payloads carry a VTA's seed mnemonic for an offline backup, not an \
             admin CredentialBundle — open via `{bin} bootstrap open` without --out and write the \
             words down offline",
            bin = crate::render::bin_name()
        )
        .into()),
        SealedPayloadV1::ExternalSecret(_) => Err(
            "ExternalSecret payloads carry an external account's provider secret on its way to \
             a VTA (external/accounts/secret/set), not an admin CredentialBundle"
                .into(),
        ),
        SealedPayloadV1::ExternalCredential(_) => Err(
            "ExternalCredential payloads carry a short-lived provider credential for the \
             integration that asked for it (external/credentials/issue), not an admin \
             CredentialBundle"
                .into(),
        ),
        SealedPayloadV1::ContextAdminGrant(g) => Err(format!(
            "this bundle carries no private key: it enrols this request's own key ({}) as an \
             admin of context '{}'. Take it up with the personal network manager's \
             `bootstrap open --bundle <file> --expect-digest <hex> --out <credential.json>`",
            g.admin_did, g.context_id
        )
        .into()),
        // `SealedPayloadV1` is `#[non_exhaustive]`: only the two variants above
        // carry an admin credential.
        _ => Err("this sealed payload is not an admin credential bundle".into()),
    }
}

pub use vta_sdk::hex::lower as hex_lower;

/// Emit the canonical `--no-verify-digest` warning to stderr.
///
/// Single source of truth for the wording — every CLI surface that
/// accepts `--no-verify-digest` should call this so a future tweak to
/// the message lands everywhere at once. Per CLAUDE.md, digest pinning
/// is mandatory at the CLI; this helper is what the opt-out fires when
/// the operator explicitly chose to disable it.
pub fn warn_no_verify_digest() {
    eprintln!(
        "WARNING: --no-verify-digest disables out-of-band integrity verification.\n\
         You are trusting the producer pubkey embedded in the bundle without\n\
         any external anchor. Use only for testing."
    );
}

/// Validate the `(--expect-digest, --no-verify-digest)` combination and
/// fire the opt-out warning when applicable.
///
/// Rules:
/// - One of the two must be supplied (no silent TOFU).
/// - They cannot both be supplied — that's an operator error.
/// - On `--no-verify-digest`, the warning is printed.
///
/// Returns `Ok(())` when the flags are coherent; otherwise an error
/// message suitable for surfacing to the operator verbatim.
pub fn validate_digest_flags(
    expect_digest: Option<&str>,
    no_verify_digest: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    match (expect_digest, no_verify_digest) {
        (Some(_), false) => Ok(()),
        (None, true) => {
            warn_no_verify_digest();
            Ok(())
        }
        (Some(_), true) => {
            Err("--no-verify-digest may not be combined with --expect-digest; pick one".into())
        }
        (None, false) => Err(
            "--expect-digest <hex> is required (or pass --no-verify-digest to opt out \
             with a warning)"
                .into(),
        ),
    }
}

/// Parse an operator-supplied SHA-256 bundle digest.
///
/// Accepts exactly 64 hex characters, ignoring surrounding whitespace, and
/// returns them lower-cased: the form [`bundle_digest`] produces and
/// `open_bundle` compares against. Empty input is an error; there is no
/// "skip" value.
pub fn normalize_expected_digest(input: &str) -> Result<String, String> {
    let digest = input.trim();
    if digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(
            "enter the 64-character hex SHA-256 digest the producer gave you out-of-band".into(),
        );
    }
    Ok(digest.to_ascii_lowercase())
}

/// Open an armored admin-credential bundle and verify where it came from
/// before anything is installed.
///
/// Opens the bundle like [`open_armored_bundle`], then applies
/// [`verify_admin_bundle`]. `expect_digest` of `None` is the
/// `--no-verify-digest` case: only a bundle `DidSigned` by
/// `expected_vta_did` is then accepted.
///
/// The single-use request secret is removed only once the bundle has been
/// accepted, so a rejected bundle does not use up the pending request.
pub fn open_admin_credential(
    bundle_path: &Path,
    config_dir: &Path,
    expect_digest: Option<&str>,
    expected_vta_did: Option<&str>,
) -> Result<CredentialBundle, Box<dyn std::error::Error>> {
    let (opened, secret) = open_armored_bundle_keeping_secret(
        bundle_path,
        config_dir,
        expect_digest,
        expect_digest.is_none(),
    )?;
    let credential = verify_admin_bundle(opened, expect_digest, expected_vta_did)?;
    consume_secret(&secret);
    Ok(credential)
}

/// Check that an opened bundle is anchored to the expected producer, then
/// extract its admin credential.
///
/// HPKE sealing gives confidentiality, not authenticity: anyone who has seen
/// the consumer's bootstrap request can seal a bundle to it. A credential is
/// only installed when something the operator trusts vouches for the bundle:
///
/// - `PinnedOnly`: the out-of-band digest, `expect_digest`. The admin
///   credentials that `pnm`, `cnm` and `vta` seal today all take this form,
///   with a throwaway producer `did:key`.
/// - `DidSigned`: a signature by `expected_vta_did` itself. A valid signature
///   from any other DID proves nothing, since anyone can mint a `did:key` and
///   sign, so the producer DID must equal `expected_vta_did`, with or without
///   a digest. Only `did:key` producers can be verified here; other methods
///   would need DID resolution.
/// - `Attested`: refused. Attestation quotes are verified by
///   `pnm bootstrap connect`, not on this path.
///
/// When `expected_vta_did` is given, the credential's `vta_did` must also
/// equal it, so a bundle cannot point the session at a different VTA from the
/// one the operator named.
pub fn verify_admin_bundle(
    opened: OpenedArmored,
    expect_digest: Option<&str>,
    expected_vta_did: Option<&str>,
) -> Result<CredentialBundle, Box<dyn std::error::Error>> {
    check_anchor(&opened, expect_digest, expected_vta_did)?;
    let credential = extract_admin_credential(opened.payload)?;
    if let Some(expected) = expected_vta_did
        && credential.vta_did != expected
    {
        return Err(format!(
            "the credential is for VTA {}, not the expected {expected}; refusing to install it",
            credential.vta_did
        )
        .into());
    }
    Ok(credential)
}

/// The anchor rules of [`verify_admin_bundle`], whatever the payload: the
/// out-of-band digest, or a signature by `expected_vta_did`.
fn check_anchor(
    opened: &OpenedArmored,
    expect_digest: Option<&str>,
    expected_vta_did: Option<&str>,
) -> Result<(), Box<dyn std::error::Error>> {
    if let Some(expected) = expect_digest
        && expected != opened.digest
    {
        return Err(format!(
            "bundle digest {} does not match the expected digest {expected}",
            opened.digest
        )
        .into());
    }

    let producer = &opened.producer;
    let producer_pubkey = match &producer.proof {
        AssertionProof::DidSigned(_) => {
            let expected = expected_vta_did.ok_or_else(|| {
                format!(
                    "the bundle is signed by {}, but there is no expected VTA DID to check \
                     that against; refusing to install it",
                    producer.producer_did
                )
            })?;
            if producer.producer_did != expected {
                return Err(format!(
                    "the bundle is signed by {}, not by the expected VTA {expected}; refusing \
                     to install it",
                    producer.producer_did
                )
                .into());
            }
            let pubkey = affinidi_crypto::did_key::did_key_to_ed25519_pub(&producer.producer_did)
                .map_err(|e| {
                format!(
                    "cannot verify the producer signature: {} is not an Ed25519 did:key \
                         ({e}); use --expect-digest instead",
                    producer.producer_did
                )
            })?;
            Some(pubkey)
        }
        _ => None,
    };

    let verdict = opened.verify_producer(producer_pubkey.as_ref())?;

    // Exhaustive, so a new assertion kind has to be decided on here rather
    // than being accepted by default.
    match verdict {
        VerifiedAssertion::DidSignedVerified(_) => {}
        VerifiedAssertion::PinnedOnlyAcknowledged(_) => {
            if expect_digest.is_none() {
                return Err(
                    "the bundle carries no producer signature, so only its out-of-band \
                     SHA-256 digest can show where it came from; pass --expect-digest <hex>"
                        .into(),
                );
            }
        }
        VerifiedAssertion::AttestedNeedsNitroCheck(_) => {
            // Attested bootstrap is pnm's (`pnm bootstrap connect`); cnm has
            // no such command, so it is named only where it can be run (#2586).
            let how = match crate::render::bin_name() {
                "pnm" => "use `pnm bootstrap connect` for attested bootstrap".to_string(),
                _ => "attested bootstrap is the personal network manager's \
                      bootstrap connect"
                    .to_string(),
            };
            return Err(format!(
                "the bundle carries a TEE attestation, which is not verified when installing \
                 a credential from a file; {how}"
            )
            .into());
        }
    }

    Ok(())
}

/// Check a `TemplateBootstrap` bundle against the VTA DID that the operator pinned, and say in this
/// program's words what vouches for it: its authorization VC, the producer's signature over this
/// request, and the out-of-band digest.
///
/// The VC and the signature are judged by the VTA's document as its DID gives it
/// ([`verify_template_bootstrap`](vta_sdk::provision_integration::template_verify::verify_template_bootstrap)).
/// What cannot be checked that way needs the digest. Without the digest nothing is called verified.
///
/// # Errors
/// The payload is of another kind, the VC or the signature does not verify, the bundle was made by
/// another DID than the pinned one, it carries a TEE attestation instead, or something could not be
/// checked and the digest was not checked either.
pub fn check_template_bundle(
    opened: &OpenedArmored,
    pinned_vta_did: &str,
    digest_checked: bool,
) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    use vta_sdk::provision_integration::template_verify::verify_template_bootstrap;

    let good = |text: &str| format!("{BOLD}{GREEN}✓ {text}{RESET}");
    let warning = |text: &str| format!("{BOLD}{YELLOW}⚠ {text}{RESET}");
    let SealedPayloadV1::TemplateBootstrap(payload) = &opened.payload else {
        return Err("this sealed payload is not a TemplateBootstrap".into());
    };
    let named = &payload.config.vta_trust.vta_did;
    if named != pinned_vta_did {
        return Err(format!("the bundle is of the VTA {named}, not of {pinned_vta_did}").into());
    }
    let producer = &opened.producer;
    let signed = match &producer.proof {
        AssertionProof::DidSigned(proof) => Some(proof),
        AssertionProof::PinnedOnly => None,
        AssertionProof::Attested(_) => {
            return Err(
                "the bundle carries a TEE attestation, which this command does not verify".into(),
            );
        }
    };
    // A did:scid VTA signs under the did:webvh its log is named for.
    let scid = pinned_vta_did.starts_with("did:scid:");
    if signed.is_some() && producer.producer_did != pinned_vta_did && !scid {
        return Err(format!(
            "the bundle is signed by {}, not by the expected VTA {pinned_vta_did}",
            producer.producer_did
        )
        .into());
    }

    let method = pinned_vta_did.split(':').nth(1).unwrap_or_default();
    let log = payload.config.vta_trust.vta_did_log.as_deref();
    let witnessed = method == "webvh" && log.is_some_and(names_witnesses);
    let checkable = matches!(method, "webvh" | "key") && !witnessed;
    let open = if checkable {
        // The VTA's document, as its DID gives it.
        let verified = verify_template_bootstrap(
            (**payload).clone(),
            pinned_vta_did,
            std::time::Duration::from_secs(5 * 60),
        )?;
        let document = &verified.vta_trust().vta_did_document;
        match signed {
            None => Some("The bundle holds no signature of its producer".to_string()),
            Some(proof) => {
                match signing_key(pinned_vta_did, document, &proof.verification_method) {
                    Ok(key) => {
                        opened.verify_producer(Some(&key))?;
                        None
                    }
                    Err(why) => Some(format!("Producer's signature NOT checked: {}", shown(&why))),
                }
            }
        }
    } else if witnessed {
        Some(
            "VC and producer's signature NOT verified: this DID has witnesses; their proofs are \
             not in the bundle"
                .to_string(),
        )
    } else {
        Some(format!(
            "VC and producer's signature NOT verified: the DID document of a did:{} cannot be \
             checked offline",
            shown(method)
        ))
    };
    let Some(open) = open else {
        if digest_checked {
            return Ok(vec![
                good("VC verified against pinned VTA DID"),
                good("Producer's signature verified: made by that VTA"),
            ]);
        }
        let mut said = vec![
            warning("Digest NOT checked — do not rely on this bundle before you have checked it."),
            "  Its VC and its producer's signature fit the pinned VTA DID.".into(),
        ];
        if method == "webvh" {
            said.push("  They were checked with the DID log in the bundle, which can be an".into());
            said.push("  old one: a key that the VTA has replaced since would pass.".into());
        }
        return Ok(said);
    };
    if !digest_checked {
        return Err(format!(
            "{open}, and the digest was not checked: nothing shows that {pinned_vta_did} made \
             this bundle. Run the command again with --expect-digest"
        )
        .into());
    }
    let mut said = vec![warning(&open)];
    if checkable {
        said.push(good("VC verified against pinned VTA DID"));
    }
    said.push("  Only the digest vouches for who made the bundle.".into());
    Ok(said)
}

/// Whether an entry of a `did:webvh` log names witnesses. Their proofs are kept beside the log and
/// are not in a bundle, so such a log cannot be checked offline.
fn names_witnesses(log: &str) -> bool {
    log.lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .any(|entry| {
            let witness = &entry["parameters"]["witness"];
            witness
                .as_object()
                .map_or(!witness.is_null(), |w| !w.is_empty())
        })
}

/// The key that the VTA `did` signs bundles with, by its DID `document`, if the signature names it as
/// `method`. The error is why the signature cannot be checked.
fn signing_key(did: &str, document: &serde_json::Value, method: &str) -> Result<[u8; 32], String> {
    use vta_sdk::node_keys::{NodeKeyIds, ed25519_public_key};

    let id = match did.strip_prefix("did:key:") {
        // The DID gives one key. A VTA signs bundles with another, which it does not give.
        Some(multikey) => format!("{did}#{multikey}"),
        None => NodeKeyIds::for_sending(did, document)
            .map_err(|e| e.to_string())?
            .sealed_transfer
            .ok_or("the VTA's DID document lists no sealed-transfer key")?,
    };
    if method != id {
        return Err(format!(
            "it names the key {method}, and the VTA's DID gives {id}"
        ));
    }
    ed25519_public_key(did, document, &id)
        .ok_or_else(|| format!("the VTA's DID document gives no Ed25519 key for {id}"))
}

/// A [`ContextAdminGrantBundle`](vta_sdk::context_provision::ContextAdminGrantBundle)
/// that is anchored to its producer and names **this** request's key as the
/// admin, with that key — the only way into [`take_up_context_admin_grant`].
pub struct VerifiedContextAdminGrant {
    /// The grant.
    pub grant: vta_sdk::context_provision::ContextAdminGrantBundle,
    /// The request key, as a credential for the provisional entry.
    request_credential: CredentialBundle,
    /// Where the request seed is kept. The take-up removes it only once it
    /// has succeeded (VTI-CLT-034).
    request_secret: PathBuf,
    /// The bundle id the request seed is stored under. The long-term key a
    /// take-up mints is kept under it too, so a retry resumes with that key
    /// and no other (#3248).
    bundle_id_hex: String,
}

impl VerifiedContextAdminGrant {
    /// Where the long-term key a take-up of this grant minted is kept until
    /// the take-up has succeeded: in the bootstrap secret store, beside the
    /// request seed, under the same bundle id. Never in `--out`, whose
    /// contents this host did not necessarily write.
    fn pending_successor_path(&self) -> PathBuf {
        let dir = self
            .request_secret
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_default();
        dir.join(format!("{}.successor.key", self.bundle_id_hex))
    }

    /// The long-term key an earlier, unfinished take-up of this grant minted,
    /// as a credential for the grant's VTA. `None` when there is none.
    fn pending_successor(&self) -> Result<Option<CredentialBundle>, Box<dyn std::error::Error>> {
        let path = self.pending_successor_path();
        if !path.exists() {
            return Ok(None);
        }
        let seed = zeroize::Zeroizing::new(read_secret(&path).map_err(|e| {
            format!(
                "the long-term key an earlier take-up of this grant minted, kept at {}, cannot \
                 be read: {e}",
                path.display()
            )
        })?);
        Ok(Some(credential_from_seed(&seed, &self.grant)?))
    }

    /// The DID of the long-term key an unfinished take-up of this grant
    /// minted, if there is one: what a retry resumes with.
    pub fn pending_successor_did(&self) -> Result<Option<String>, Box<dyn std::error::Error>> {
        Ok(self.pending_successor()?.map(|c| c.did))
    }

    /// Mint the long-term key and keep it under this grant's bundle id before
    /// anything is committed with it (VTI-CLT-022, VTI-CLT-033). Written to a
    /// temporary name and renamed, so a crash never leaves half a key.
    fn mint_pending_successor(&self) -> Result<CredentialBundle, Box<dyn std::error::Error>> {
        let (seed, _) = vta_sdk::sealed_transfer::generate_ed25519_keypair();
        let path = self.pending_successor_path();
        let tmp = path.with_extension("key.tmp");
        write_secret(&tmp, &seed)?;
        fs::rename(&tmp, &path).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            format!("keep the new long-term key at {}: {e}", path.display())
        })?;
        credential_from_seed(&seed, &self.grant)
    }
}

/// An Ed25519 seed as a credential for the grant's VTA.
fn credential_from_seed(
    seed: &[u8; 32],
    grant: &vta_sdk::context_provision::ContextAdminGrantBundle,
) -> Result<CredentialBundle, Box<dyn std::error::Error>> {
    let seed_multibase =
        zeroize::Zeroizing::new(multibase::encode(multibase::Base::Base58Btc, seed));
    let (credential, _) = CredentialBundle::from_ed25519_seed_multibase(
        &seed_multibase,
        &grant.vta_did,
        grant.vta_url.as_deref(),
    )
    .map_err(|e| format!("decode a stored seed: {e}"))?;
    Ok(credential)
}

/// Written by hand so the request key never reaches a log.
impl std::fmt::Debug for VerifiedContextAdminGrant {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerifiedContextAdminGrant")
            .field("grant", &self.grant)
            .finish_non_exhaustive()
    }
}

/// Check that an opened bundle is a context admin grant, anchored as
/// [`verify_admin_bundle`] requires, for the key stored at `request_secret`.
///
/// The grant names the DID the producer enrolled. That must be the `did:key`
/// of this request's own seed: the grant is taken up by signing in with that
/// key, and a bundle naming any other DID was not made for this request.
pub fn verify_context_admin_grant(
    opened: OpenedArmored,
    expect_digest: Option<&str>,
    expected_vta_did: Option<&str>,
    request_secret: &Path,
) -> Result<VerifiedContextAdminGrant, Box<dyn std::error::Error>> {
    check_anchor(&opened, expect_digest, expected_vta_did)?;
    let bundle_id_hex = opened.bundle_id_hex;
    let SealedPayloadV1::ContextAdminGrant(grant) = opened.payload else {
        return Err("this sealed payload is not a context admin grant".into());
    };
    let grant = *grant;
    if let Some(expected) = expected_vta_did
        && grant.vta_did != expected
    {
        return Err(format!(
            "the grant is for VTA {}, not the expected {expected}; refusing it",
            grant.vta_did
        )
        .into());
    }
    let seed = zeroize::Zeroizing::new(read_secret(request_secret)?);
    let seed_multibase =
        zeroize::Zeroizing::new(multibase::encode(multibase::Base::Base58Btc, *seed));
    let (request_credential, request_did) = CredentialBundle::from_ed25519_seed_multibase(
        &seed_multibase,
        &grant.vta_did,
        grant.vta_url.as_deref(),
    )
    .map_err(|e| format!("decode the request seed: {e}"))?;
    if request_did != grant.admin_did {
        return Err(format!(
            "the grant enrols {}, not this request's key {request_did}: it was not made for \
             this request, so nothing was written",
            grant.admin_did
        )
        .into());
    }
    Ok(VerifiedContextAdminGrant {
        grant,
        request_credential,
        request_secret: request_secret.to_path_buf(),
        bundle_id_hex,
    })
}

/// Take a context admin grant up: sign in as the request key the producer
/// enrolled, and rotate its bootstrap entry (`claimBy`) onto a long-term key
/// minted here with `acl/swap-key` (VTI-CLT-022, VTI-CLT-025 – 030), writing
/// that key's credential to `out`. Returns the long-term DID.
///
/// The same order as `pnm bootstrap connect`'s hand-over:
///
/// 1. **Stage** the long-term key before anything is committed, so it is
///    durable at the commit (VTI-CLT-033). It is kept in the bootstrap secret
///    store beside the request seed, bound to this grant's bundle id — not in
///    `out`. A key an earlier, unfinished take-up of *this* grant staged
///    there is reused: it may be the one a commit whose answer was lost
///    already enrolled. Nothing else is ever adopted: a credential found at
///    `out` was not necessarily minted for this grant, and rotating the grant
///    onto it could re-enrol a revoked key (#3248).
/// 2. **Commit**, signed in as the request key: `acl/swap-key` onto the
///    long-term key, with a link proof it signs. The rotation clears
///    `claimBy` and keeps everything else (VTI-CLT-029) — the context, the
///    label (so a later reprovision finds it), and the absent expiry.
/// 3. **Confirm**, whatever the commit answered: sign in as the long-term key,
///    and as it check that it is an admin of the grant's context and that the
///    request key's provisional entry is gone (VTI-CLT-031).
/// 4. **Persist** the credential to `out`, then remove the staged key and the
///    request seed (VTI-CLT-034).
///
/// `out` must not exist, unless it holds exactly the staged key (an earlier
/// run of this take-up wrote it and was stopped before cleaning up), or
/// `force` is set. `force` only permits replacing the file: the key written is
/// still the staged or a freshly minted one, never the file's. The check is
/// made before anything is sent.
///
/// On any error the request seed and the staged key are kept, so the same
/// command resumes while the provisional entry lives (VTI-CLT-035).
pub async fn take_up_context_admin_grant(
    verified: &VerifiedContextAdminGrant,
    out: &Path,
    force: bool,
) -> Result<String, Box<dyn std::error::Error>> {
    let grant = &verified.grant;
    let base_url = grant.vta_url.as_deref().ok_or_else(|| {
        format!(
            "the grant names no URL for {}, so there is nowhere to sign in and take it up. The \
             VTA's public URL must be configured where the bundle was made; ask its operator to \
             set it and reprovision",
            grant.vta_did
        )
    })?;

    // 0. Never take over a credential file this take-up did not write.
    let pending = verified.pending_successor()?;
    let out_holds_pending = match fs::read(out) {
        Ok(bytes) => {
            let bytes = zeroize::Zeroizing::new(bytes);
            let ours = pending.as_ref().is_some_and(|p| {
                serde_json::from_slice::<CredentialBundle>(&bytes).is_ok_and(|c| {
                    c.did == p.did && c.private_key_multibase == p.private_key_multibase
                })
            });
            if !ours && !force {
                return Err(format!(
                    "{} already exists, and it is not a credential this take-up wrote; refusing \
                     to overwrite it. Its key is never used to take a grant up: a new long-term \
                     key is minted for this grant. Give --out a path that does not exist (and \
                     move the file into place afterwards), or pass --force to replace it. \
                     Nothing was sent to the VTA.",
                    out.display()
                )
                .into());
            }
            ours
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => return Err(format!("read {}: {e}", out.display()).into()),
    };

    // 1. Stage the long-term key.
    let successor = match pending {
        Some(c) => c,
        None => verified.mint_pending_successor()?,
    };

    // 2. Commit, as the request key.
    let request = &verified.request_credential;
    let committed = async {
        let token = vta_sdk::session::challenge_response(
            base_url,
            &request.did,
            &request.private_key_multibase,
            &grant.vta_did,
        )
        .await?;
        let client = vta_sdk::client::VtaClient::authenticated(
            base_url,
            vta_sdk::client::ClientIdentity {
                client_did: request.did.clone(),
                private_key_multibase: request.private_key_multibase.clone(),
                vta_did: grant.vta_did.clone(),
                verification_method: None,
                ml_dsa_65: None,
            },
            token.access_token,
        )
        .await;
        client
            .claim_bootstrap_entry(
                &request.did,
                &successor.did,
                &successor.private_key_multibase,
                &grant.vta_did,
            )
            .await?;
        Ok::<(), Box<dyn std::error::Error>>(())
    }
    .await;

    // 3. Confirm, whatever the commit reported.
    if let Err(confirm) = confirm_take_up(verified, base_url, &successor).await {
        let cause = match committed {
            Err(e) => format!("{e} (and then: {confirm})"),
            Ok(()) => confirm.to_string(),
        };
        return Err(format!(
            "taking up the grant of context '{}' did not complete: {cause}\n\n\
             The request key and the new long-term key ({}) are kept. Run the same command \
             again before {} to resume. If the VTA says the request key has no entry, the grant \
             has lapsed or was revoked: ask the operator to reprovision.",
            grant.context_id,
            successor.did,
            crate::duration::format_local_time(grant.expires_at),
        )
        .into());
    }

    // 4. Persist, then clean up. Taken up, but not yet written: the staged
    // key is the only copy of the admin's key, so nothing is removed.
    let written = if out_holds_pending || force {
        write_credential_file(out, &successor)
    } else {
        write_new_credential_file(out, &successor)
    };
    if let Err(e) = written {
        return Err(format!(
            "the grant of context '{}' was taken up: its admin is now {}. But its credential \
             could not be written: {e}\n\nThe key is kept in pnm's bootstrap secret store. Run \
             the same command again with an --out path that can be written, to write it.",
            grant.context_id, successor.did,
        )
        .into());
    }
    consume_secret(&verified.pending_successor_path());
    consume_secret(&verified.request_secret);
    Ok(successor.did)
}

/// Step 3 of [`take_up_context_admin_grant`]: the take-up is complete only
/// when the long-term key signs in, holds an admin entry acting in the grant's
/// context, and the request key's provisional entry is gone (VTI-CLT-031).
///
/// A fresh key that signs in can only have been enrolled by this grant's
/// rotation (nobody else holds it), and a rotation moves the entry atomically
/// (VTI-CLT-025); the entries are read back all the same, so a success is
/// reported only on what the VTA shows.
async fn confirm_take_up(
    verified: &VerifiedContextAdminGrant,
    base_url: &str,
    successor: &CredentialBundle,
) -> Result<(), Box<dyn std::error::Error>> {
    let grant = &verified.grant;
    let token = vta_sdk::session::challenge_response(
        base_url,
        &successor.did,
        &successor.private_key_multibase,
        &grant.vta_did,
    )
    .await?;
    let client = vta_sdk::client::VtaClient::authenticated(
        base_url,
        vta_sdk::client::ClientIdentity {
            client_did: successor.did.clone(),
            private_key_multibase: successor.private_key_multibase.clone(),
            vta_did: grant.vta_did.clone(),
            verification_method: None,
            ml_dsa_65: None,
        },
        token.access_token,
    )
    .await;
    let own = client.get_acl(&successor.did).await?;
    if own.role != "admin" || !own.allowed_contexts.iter().any(|c| c == &grant.context_id) {
        return Err(format!(
            "{} signs in, but its entry is role '{}' acting in {:?}, not an admin of context '{}'",
            successor.did, own.role, own.allowed_contexts, grant.context_id
        )
        .into());
    }
    // Rotated, not merely signed in: the rotation clears the claim deadline
    // (VTI-CLT-029), and an entry still carrying one lapses at it.
    match own.claim_by() {
        Ok(None) => {}
        Ok(Some(_)) => {
            return Err(format!(
                "{}'s entry still carries a claim deadline: it was not rotated",
                successor.did
            )
            .into());
        }
        Err(e) => return Err(format!("{}'s entry: {e}", successor.did).into()),
    }
    match client.get_acl(&verified.request_credential.did).await {
        Err(vta_sdk::error::VtaError::NotFound(_)) => Ok(()),
        Ok(_) => Err(format!(
            "the request key's provisional entry ({}) is still there",
            verified.request_credential.did
        )
        .into()),
        Err(e) => Err(format!(
            "could not check that the request key's provisional entry is gone: {e}"
        )
        .into()),
    }
}

/// Serialize a [`CredentialBundle`] to `path`, owner-readable only.
///
/// Field names come from the type's serde renames (`privateKeyMultibase`,
/// `vtaDid`, `vtaUrl`), so the output is exactly the shape file-based
/// consumers expect — e.g. the trust registry's `TR_VTA_CREDENTIAL`.
pub fn write_credential_file(
    path: &Path,
    bundle: &CredentialBundle,
) -> Result<(), Box<dyn std::error::Error>> {
    write_credential(path, bundle, false)
}

/// [`write_credential_file`], refusing a path that already exists — checked
/// by the create itself, so a file appearing in the meantime is not
/// overwritten.
pub fn write_new_credential_file(
    path: &Path,
    bundle: &CredentialBundle,
) -> Result<(), Box<dyn std::error::Error>> {
    write_credential(path, bundle, true)
}

fn write_credential(
    path: &Path,
    bundle: &CredentialBundle,
    create_new: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let json = zeroize::Zeroizing::new(serde_json::to_vec_pretty(bundle)?);

    let mut opts = fs::OpenOptions::new();
    if create_new {
        opts.create_new(true).write(true);
    } else {
        opts.create(true).write(true).truncate(true);
    }
    // Open at 0600 so the private key is never briefly world-readable
    // between create and chmod.
    #[cfg(unix)]
    opts.mode(0o600);
    let mut file = opts
        .open(path)
        .map_err(|e| format!("write {}: {e}", path.display()))?;
    file.write_all(&json)?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    drop(file);

    if let Err(e) = crate::secure_file::restrict_file_to_owner(path) {
        eprintln!(
            "warning: could not restrict {} to owner ({e}) — the private key may be \
             readable by other local users",
            path.display()
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sealed_producer::{SealedRecipient, seal_for_recipient};

    #[test]
    fn secrets_dir_creates_when_missing() {
        let tmp = std::env::temp_dir().join(format!("vta-test-{}", rand::random::<u32>()));
        let dir = secrets_dir(&tmp).unwrap();
        assert!(dir.exists());
        assert!(dir.ends_with("bootstrap-secrets"));
        // Clean up — test only uses the dir once.
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn create_request_persists_secret() {
        let tmp = std::env::temp_dir().join(format!("vta-test-{}", rand::random::<u32>()));
        let req = create_bootstrap_request(&tmp, Some("unit-test".into())).unwrap();
        assert!(req.secret_path.exists());
        let bytes = fs::read(&req.secret_path).unwrap();
        assert_eq!(bytes.len(), 32);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn request_seal_open_round_trip() {
        let tmp = std::env::temp_dir().join(format!("vta-test-{}", rand::random::<u32>()));

        // Consumer: create request + persist secret.
        let created = create_bootstrap_request(&tmp, None).unwrap();

        // Producer: seal to the request's pubkey.
        let recipient =
            SealedRecipient::from_json_str(&serde_json::to_string(&created.request).unwrap())
                .unwrap();
        let payload = SealedPayloadV1::AdminCredential(Box::new(
            vta_sdk::credentials::CredentialBundle::new(
                "did:key:z6Mk123",
                "z1234567890",
                "did:key:z6MkVTA",
            ),
        ));
        let sealed = seal_for_recipient(&recipient, &payload).await.unwrap();

        // Write armored to file.
        let bundle_path = tmp.join("bundle.armor");
        fs::write(&bundle_path, sealed.armored.as_bytes()).unwrap();

        // Consumer: open.
        let opened = open_armored_bundle(&bundle_path, &tmp, Some(&sealed.digest), false).unwrap();
        assert_eq!(opened.bundle_id, created.request.decode_nonce().unwrap());

        let cred = extract_admin_credential(opened.payload).unwrap();
        assert_eq!(cred.did, "did:key:z6Mk123");

        // Secret file is removed after successful open.
        assert!(!created.secret_path.exists());

        let _ = fs::remove_dir_all(&tmp);
    }

    /// The default (v2, X-Wing) request round-trips a realistically sized
    /// payload through the producer `vta context reprovision` and
    /// `pnm contexts reprovision` share (`emit_context_provision_bundle`,
    /// writing the armor to a file) and the opener `pnm bootstrap open` uses.
    ///
    /// The other round trips seal a one-line credential, which stays under
    /// ciborium's 4 KiB reader scratch buffer; a real context bundle (a DID
    /// document, its log entry, its secrets) does not, and every such v2
    /// bundle failed to open with `invalid type: bytes, expected bytes`.
    #[tokio::test]
    async fn a_full_context_provision_bundle_opens_under_v2() {
        use vta_sdk::context_provision::{ContextProvisionBundle, ProvisionedDid};
        use vta_sdk::did_secrets::SecretEntry;

        let tmp = std::env::temp_dir().join(format!("vta-test-{}", rand::random::<u32>()));
        let created = create_bootstrap_request(&tmp, None).unwrap();
        assert_eq!(
            created.request.recipient().unwrap().version(),
            vta_sdk::sealed_transfer::VERSION_V2,
            "`bootstrap request` asks for v2 by default"
        );
        let recipient =
            SealedRecipient::from_json_str(&serde_json::to_string(&created.request).unwrap())
                .unwrap();

        let did = "did:webvh:QmExample:example.com:app";
        let services: Vec<serde_json::Value> = (0..40)
            .map(|i| {
                serde_json::json!({
                    "id": format!("{did}#service-{i}"),
                    "type": "DIDCommMessaging",
                    "serviceEndpoint": {"uri": format!("https://mediator-{i}.example.com/v1")},
                })
            })
            .collect();
        let bundle = ContextProvisionBundle {
            context_id: "app".into(),
            context_name: "Application".into(),
            vta_url: Some("https://vta.example.com".into()),
            vta_did: Some("did:key:z6MkVTA".into()),
            credential: vta_sdk::credentials::CredentialBundle::new(
                "did:key:z6Mk123",
                "z1234567890",
                "did:key:z6MkVTA",
            ),
            admin_did: "did:key:z6Mk123".into(),
            did: Some(ProvisionedDid {
                id: did.into(),
                did_document: Some(serde_json::json!({"id": did, "service": services})),
                log_entry: Some("x".repeat(6000)),
                secrets: (0..4)
                    .map(|i| SecretEntry {
                        key_id: format!("{did}#key-{i}"),
                        key_type: vta_sdk::keys::KeyType::Ed25519,
                        private_key_multibase: "z3u2en7t5LR2WtQH5PfsRmmHBpPhRuyA8N1NzW3cP8dB"
                            .into(),
                    })
                    .collect(),
            }),
        };

        let bundle_path = tmp.join("bundle.armor");
        crate::sealed_producer::emit_context_provision_bundle(
            bundle,
            &recipient,
            Some(&bundle_path),
        )
        .await
        .unwrap();
        let armored = fs::read_to_string(&bundle_path).unwrap();
        assert!(armored.contains("Version: 2"));
        let digest = bundle_digest(&armor::decode(&armored).unwrap()[0]);

        let opened = open_armored_bundle(&bundle_path, &tmp, Some(&digest), false).unwrap();
        assert!(opened.kem_key.is_some(), "opened as a v2 bundle");
        match opened.payload {
            SealedPayloadV1::ContextProvision(b) => {
                let d = b.did.unwrap();
                assert_eq!(d.id, did);
                assert_eq!(d.secrets.len(), 4);
                assert_eq!(d.log_entry.unwrap().len(), 6000);
            }
            other => panic!("wrong payload variant: {other:?}"),
        }
        let _ = fs::remove_dir_all(&tmp);
    }

    /// VTI-53: inspecting a bundle must not destroy the only key that opens
    /// it. Opening with the seed kept leaves it in place, the bundle opens a
    /// second time, and only `consume_request_secret` removes the seed.
    #[tokio::test]
    async fn vti_53_inspecting_a_bundle_keeps_its_seed() {
        let tmp = std::env::temp_dir().join(format!("vta-test-{}", rand::random::<u32>()));
        let created = create_bootstrap_request(&tmp, None).unwrap();
        let recipient =
            SealedRecipient::from_json_str(&serde_json::to_string(&created.request).unwrap())
                .unwrap();
        let payload = SealedPayloadV1::AdminCredential(Box::new(
            vta_sdk::credentials::CredentialBundle::new(
                "did:key:z6Mk123",
                "z1234567890",
                "did:key:z6MkVTA",
            ),
        ));
        let sealed = seal_for_recipient(&recipient, &payload).await.unwrap();
        let bundle_path = tmp.join("bundle.armor");
        fs::write(&bundle_path, sealed.armored.as_bytes()).unwrap();

        for _ in 0..2 {
            let (_, secret) =
                open_armored_bundle_keeping_secret(&bundle_path, &tmp, Some(&sealed.digest), false)
                    .unwrap();
            assert_eq!(secret, created.secret_path);
            assert!(secret.exists(), "inspection must keep the seed");
        }

        consume_request_secret(&created.secret_path);
        assert!(!created.secret_path.exists());
        assert!(
            open_armored_bundle_keeping_secret(&bundle_path, &tmp, Some(&sealed.digest), false)
                .is_err(),
            "a consumed seed opens nothing"
        );

        let _ = fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn create_provision_request_persists_seed_and_signs() {
        use vta_sdk::provision_integration::{BootstrapAsk, ProvisionRequestBuilder};

        let tmp = std::env::temp_dir().join(format!("vta-test-{}", rand::random::<u32>()));

        let builder = ProvisionRequestBuilder::new("didcomm-mediator")
            .var("URL", "https://mediator.example.com")
            .context_hint("mediator-prod")
            .admin_template("vta-admin")
            .label("cli-common-test");

        let created = create_provision_request(&tmp, builder).await.unwrap();

        // Seed persisted under bootstrap-secrets/<bundle_id>.v2.key, 32
        // bytes: the request carries `kemKey` (provision/integration/0.4),
        // so the opener must insist on a v2 bundle.
        assert!(created.request.kem_key.is_some(), "v2 by default");
        assert!(created.secret_path.exists(), "secret must be persisted");
        let name = created.secret_path.file_name().unwrap().to_str().unwrap();
        assert_eq!(name, format!("{}.v2.key", created.bundle_id_hex));
        let bytes = fs::read(&created.secret_path).unwrap();
        assert_eq!(bytes.len(), 32);

        // Bundle id matches the VP nonce (what the producer will use as
        // the sealed-bundle id).
        let verified = created.request.clone().verify().expect("verify VP");
        assert_eq!(
            hex_lower(&verified.decode_nonce().unwrap()),
            created.bundle_id_hex
        );

        // Ask shape preserved through the SDK builder.
        match verified.ask() {
            BootstrapAsk::TemplateBootstrap(ask) => {
                assert_eq!(ask.template.name, "didcomm-mediator");
                assert_eq!(
                    ask.template.vars.get("URL").and_then(|v| v.as_str()),
                    Some("https://mediator.example.com")
                );
                assert_eq!(ask.context_hint.as_deref(), Some("mediator-prod"));
                assert_eq!(
                    ask.admin_template.as_ref().map(|t| t.name.as_str()),
                    Some("vta-admin")
                );
            }
            other => panic!("expected TemplateBootstrap, got {other:?}"),
        }

        // client_did returned matches the VP holder.
        assert_eq!(created.client_did, verified.holder());

        let _ = fs::remove_dir_all(&tmp);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn create_provision_request_seed_file_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        use vta_sdk::provision_integration::ProvisionRequestBuilder;

        let tmp = std::env::temp_dir().join(format!("vta-test-{}", rand::random::<u32>()));
        let builder =
            ProvisionRequestBuilder::new("didcomm-mediator").var("URL", "https://m.example.com");
        let created = create_provision_request(&tmp, builder).await.unwrap();

        let mode = fs::metadata(&created.secret_path)
            .unwrap()
            .permissions()
            .mode();
        // mode & 0o777 isolates the permission bits; must be 0o600.
        assert_eq!(
            mode & 0o777,
            0o600,
            "seed file must be 0600, got {:o}",
            mode & 0o777
        );

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn zero_overwrite_removes_file_and_scrubs_bytes() {
        // Write some non-zero contents, stat the backing storage, run
        // the scrub-then-unlink, confirm the file is gone. We can't
        // reliably probe unlinked blocks from user-space, so the test
        // checks the observable invariant: file is removed. The
        // "bytes zeroed first" property is what item 21 actually
        // wants — proven structurally by the helper's source.
        let tmp = std::env::temp_dir().join(format!("vta-test-zero-{}", rand::random::<u32>()));
        fs::create_dir_all(&tmp).unwrap();
        let f = tmp.join("secret.bin");
        let original: Vec<u8> = (0u8..32).collect();
        fs::write(&f, &original).unwrap();
        assert!(f.exists());

        zero_overwrite_and_remove(&f).expect("remove succeeds");
        assert!(!f.exists(), "file must be removed");
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn zero_overwrite_errors_on_missing_file() {
        let tmp = std::env::temp_dir().join(format!("vta-test-zero-{}", rand::random::<u32>()));
        let missing = tmp.join("does-not-exist");
        let err = zero_overwrite_and_remove(&missing).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::NotFound);
    }

    #[test]
    fn zero_overwrite_handles_empty_file() {
        // A zero-byte file triggers the `len > 0` short-circuit — no
        // write pass, but the unlink must still succeed.
        let tmp = std::env::temp_dir().join(format!("vta-test-zero-{}", rand::random::<u32>()));
        fs::create_dir_all(&tmp).unwrap();
        let f = tmp.join("empty.bin");
        fs::write(&f, b"").unwrap();
        zero_overwrite_and_remove(&f).expect("remove succeeds");
        assert!(!f.exists());
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn open_rejects_missing_digest_without_opt_out() {
        let tmp = std::env::temp_dir().join(format!("vta-test-{}", rand::random::<u32>()));
        fs::create_dir_all(&tmp).unwrap();
        let bundle_path = tmp.join("bundle.armor");
        fs::write(&bundle_path, b"armor placeholder").unwrap();
        let err = open_armored_bundle(&bundle_path, &tmp, None, false).unwrap_err();
        assert!(err.to_string().contains("expect-digest"));
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn extract_rejects_did_secrets() {
        let payload =
            SealedPayloadV1::DidSecrets(Box::new(vta_sdk::did_secrets::DidSecretsBundle {
                did: "did:key:z6Mk".into(),
                secrets: vec![],
            }));
        let err = extract_admin_credential(payload).unwrap_err();
        assert!(err.to_string().contains("DidSecrets"));
    }

    #[test]
    fn extract_accepts_context_provision() {
        let payload = SealedPayloadV1::ContextProvision(Box::new(
            vta_sdk::context_provision::ContextProvisionBundle {
                context_id: "app".into(),
                context_name: "App".into(),
                vta_url: None,
                vta_did: None,
                credential: vta_sdk::credentials::CredentialBundle::new(
                    "did:key:z6Mk123",
                    "z1234567890",
                    "did:key:z6MkVTA",
                ),
                admin_did: "did:key:z6Mk123".into(),
                did: None,
            },
        ));
        let cred = extract_admin_credential(payload).unwrap();
        assert_eq!(cred.did, "did:key:z6Mk123");
    }

    // ── open_admin_credential ──────────────────────────────────────

    use vta_sdk::sealed_transfer::{
        AttestationQuoteAssertion, DidSignedAssertion, ProducerAssertion,
    };

    const VTA_DID: &str = "did:key:z6MkVTA";

    fn tmp_dir() -> PathBuf {
        std::env::temp_dir().join(format!("vta-test-{}", rand::random::<u32>()))
    }

    fn admin_payload(vta_did: &str) -> SealedPayloadV1 {
        SealedPayloadV1::AdminCredential(Box::new(vta_sdk::credentials::CredentialBundle::new(
            "did:key:z6Mk123",
            "z1234567890",
            vta_did,
        )))
    }

    /// Seal `payload` to `created`'s request under the given producer
    /// assertion and write the armor into `dir`. Returns the path and digest.
    async fn seal_to_request(
        dir: &Path,
        created: &CreatedRequest,
        producer: ProducerAssertion,
        payload: &SealedPayloadV1,
    ) -> (PathBuf, String) {
        let recipient = created.request.recipient().unwrap();
        let bundle_id = created.request.decode_nonce().unwrap();
        let store = vta_sdk::sealed_transfer::InMemoryNonceStore::new();
        let bundle = vta_sdk::sealed_transfer::seal_payload_to(
            &recipient, bundle_id, producer, payload, &store,
        )
        .await
        .unwrap();
        let path = dir.join("bundle.armor");
        fs::write(&path, armor::encode(&bundle)).unwrap();
        (path, bundle_digest(&bundle))
    }

    /// A correctly signed `DidSigned` assertion over `created`'s key and
    /// nonce, made with a freshly generated key. It names `producer_did`,
    /// which defaults to that key's own did:key. Returns the assertion and
    /// the key's did:key.
    fn did_signed(
        created: &CreatedRequest,
        producer_did: Option<&str>,
    ) -> (ProducerAssertion, String) {
        use base64::Engine;
        use ed25519_dalek::Signer;

        let (seed, public) = generate_ed25519_keypair();
        let key_did = affinidi_crypto::did_key::ed25519_pub_to_did_key(&public);
        let did = producer_did.unwrap_or(&key_did).to_string();

        let client_x = created.request.decode_client_x25519_pub().unwrap();
        let nonce = created.request.decode_nonce().unwrap();
        let msg = match created.request.recipient().unwrap() {
            vta_sdk::sealed_transfer::Recipient::XWing(kem) => {
                vta_sdk::sealed_transfer::verify::did_signed_message_v2(&client_x, &kem, &nonce)
            }
            _ => vta_sdk::sealed_transfer::verify::did_signed_message(&client_x, &nonce),
        };
        let sig = ed25519_dalek::SigningKey::from_bytes(&seed).sign(&msg);

        let assertion = ProducerAssertion {
            producer_did: did.clone(),
            proof: AssertionProof::DidSigned(DidSignedAssertion {
                did: did.clone(),
                signature_b64: base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .encode(sig.to_bytes()),
                verification_method: format!("{did}#key-0"),
            }),
        };
        (assertion, key_did)
    }

    #[tokio::test]
    async fn admin_credential_signed_by_an_unexpected_did_key_is_rejected() {
        let tmp = tmp_dir();
        let created = create_bootstrap_request(&tmp, None).unwrap();
        // Anyone who has seen the request can mint a did:key, sign a valid
        // assertion with it, and point the credential at a VTA of their own.
        let (assertion, attacker_did) = did_signed(&created, None);
        let (path, digest) =
            seal_to_request(&tmp, &created, assertion, &admin_payload(&attacker_did)).await;

        let err = open_admin_credential(&path, &tmp, None, Some("did:webvh:victim")).unwrap_err();
        assert!(err.to_string().contains("not by the expected VTA"), "{err}");
        // Still refused alongside a digest (which would come from the same
        // sender), and when there is no expected VTA DID at all.
        assert!(
            open_admin_credential(&path, &tmp, Some(&digest), Some("did:webvh:victim")).is_err()
        );
        assert!(open_admin_credential(&path, &tmp, None, None).is_err());

        // A rejected bundle does not use up the pending request.
        assert!(created.secret_path.exists());
        let _ = fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn admin_credential_signed_by_the_expected_vta_is_accepted() {
        let tmp = tmp_dir();
        let created = create_bootstrap_request(&tmp, None).unwrap();
        let (assertion, vta_did) = did_signed(&created, None);
        let (path, _) = seal_to_request(&tmp, &created, assertion, &admin_payload(&vta_did)).await;

        let cred = open_admin_credential(&path, &tmp, None, Some(&vta_did)).unwrap();
        assert_eq!(cred.vta_did, vta_did);
        assert!(
            !created.secret_path.exists(),
            "an accepted bundle consumes the request secret"
        );
        let _ = fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn did_signed_by_another_key_in_the_vta_name_is_rejected() {
        let tmp = tmp_dir();
        let created = create_bootstrap_request(&tmp, None).unwrap();
        // Names the expected VTA as the producer, but signs with another key.
        let (_, vta_did) = did_signed(&created, None);
        let (forged, _) = did_signed(&created, Some(&vta_did));
        let (path, _) = seal_to_request(&tmp, &created, forged, &admin_payload(&vta_did)).await;

        assert!(open_admin_credential(&path, &tmp, None, Some(&vta_did)).is_err());
        let _ = fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn pinned_only_admin_credential_needs_the_digest() {
        let tmp = tmp_dir();
        let created = create_bootstrap_request(&tmp, None).unwrap();
        let recipient =
            SealedRecipient::from_json_str(&serde_json::to_string(&created.request).unwrap())
                .unwrap();
        let sealed = seal_for_recipient(&recipient, &admin_payload(VTA_DID))
            .await
            .unwrap();
        let path = tmp.join("bundle.armor");
        fs::write(&path, sealed.armored.as_bytes()).unwrap();

        assert!(open_admin_credential(&path, &tmp, None, Some(VTA_DID)).is_err());
        assert!(created.secret_path.exists());

        // The digest as an operator might type it: upper-case, with whitespace.
        let typed =
            normalize_expected_digest(&format!(" {}\n", sealed.digest.to_uppercase())).unwrap();
        let cred = open_admin_credential(&path, &tmp, Some(&typed), Some(VTA_DID)).unwrap();
        assert_eq!(cred.vta_did, VTA_DID);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn admin_credential_for_a_different_vta_is_rejected() {
        let tmp = tmp_dir();
        let created = create_bootstrap_request(&tmp, None).unwrap();
        let recipient =
            SealedRecipient::from_json_str(&serde_json::to_string(&created.request).unwrap())
                .unwrap();
        let sealed = seal_for_recipient(&recipient, &admin_payload("did:key:z6MkOtherVTA"))
            .await
            .unwrap();
        let path = tmp.join("bundle.armor");
        fs::write(&path, sealed.armored.as_bytes()).unwrap();

        let err =
            open_admin_credential(&path, &tmp, Some(&sealed.digest), Some(VTA_DID)).unwrap_err();
        assert!(err.to_string().contains("did:key:z6MkOtherVTA"), "{err}");
        let _ = fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn attested_admin_credential_is_rejected() {
        let tmp = tmp_dir();
        let created = create_bootstrap_request(&tmp, None).unwrap();
        let producer = ProducerAssertion {
            producer_did: "did:key:z6MkTee".into(),
            proof: AssertionProof::Attested(AttestationQuoteAssertion {
                format: "aws-nitro-v1".into(),
                quote_b64: "AAAA".into(),
            }),
        };
        let (path, digest) =
            seal_to_request(&tmp, &created, producer, &admin_payload(VTA_DID)).await;

        let err = open_admin_credential(&path, &tmp, Some(&digest), Some(VTA_DID)).unwrap_err();
        assert!(err.to_string().contains("attestation"), "{err}");
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn expected_digest_must_be_64_hex_characters() {
        assert!(normalize_expected_digest("").is_err());
        assert!(normalize_expected_digest("   ").is_err());
        assert!(normalize_expected_digest(&"a".repeat(63)).is_err());
        assert!(normalize_expected_digest(&"a".repeat(65)).is_err());
        assert!(normalize_expected_digest(&"g".repeat(64)).is_err());
        assert_eq!(
            normalize_expected_digest(&"AB".repeat(32)).unwrap(),
            "ab".repeat(32)
        );
    }

    /// A host that asked for version 2 refuses a v1 bundle for the request —
    /// what a producer given only the did:key and nonce would seal — and says
    /// how to get a v2 one. The seed survives, so a resealed bundle opens.
    #[tokio::test]
    async fn a_v1_bundle_for_a_v2_request_is_refused() {
        let tmp = tmp_dir();
        let created = create_bootstrap_request(&tmp, None).unwrap();
        let nonce_hex = hex_lower(&created.request.decode_nonce().unwrap());
        let downgraded =
            SealedRecipient::from_inline(&created.request.client_did, &nonce_hex).unwrap();
        let sealed = seal_for_recipient(&downgraded, &admin_payload("did:key:z6MkVTA"))
            .await
            .unwrap();
        let path = tmp.join("bundle.armor");
        fs::write(&path, sealed.armored.as_bytes()).unwrap();
        let err = open_armored_bundle(&path, &tmp, Some(&sealed.digest), false)
            .unwrap_err()
            .to_string();
        assert!(err.contains("version 2"), "{err}");
        assert!(err.contains("--recipient <file>"), "{err}");
        assert!(created.secret_path.exists());
        let _ = fs::remove_dir_all(&tmp);
    }

    /// A classical (version 1) request still round-trips, for producers that
    /// take only a did:key and a nonce.
    #[tokio::test]
    async fn a_classical_request_round_trips_as_v1() {
        let tmp = tmp_dir();
        let created = create_bootstrap_request_classical(&tmp, None).unwrap();
        assert_eq!(created.request.version, vta_sdk::sealed_transfer::VERSION);
        assert!(created.secret_path.to_string_lossy().ends_with(".key"));
        let recipient =
            SealedRecipient::from_json_str(&serde_json::to_string(&created.request).unwrap())
                .unwrap();
        let sealed = seal_for_recipient(&recipient, &admin_payload("did:key:z6MkVTA"))
            .await
            .unwrap();
        let path = tmp.join("bundle.armor");
        fs::write(&path, sealed.armored.as_bytes()).unwrap();
        let opened = open_armored_bundle(&path, &tmp, Some(&sealed.digest), false).unwrap();
        assert!(opened.kem_key.is_none());
        let _ = fs::remove_dir_all(&tmp);
    }

    /// A verified grant for a request seed kept under `dir`, to be taken up at
    /// `vta_url`. Built directly: these tests are about the take-up's local
    /// checks, not the bundle.
    fn grant_for(dir: &Path, vta_url: &str) -> VerifiedContextAdminGrant {
        let secrets = secrets_dir(dir).unwrap();
        let bundle_id_hex = "00112233445566778899aabbccddeeff".to_string();
        let request_secret = secrets.join(format!("{bundle_id_hex}.v2.key"));
        let (seed, _) = vta_sdk::sealed_transfer::generate_ed25519_keypair();
        write_secret(&request_secret, &seed).unwrap();
        let mut grant = vta_sdk::context_provision::ContextAdminGrantBundle::new(
            "app",
            "App",
            "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
            "unused",
            u64::MAX,
        );
        grant.vta_url = Some(vta_url.to_string());
        let request_credential = credential_from_seed(&seed, &grant).unwrap();
        grant.admin_did = request_credential.did.clone();
        VerifiedContextAdminGrant {
            grant,
            request_credential,
            request_secret,
            bundle_id_hex,
        }
    }

    /// A URL nothing listens on.
    fn dead_url() -> String {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        format!("http://127.0.0.1:{port}")
    }

    /// #3248: the staged key is bound to the bundle id and kept beside the
    /// request seed, owner-only, and survives a failed take-up.
    #[tokio::test]
    async fn the_staged_key_is_bound_to_the_bundle_and_kept_on_failure() {
        let tmp = tmp_dir();
        let verified = grant_for(&tmp, &dead_url());
        let out = tmp.join("credential.json");
        assert!(verified.pending_successor_did().unwrap().is_none());

        take_up_context_admin_grant(&verified, &out, false)
            .await
            .expect_err("nothing listens");
        let path = verified.pending_successor_path();
        assert_eq!(
            path.file_name().unwrap().to_str().unwrap(),
            "00112233445566778899aabbccddeeff.successor.key"
        );
        assert_eq!(path.parent(), verified.request_secret.parent());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let first = verified.pending_successor_did().unwrap().expect("staged");
        assert!(verified.request_secret.exists(), "the request seed is kept");
        assert!(!out.exists(), "--out is not written before the take-up");

        // A second failed attempt reuses it rather than minting another.
        take_up_context_admin_grant(&verified, &out, false)
            .await
            .expect_err("nothing listens");
        assert_eq!(verified.pending_successor_did().unwrap(), Some(first));
        let _ = fs::remove_dir_all(&tmp);
    }

    /// #3248: an `--out` holding exactly the staged key — written by this
    /// take-up, which was stopped before cleaning up — is not a foreign file:
    /// the take-up goes on (here to the network, which is absent). Any other
    /// content at `--out` is refused before anything is sent or minted.
    #[tokio::test]
    async fn only_the_staged_key_at_out_is_taken_as_this_take_ups_own() {
        let tmp = tmp_dir();
        let verified = grant_for(&tmp, &dead_url());
        let out = tmp.join("credential.json");

        // Foreign content: refused, nothing minted.
        let (foreign, _) = crate::local_keygen::generate_admin_did_key(
            verified.grant.vta_did.clone(),
            verified.grant.vta_url.clone(),
        );
        write_credential_file(&out, &foreign).unwrap();
        let err = take_up_context_admin_grant(&verified, &out, false)
            .await
            .expect_err("a foreign file is refused");
        assert!(err.to_string().contains("already exists"), "{err}");
        assert!(err.to_string().contains("Nothing was sent"), "{err}");
        assert!(verified.pending_successor_did().unwrap().is_none());

        // Stage a key (a failed attempt to a fresh path), then put exactly
        // that key at `--out`: the guard lets it through.
        let other = tmp.join("other.json");
        take_up_context_admin_grant(&verified, &other, false)
            .await
            .expect_err("nothing listens");
        let staged = verified.pending_successor().unwrap().expect("staged");
        write_credential_file(&out, &staged).unwrap();
        let err = take_up_context_admin_grant(&verified, &out, false)
            .await
            .expect_err("nothing listens");
        assert!(
            err.to_string().contains("did not complete"),
            "past the guard: {err}"
        );

        // The same DID with another private key is not the staged key.
        let mut forged = staged.clone();
        forged.private_key_multibase = foreign.private_key_multibase.clone();
        write_credential_file(&out, &forged).unwrap();
        let err = take_up_context_admin_grant(&verified, &out, false)
            .await
            .expect_err("refused");
        assert!(err.to_string().contains("already exists"), "{err}");
        let _ = fs::remove_dir_all(&tmp);
    }
}
