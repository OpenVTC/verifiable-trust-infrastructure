# Changelog

Notable changes to the published crates. Generated from conventional commits by
[git-cliff](https://git-cliff.org) when a release is cut — do not edit by hand.
## [0.22.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-passkey-v0.22.0...vti-passkey-v0.22.1) — 2027-01-02


## [0.22.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-passkey-v0.21.0...vti-passkey-v0.22.0) — 2027-01-02


## [0.21.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-passkey-v0.20.0...vti-passkey-v0.21.0) — 2026-12-31


## [0.20.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-passkey-v0.19.0...vti-passkey-v0.20.0) — 2026-12-30


## [0.19.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-passkey-v0.17.0...vti-passkey-v0.19.0) — 2026-12-27

### Changed

- No functional change. Moves to the new versions of the workspace crates it depends on.

## [0.17.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-passkey-v0.16.0...vti-passkey-v0.17.0) — 2026-12-27


## [0.16.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-passkey-v0.15.0...vti-passkey-v0.16.0) — 2026-12-26


## [0.15.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-passkey-v0.14.0...vti-passkey-v0.15.0) — 2026-12-23


## [0.14.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-passkey-v0.13.0...vti-passkey-v0.14.0) — 2026-12-20


## [0.13.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-passkey-v0.11.0...vti-passkey-v0.13.0) — 2026-12-18


## [0.11.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-passkey-v0.10.0...vti-passkey-v0.11.0) — 2026-12-17


## [0.10.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-passkey-v0.8.0...vti-passkey-v0.10.0) — 2026-12-16


## [0.8.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-passkey-v0.7.0...vti-passkey-v0.8.0) — 2026-12-15


## [0.7.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-passkey-v0.6.0...vti-passkey-v0.7.0) — 2026-12-14


## [0.6.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-passkey-v0.5.0...vti-passkey-v0.6.0) — 2026-12-13


## [0.5.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-passkey-v0.4.0...vti-passkey-v0.5.0) — 2026-12-12


## [0.4.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-passkey-v0.3.0...vti-passkey-v0.4.0) — 2026-12-08


### Added

- **webauthn**: MDS off by default, blob_file mode, signing-chain CRL checks ([#3118](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3118))

* feat(webauthn)!: FIDO MDS blob_file mode, CRL checks of the BLOB signing chain, enclave default off

  FIDO metadata can now be used on hosts without egress, the BLOB's signing
  chain is checked for revocation as MDS3 requires, and an enclave VTA no
  longer tries to fetch by default.

  MDS default and offline mode (vti-passkey, vta-service):

  - `[webauthn.attestation.mds] enabled` is now optional. Unset, it is on,
    except in an enclave VTA build (vta-service's `tee` feature, which
    vta-enclave turns on), where it is off. An explicit setting always wins.
    `AttestationTrustConfig::build_store_with_mds_default` takes the host's
    default; `build_store` keeps it on. Breaking: `MdsConfig::enabled` is an
    `Option<bool>` (`MdsConfig::enabled_or` reads it).
  - `mds.blob_file`: read the BLOB from a file instead of fetching it. It is
    verified exactly as a fetched BLOB (signature, root, signer name,
    nextUpdate, serial floor), read up to `max_bytes`, and re-read every
    `refresh_hours`. It is exclusive with fetching: `url` must stay at its
    default, nothing is fetched (BLOB or CRLs), and the store's BLOB cache is
    neither read nor written. A file that is missing, unreadable, too large
    or does not verify is logged and recorded in the metadata status, and
    attestation is recorded unverified (metadataUnavailable); it never fails
    startup or a registration.
  - `mds.crl_files` (with `blob_file` only): the chain's CRLs, DER or PEM,
    re-read and verified like fetched ones. Without them, revocation is not
    checked in file mode: a warning naming the chain's CRL URLs is logged once
    and the BLOB is used.
  - One INFO line at startup says whether metadata is on and its source (URL
    or file); each BLOB loaded with a new serial logs its serial and
    nextUpdate.

  CRL checking of the MDS signing chain (vti-webauthn `rp::crl`, vti-passkey):

  - Each certificate below the root (the signer and every intermediate) must
    be covered by a CRL from its issuer: issuer name matched, `cRLSign`, the
    signature verified with aws-lc-rs under the issuer's key (the certificate
    algorithm allowlist), thisUpdate/nextUpdate current, no critical
    extension but a covering issuing distribution point (delta, indirect and
    reason-partitioned CRLs are not used). Parsing is x509-parser, capped at
    4 MiB.
  - CRLs are fetched from the certificates' http distribution points through
    the hardened foreign-fetch client (public hosts only, guarded DNS,
    redirects re-checked, 30 s timeout, size cap, the refresh backoff) and
    kept in memory until their nextUpdate. The cached BLOB is checked at
    startup too.
  - A revoked certificate refuses the BLOB and drops the BLOB held. A status
    that cannot be determined refuses the BLOB and keeps the one held until
    its nextUpdate. Neither blocks startup or registration.
  - New store hooks: `AttestationTrustStore::mds_signing_chain` and
    `discard_blob`.

  Root expiry guard: `vti-webauthn/tests/mds_root_expiry.rs` fails once the
  embedded GlobalSign Root CA - R3 (notAfter 2029-03-18) is within 365 days of
  expiry, saying what to replace.

  The `fuzz_webauthn_rp` target gains mode 7 (CRL files, CRL verification and
  the revocation walk) with a GlobalSign R3 CRL seed. No new dependencies; the
  vti-passkey tests use rcgen, aws-lc-rs and base64, already in the workspace.

- **webauthn**: Require passkey attestation per role ([#3105](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3105))

* feat(webauthn): require passkey attestation per role

  Operators can now require attested authenticators for specific passkey
  roles. The VTC reads [webauthn.attestation.require] (admin, step_up,
  member); the VTA reads [webauthn.require] (one key per ACL role). Levels
  are any (default), attested, configured and certified, with a
  configurable certification floor (L1 by default). Unknown levels fail
  config load, and so does conveyance "none" beside a requirement; a role
  with a requirement asks for direct conveyance automatically.

  Enforcement fails closed: registration, console sign-in, step-up
  (bound and passkey redeem), the install claim and member portal sign-in
  refuse a credential that does not meet its role's requirement, with one
  generic error naming only the requirement. Sign-in re-checks the stored
  record's AAGUID against the MDS blob held now, so a model revoked or a
  key compromised since registration stops qualifying. When no current
  metadata is available, the stored verified record stands, so an MDS
  outage cannot lock everyone out.

  The VTC refuses to start when an admin requirement would leave no
  administrator with a qualifying passkey, and otherwise warns with the
  count and DIDs of administrators who lack one. Passkey listings show
  whether each passkey meets its role's requirement. The reference doc
  covers config, levels, lockout and recovery.



## [0.3.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-passkey-v0.2.0...vti-passkey-v0.3.0) — 2026-12-06


### Added

- **webauthn**: Verify and record FIDO passkey attestation ([#3075](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3075))

* feat(webauthn)!: verify and record FIDO passkey attestation

  Check attestation statements per WebAuthn L3 section 8 (packed, fido-u2f,
  tpm, android-key, apple; android-safetynet recorded unverified as
  deprecated), verify certificate chains against the FIDO Metadata Service
  (MDS3 BLOB verified to the embedded GlobalSign Root CA - R3) and
  operator-configured roots, and record the result beside each passkey.

  An invalid statement refuses the registration. Missing provenance (no
  trusted root, no metadata, MDS unavailable) registers the passkey and
  records it unverified. MDS compromise statuses record it untrusted and log
  a security alert.

  The VTC and VTA fetch the BLOB in the background through the hardened
  foreign-fetch client, cache it in the passkey keyspace, and fail open.
  Conveyance is configurable per VTC ceremony (admin and step-up default to
  direct, member to none). Results appear in the existing passkey listings.



## [0.2.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-passkey-v0.1.0...vti-passkey-v0.2.0) — 2026-12-06


## [0.1.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/releases/tag/vti-passkey-v0.1.0) — 2026-12-05


### Added

- **webauthn**: Own WebAuthn relying party; drop webauthn-rs and OpenSSL ([#3033](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3033))

* feat(webauthn)!: own WebAuthn relying party; drop webauthn-rs and OpenSSL

  Replace webauthn-rs / webauthn-rs-proto 0.5 with vti_webauthn::rp, a
  WebAuthn Level 3 relying party over aws-lc-rs and ciborium. vta-service and
  vtc-service no longer link OpenSSL; nothing in the workspace does.

  Ed25519 (COSE -8), ES256 and RS256 are verified. The options sent to browsers
  are byte-identical, stored Passkey records load and are written back in the
  same JSON (rollback-safe), and ceremony states written before the upgrade
  still finish. States written after it do not survive a rollback: a ceremony
  in flight then must be started again.



### Changed

- **vti-common**: Move passkeys into vti-passkey, so no CLI links OpenSSL ([#3023](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3023))

A release-mode build of the whole workspace on macOS produced a `pnm` binary
  dynamically linked to Homebrew's libssl, which aborted on any Mac without that
  package. `pnm` uses no passkeys. The libssl came from webauthn-rs 0.5
  (webauthn-rs-core and webauthn-attestation-ca use `openssl`), reached through
  vti-common's `passkey` feature: cargo unifies a package's features across
  every member a build selects, so the services enabling the feature enabled it
  for every crate depending on vti-common, the CLIs included. A per-crate
  `cargo build -p pnm-cli` never showed it.

  webauthn-rs 0.6.2 drops OpenSSL, but cannot be taken: it has no Ed25519 / OKP
  COSE key support at all (`COSEKey::get_public_key` refuses EC_OKP, since
  crypto-glue has no ed25519). Every Ed25519 passkey would stop working: the
  VTC's EdDSA registrations, the passkey install that
  `vtc/install/claim/passkey/start/0.1` requires to offer EdDSA, and Ed25519
  credentials already stored. Tried on a branch, 168 of 360 passkey, step-up and
  install tests failed, all on that error; stored P-256 passkeys and the stored
  JSON shape were otherwise compatible.

  So webauthn-rs stays on 0.5, and OpenSSL is confined to the two services that
  run passkey ceremonies:

  - The passkey module moves out of vti-common, unchanged, into a new published
    crate, `vti-passkey` (`PasskeyState`, `build_webauthn`,
    `start_passkey_registration`, `AuthenticatorName`, and `store`). Only
    vta-service and vtc-service depend on it.
  - vti-common loses the `passkey` feature, `auth::passkey`, and its optional
    `webauthn-rs` and `url` dependencies. Breaking for vti-common: a consumer of
    `vti_common::auth::passkey` imports `vti_passkey` instead (none outside this
    workspace does).
  - `scripts/check-cli-no-openssl.sh`, run in CI's `lockfile resolves` job,
    inverts the resolved graph (`--workspace --all-features`, normal and build
    edges, every target) from openssl-sys, openssl and native-tls and fails if
    pnm-cli or cnm-cli reaches one. It fails on the previous main and passes
    here.
  - deny.toml's openssl ban and the root Cargo.toml note on webauthn-rs record
    why 0.6 is blocked, in place of a pointer that no longer explained it.

  No behaviour change: the passkey code is moved, not edited, beyond its paths.


