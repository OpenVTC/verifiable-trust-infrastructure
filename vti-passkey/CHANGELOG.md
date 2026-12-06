# Changelog

Notable changes to the published crates. Generated from conventional commits by
[git-cliff](https://git-cliff.org) when a release is cut — do not edit by hand.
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


