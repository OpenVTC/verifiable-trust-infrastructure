# Changelog

Notable changes to the published crates. Generated from conventional commits by
[git-cliff](https://git-cliff.org) when a release is cut — do not edit by hand.
## [0.6.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-webauthn-v0.6.0...vti-webauthn-v0.6.1) — 2026-12-15


## [0.6.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-webauthn-v0.5.0...vti-webauthn-v0.6.0) — 2026-12-08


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



## [0.5.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-webauthn-v0.4.0...vti-webauthn-v0.5.0) — 2026-12-06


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



## [0.4.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-webauthn-v0.3.1...vti-webauthn-v0.4.0) — 2026-12-05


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



## [0.3.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-webauthn-v0.3.0...vti-webauthn-v0.3.1) — 2026-11-14


### Build & CI

- **deps**: Enforce cargo-deny bans/sources, drop unused deps, hoist shared deps, forbid unsafe ([#2708](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2708))

* build(deps): enforce cargo-deny bans/sources, drop unused deps, hoist shared deps, forbid unsafe

  pgp, openssl only via webauthn-rs 0.5, no wildcards, and
  multiple-versions = "deny" with a skip list of today's duplicates grouped by
  cause. The two advisory ignores cargo-deny reports as not detected
  (RUSTSEC-2026-0381, RUSTSEC-2024-0436) are removed, the stale [graph]
  comment rewritten, and the yanked crypto-bigint 0.7.6 moved to 0.7.11.

  ring leaves the VTA and VTC graphs; it stays only under attest-verify.

  removed from 19 crates; deliberate ones are listed under
  [package.metadata.cargo-machete] ignored. A tier-0 "manifest hygiene" CI job
  runs cargo-machete and the lint check.

  once in [workspace.dependencies]; vta-tee inherits aws-lc-rs. The five
  crypto crates carry real minimum-patch floors, enforced by
  check-workspace-version-reqs.py.

  (check-workspace-lints.py); unsafe_code = "forbid" workspace-wide, with
  the four crates that need unsafe restating the table at "deny" and
  rewritten safely. The two missing publish = false comments are added.



## [0.3.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-webauthn-v0.2.2...vti-webauthn-v0.3.0) — 2026-10-27


## [0.2.2](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-webauthn-v0.2.1...vti-webauthn-v0.2.2) — 2026-09-16


## [0.2.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-webauthn-v0.2.0...vti-webauthn-v0.2.1) — 2026-09-01


## [0.2.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-webauthn-v0.1.1...vti-webauthn-v0.2.0) — 2026-08-26


### Chore

- **deps**: Bring every dependency to latest, collapsing two duplicates ([#1055](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1055))

`cargo outdated` reported 13 direct dependencies behind and `cargo update`
  had 36 compatible updates waiting. Both are now clear: `cargo outdated`
  reports "All dependencies are up to date".

  Two of these were not cosmetic.

  **p256 was duplicated in the build.** Our crates declared `0.13` while
  `affinidi-crypto` — reached through `affinidi-data-integrity` and the TDK —
  already pulled `0.14`, so the graph carried two copies of a curve
  implementation. The lock now holds a single `p256 0.14.0`. The bump brings
  `elliptic-curve` 0.14 and `ecdsa` 0.17, which rename the SEC1 family:
  `EncodedPoint` -> `Sec1Point`, `From/ToEncodedPoint` -> `From/ToSec1Point`.
  Renamed across `vta-keys`, `vta-service` and `vti-webauthn`.

  **tokio-tungstenite was load-bearing, not incidental.** `vta-mobile-core`
  depends on it solely as a feature enabler: iOS has no native trust store, so
  `rustls-tls-webpki-roots` has to be on graph-wide or the mediator WebSocket
  fails with "no native root CA certificates found". Features unify per major
  version, so the declaration only works while it matches the version
  `affinidi-messaging-sdk` pulls — and the SDK moved to 0.30 in this refresh.
  Updating everything *except* this one would have stranded the enabler and
  broken iOS `wss://` silently.

  The rest:

  - `rcgen` 0.13 -> 0.14 (dev). `signed_by` takes an `Issuer` rather than a
    `(certificate, key)` pair, and `self_signed` borrows instead of consuming.
    The mdoc IACA test helper builds its issuer with `Issuer::from_params`,
    which is also a more direct statement of what it wanted.
  - `syn` 2 -> 3 (dev). No source change; syn 3 was already in the graph via
    `trust-tasks-rs`.
  - `rmcp` 1.7 -> 3.1.4. Two majors, one rename: `Content` -> `ContentBlock`.
    The `#[tool_router]` / `#[tool_handler]` macro surface the crate is built
    on is unchanged.
  - 36 lockfile updates, including `trust-tasks-rs` 0.11.3 (the corrected
    `vta/app-state` error taxonomy from dtgwg-trust-tasks-tf#253) and the AWS
    SDK set. `rustls-pemfile`, one of the unmaintained crates `cargo audit`
    flags, drops out of the graph entirely.

  Two deliberate choices where the shortest path was worse:

  `vti-webauthn` keeps parse-then-validate rather than collapsing to the
  one-shot `PublicKey::from_sec1_bytes`. That call merges "malformed SEC1
  encoding" and "valid encoding, point not on the curve" into one error, and
  those say different things to whoever reads the log — a broken client versus
  a point somebody chose.

  BIP-32 P-256 derivation replaces the now-deprecated `FieldBytes::from_slice`
  with `TryFrom` and a real error arm. The input is a fixed 32-byte window of a
  SHA-512 HMAC so it cannot fail, but the length check is now explicit rather
  than resting on a panic inside a deprecated helper.

  Unchanged and still suppressed: the four `cargo audit` advisories ignored in
  `deny.toml`, all transitive through the AWS SDK's hyper 0.14 / rustls 0.21
  path. `cargo deny check advisories` passes.



## [0.1.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-webauthn-v0.1.0...vti-webauthn-v0.1.1) — 2026-08-13


### Added

- **release**: Publish vta-service and its closure again ([#962](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/962))

* feat(release): publish vta-service and its closure again

  #938 unpublished `vta-service` and the twelve subsystem crates behind it,
  on the finding that nothing external depended on them. The audit read
  normal dependencies. `openvtc-core` depends on `vta-service` as a
  **dev-dependency**, for `test_support::MockVta` — an in-process VTA its
  end-to-end tests run against. That harness boots the real service, so no
  client crate can stand in for it.

  Unpublishing did not merely freeze the crate. It broke it.

  `vti-common` re-exports `vta_sdk::acl::{ActScope, ApproveScope,
  ContextDirection}` as its own public API, so **a re-export makes the
  re-exported crate's version part of your public API**: any graph
  combining `vti-common` with another `vta-sdk` consumer must resolve one
  `vta-sdk`. The frozen `vta-service` 0.14.37 asks for `vta-sdk ^0.21`
  while `vti-common` has moved to `^0.23`. A downstream `cargo update`
  resolves both and `vta-service` fails to compile with

    expected `vti_common::acl::ApproveScope`,
       found `vta_sdk::acl::ApproveScope`

  at ten call sites — which is how this surfaced, in openvtc #213. Nothing
  downstream can fix that; only a release that moves the requirements
  together can.

  So the thirteen manifests go back to the workspace default. The cost is
  the closure — twelve subsystem crates return to crates.io, which is
  exactly what #938 set out to stop. Taken deliberately over the
  alternatives: yanking the published copies breaks OpenVTC's tests with no
  replacement, and leaving them up ships a crate on the registry that
  cannot be built.

  **On release ordering.** `cargo publish --dry-run -p vta-service` fails
  today, and will until the closure is on the registry: packaging strips
  path deps, so `vta-keys = "0.2"` resolves the *published* 0.2.1, which
  still asks for `vta-sdk ^0.21` — two nodes, same error. That resolves
  itself in the release, which publishes in dependency order: every
  subsystem crate in this workspace already requires `vta-sdk = "0.23"`, so
  once they upload, `vta-service` verifies against them. Crates whose
  dependencies are all published already dry-run clean (verified on
  `vta-keyspaces` and `vta-config`).

  Docs updated to match: CLAUDE.md, RELEASING.md and the release-plz.toml
  header all said 7-of-21. They now say 20-of-26, name the six that stay
  internal, and record the rule the audit missed — check dev-dependencies,
  in sibling repos, before unpublishing anything.



### Build & CI

- **release**: Adopt release-plz, publish 7 crates instead of 21 ([#938](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/938))

Merging and releasing were the same act. publish.yml fired on every push to
  main and shipped whatever versions were newly present, and a CI guard required
  the version bump to live in the feature PR — so every PR was a release
  decision, taken by whoever opened it, days before it merged. Two open PRs
  touching one crate wrote the same number into the same line of the same
  Cargo.toml, and the second to merge had to rebase, renumber, and fix a
  changelog entry that had gone stale. #932/#936/#937 hit it three times in one
  afternoon.


