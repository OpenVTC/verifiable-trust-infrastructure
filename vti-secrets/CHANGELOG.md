# Changelog

Notable changes to the published crates. Generated from conventional commits by
[git-cliff](https://git-cliff.org) when a release is cut — do not edit by hand.
## [0.74.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.74.0...vti-secrets-v0.74.1) — 2027-01-02


## [0.74.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.73.0...vti-secrets-v0.74.0) — 2027-01-02


### Added

- **vtc-service**: Take over the keys of a level 2 did:webvh ([#3678](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3678))

* feat(vtc-service): take over the keys of a level 2 did:webvh

  `vtc keys refresh` took over rotated keys for a did:webs only. It now does so
  for a did:webvh whose document separates its keys by role, matching each key
  the VTA hands over with the role the document lists it in. With --take-newest
  it takes the key listed last where several are in use, which is how a key is
  replaced: add one at the VTA, refresh, start, retire the old one.

  The replaced messaging key goes on decrypting while the document lists it and
  does not mark it revoked, because senders use the first key listed. It is kept
  in the encrypted store, so an earlier version still reads the key bundle.

  A community whose verified document no longer lists a key it holds starts, logs
  an error that names the refresh, and reports it in the diagnostics, the console
  and `vtc status`. A did:webs refuses to start, as before. A community that
  serves its own DID log is judged by that log, verified whole, and reads its own
  document afresh once a new log is installed.

  A refresh reads the new bundle back before it drops the request, and puts the
  old one back if the store did not keep it. It refuses while the service runs.
  The plaintext secret file is replaced in one step.



### Fixed

- **vti-secrets**: Keep writing a plaintext seed file that is mounted or in a read-only directory ([#3708](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3708))

The plaintext store writes a new file and renames it over the old one. Where
  no new file can take its place (a file that is a mount of its own, a directory
  that cannot be written), it writes the file in place, with a warning. A symlink
  is followed, and new files left by a crash are removed by the next write.



## [0.73.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.72.0...vti-secrets-v0.73.0) — 2026-12-31


### Build & CI

- **deps**: Bump rust-toolchain from 1.100.1 to 1.101.0 ([#3539](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3539))

* build(deps): bump rust-toolchain from 1.100.1 to 1.101.0

  Bumps [rust-toolchain](https://github.com/rust-lang/rust) from 1.100.1 to 1.101.0.
  - [Release notes](https://github.com/rust-lang/rust/releases)
  - [Changelog](https://github.com/rust-lang/rust/blob/main/RELEASES.md)
  - [Commits](https://github.com/rust-lang/rust/compare/1.100.1...1.101.0)

  ---
  updated-dependencies:
  - dependency-name: rust-toolchain
    dependency-version: 1.101.0
    dependency-type: direct:production
    update-type: version-update:semver-minor
  ...



## [0.72.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.71.0...vti-secrets-v0.72.0) — 2026-12-30


## [0.71.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.69.0...vti-secrets-v0.71.0) — 2026-12-27

### Changed

- No functional change. Moves to the new versions of the workspace crates it depends on.

## [0.69.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.68.0...vti-secrets-v0.69.0) — 2026-12-27


## [0.68.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.67.0...vti-secrets-v0.68.0) — 2026-12-26


## [0.67.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.66.0...vti-secrets-v0.67.0) — 2026-12-23


## [0.66.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.65.0...vti-secrets-v0.66.0) — 2026-12-20


## [0.65.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.63.0...vti-secrets-v0.65.0) — 2026-12-18


## [0.63.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.62.0...vti-secrets-v0.63.0) — 2026-12-17


## [0.62.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.60.0...vti-secrets-v0.62.0) — 2026-12-16


## [0.60.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.59.0...vti-secrets-v0.60.0) — 2026-12-15


### Added

- **vta-sdk**: Make the vti-specs spec families optional features ([#3296](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3296))

A consumer of any part of vta-sdk compiled all six generated vti-specs
  crates. Those are the largest units in the graph (rustc peaks at about
  8.5 GB on vti-specs-vtc, 6.5 GB on vti-specs-core, 6 GB on vti-specs-vta),
  and trust-registry's CI ran out of memory on 16 GB runners because of it.



## [0.59.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.58.0...vti-secrets-v0.59.0) — 2026-12-14


## [0.58.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.57.0...vti-secrets-v0.58.0) — 2026-12-13


## [0.57.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.56.0...vti-secrets-v0.57.0) — 2026-12-12


### Fixed

- **vtc**: Setup offers an encrypted file, never a cleartext key bundle ([#3199](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3199))

* fix(vtc): setup offers an encrypted file, never a cleartext key bundle

  On a plain Linux VPS, `vtc setup` offered only "Config file" or
  "Plaintext file" for the integration key bundle, and the running VTC
  then logged the cleartext SECURITY warning.

  Root cause: the VTC wizard asked through vti-common's generic
  `configure_secrets`, which never gained an "Encrypted file" entry when
  the encrypted-file backend landed in vti-secrets and the VTC factory
  ([#1820](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1820)). It always offered plaintext, offered config whenever
  `config-secret` was built, and offered the keyring without checking the
  host. So on a headless host with no usable keyring, the only choices
  left were cleartext ones. The VTC runtime already supported
  `backend = "encrypted-file"`; only the question was missing.



## [0.56.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.55.0...vti-secrets-v0.56.0) — 2026-12-08


## [0.55.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.54.0...vti-secrets-v0.55.0) — 2026-12-06


### Security

- **vtc**: Encrypt the delivery outbox at rest and warn when the storage key is cleartext (SEC-4254) ([#3096](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3096))


## [0.54.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.53.0...vti-secrets-v0.54.0) — 2026-12-06


### Security

- **secrets**: Refuse argv keys and cleartext seed backends (SEC-4254) ([#3071](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3071))

Secrets at rest and key handling batch (VTI-B008, B011, B016, B019, B023,
  B039, B040, B067, B159, B169, B184).

  - vta-mcp / vtc-mcp refuse key material on argv (--agent-key, --holder-key,
    --hcp-client-key, inline --agent-secrets / --hcp-client-secrets JSON) and
    name the env var or file path to use instead.
  - A hardened VTA refuses to set up or start over a plaintext or config-seed
    master seed; VTA_HARDENED_ALLOW_INSECURE_SEED_BACKEND=1 is the dev opt-in.
  - Non-interactive hardened setup mints a random storage_key_salt when omitted.
  - The VTC no longer falls back to a plaintext secret file implicitly; set
    backend = "plaintext" explicitly.
  - room-host needs --secrets, or --allow-plaintext-identity, when it holds an
    identity; the mirror config is refused unless owner-only
    (vti_common::secure_file::ensure_file_owner_only).
  - The SDK file session backend re-hardens sessions.json before reading it and
    refuses one it cannot make owner-only.
  - The seed cache wipes an expired seed at expiry, not at the next read.
  - .gitignore excepts only /deploy/nitro/config.toml, not deploy/**.



## [0.53.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.52.0...vti-secrets-v0.53.0) — 2026-12-05


## [0.52.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.51.0...vti-secrets-v0.52.0) — 2026-12-04


## [0.51.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.50.0...vti-secrets-v0.51.0) — 2026-12-03


## [0.50.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.49.0...vti-secrets-v0.50.0) — 2026-12-02


## [0.49.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.48.0...vti-secrets-v0.49.0) — 2026-12-02


## [0.48.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.47.0...vti-secrets-v0.48.0) — 2026-12-01


## [0.47.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.46.0...vti-secrets-v0.47.0) — 2026-12-01


## [0.46.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.45.0...vti-secrets-v0.46.0) — 2026-11-28


## [0.45.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.44.0...vti-secrets-v0.45.0) — 2026-11-28


## [0.44.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.42.0...vti-secrets-v0.44.0) — 2026-11-24


## [0.42.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.41.0...vti-secrets-v0.42.0) — 2026-11-24


## [0.41.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.40.0...vti-secrets-v0.41.0) — 2026-11-24


## [0.40.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.39.0...vti-secrets-v0.40.0) — 2026-11-18


## [0.39.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.38.0...vti-secrets-v0.39.0) — 2026-11-15


## [0.38.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.37.0...vti-secrets-v0.38.0) — 2026-11-14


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



### Changed

- **vta**: Decouple vta-cli-common, split key/room modules, extract vta-test-support, share reject helpers and service plumbing ([#2730](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2730))

* refactor(vta): put vta-cli-common and dialoguer behind cli-synthesis ([#2566](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2566))

  Only the `vta` binary's offline CLI modules and setup wizard use them,
  and the binary already requires `cli-synthesis`. The library — and so
  vta-enclave — no longer compiles vtc-client, ratatui, qrcode, dialoguer
  or crossterm: `cargo tree -p vta-enclave -e normal` drops from 981 to
  ~935 unique lines.

  The vti-rooms comment claimed `default-features = false` kept the host
  half out of the build; feature unification through vti-rooms-dtg (which
  verifies through `vti_rooms::authz`) turns `host` back on. Say so,
  and why it costs nothing new.



## [0.37.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.36.0...vti-secrets-v0.37.0) — 2026-11-12


## [0.36.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.35.0...vti-secrets-v0.36.0) — 2026-11-10


## [0.35.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.34.0...vti-secrets-v0.35.0) — 2026-11-09


## [0.34.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.33.0...vti-secrets-v0.34.0) — 2026-11-05


## [0.33.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.32.0...vti-secrets-v0.33.0) — 2026-11-05


## [0.32.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.31.0...vti-secrets-v0.32.0) — 2026-11-05


## [0.31.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.30.0...vti-secrets-v0.31.0) — 2026-11-04


## [0.30.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.29.0...vti-secrets-v0.30.0) — 2026-11-04


## [0.29.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.28.0...vti-secrets-v0.29.0) — 2026-11-04


## [0.28.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.27.0...vti-secrets-v0.28.0) — 2026-11-03


## [0.27.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.26.0...vti-secrets-v0.27.0) — 2026-11-02


## [0.26.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.25.0...vti-secrets-v0.26.0) — 2026-10-30


## [0.25.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.24.0...vti-secrets-v0.25.0) — 2026-10-30


## [0.24.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.23.0...vti-secrets-v0.24.0) — 2026-10-28


## [0.23.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.22.0...vti-secrets-v0.23.0) — 2026-10-27


## [0.22.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.21.0...vti-secrets-v0.22.0) — 2026-10-26


## [0.21.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.20.0...vti-secrets-v0.21.0) — 2026-10-18


## [0.20.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.19.0...vti-secrets-v0.20.0) — 2026-10-18


## [0.19.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.18.0...vti-secrets-v0.19.0) — 2026-10-16


## [0.18.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.17.0...vti-secrets-v0.18.0) — 2026-10-15


### Added

- **secrets**: Encrypted-at-rest file backend ([#1820](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1820)) ([#2101](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2101))

* feat(secrets)!: encrypted-at-rest file backend ([#1820](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1820))

  Add `encrypted_file` to vti-secrets: the secret is kept in one file under
  AES-256-GCM, keyed from an explicitly configured key-encryption key, so a
  headless host with no OS keychain has a secure local option instead of
  `plaintext`.

  KEK sources (`[secrets.encrypted_file] kek = { source = ... }`):
  - `passphrase`: Argon2id (m = 64 MiB, t = 3, p = 4; salt and parameters in
    the header, floors enforced on read), passphrase from a file or a systemd
    credential, never from the config or an environment variable;
  - `systemd_creds`: a 32-byte KEK from $CREDENTIALS_DIRECTORY, HKDF-SHA256;
  - `tpm` (feature `tpm`, Linux, tss-esapi 7.7): a random KEK sealed under the
    owner-hierarchy SRK, optionally bound to SHA-256 PCRs, stored sealed in the
    header, HKDF-SHA256.

  Envelope v1: magic, version, AEAD id, KEK source id, salt, nonce and a
  length-prefixed descriptor, all of it the AEAD's associated data. Fresh salt
  and nonce per write. Writes are atomic (0600 temp file via
  `secure_file::write_secret_file`, fsync, rename, directory fsync). Fails
  closed: only a missing file is "no secret"; a wrong key, any modified byte,
  an unknown version, a malformed header or a header from another KEK source
  is an error. Key material and passphrases are zeroized; no derived Debug
  holds a secret.

  Selection is explicit only, in both the VTA factory and the VTC's
  `create_secret_store` (`encrypted-file`): implicit resolution never picks it,
  and a `[secrets.encrypted_file]` table without the selector is a config
  error. The VTA setup TOML and interactive wizard offer it; vta-keys
  re-exports the store; vta-service, vta-keys and vtc-service gain a `tpm`
  feature.



## [0.17.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.16.0...vti-secrets-v0.17.0) — 2026-10-13


## [0.16.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.15.0...vti-secrets-v0.16.0) — 2026-10-12


## [0.15.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.14.0...vti-secrets-v0.15.0) — 2026-10-11


## [0.14.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.13.0...vti-secrets-v0.14.0) — 2026-10-11


## [0.13.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.12.0...vti-secrets-v0.13.0) — 2026-10-06


## [0.12.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.11.0...vti-secrets-v0.12.0) — 2026-10-06


## [0.11.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.10.0...vti-secrets-v0.11.0) — 2026-10-05


## [0.10.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.9.0...vti-secrets-v0.10.0) — 2026-10-04


## [0.9.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.8.0...vti-secrets-v0.9.0) — 2026-10-02


## [0.8.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.7.0...vti-secrets-v0.8.0) — 2026-10-02


## [0.7.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.6.0...vti-secrets-v0.7.0) — 2026-10-01


## [0.6.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.5.0...vti-secrets-v0.6.0) — 2026-10-01


## [0.5.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.4.9...vti-secrets-v0.5.0) — 2026-09-30


## [0.4.9](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.4.8...vti-secrets-v0.4.9) — 2026-09-30


## [0.4.8](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.4.7...vti-secrets-v0.4.8) — 2026-09-27


## [0.4.7](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.4.6...vti-secrets-v0.4.7) — 2026-09-27


## [0.4.6](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.4.5...vti-secrets-v0.4.6) — 2026-09-26


## [0.4.5](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.4.4...vti-secrets-v0.4.5) — 2026-09-26


### Security

- **workspace**: No type derives Debug over secret material ([#1711](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1711))

A derived `Debug` prints every field, so on a type holding a private key, a
  seed or mnemonic, a bearer or refresh token or a password it puts the secret
  into anything that formats the value — a `tracing` field, an `unwrap` or
  `expect` on an enclosing type, a test failure, a panic message. About 55 types
  across twelve crates did exactly that. It surfaced when `vtc-client` began
  holding an operator's key in a `HolderKey`, whose derived `Debug` printed it.

  Each now has a hand-written `Debug` that reports the secret as `<redacted>` —
  presence kept visible for an `Option` — and prints every other field as
  before, the idiom the workspace already used where someone had thought of it.
  Among them: `HolderKey`, `Session`, `ClientIdentity`, `CredentialBundle`,
  `SecretEntry`, `AgentConfig`, `AgentConnect`, `AuthResult`, the key-import and
  seed-rotation requests (mnemonic), `SeedRecord`, `MnemonicExportResponse`,
  `SecretsConfig` (seed, Vault token, AppRole secret id), `VaultSecret`, its
  `CustomField` values and secure notes, `TotpSeed`, the VTC install flow's
  ephemeral signing keys, setup tokens and install JWT, the VTC backup's signing
  bundle and password, mobile-core's X25519 and Ed25519 private keys, auth tokens
  and push tokens (including the Web Push auth secret), and vta-mcp's
  `--agent-key`/`--holder-key`/`--agent-secrets`.

  `Zeroizing<T>` is not a redaction — its `Debug` prints the inner value — so the
  fields wrapped in it were redacted too.

  `vta-sdk/tests/secret_debug_census.rs` keeps the class closed. It parses every
  workspace crate with `syn` and fails on a `#[derive(Debug)]` struct or enum
  whose field has a secret-sounding name (`*_key`, `*token*`, `*secret*`,
  `seed*`, `password`, `mnemonic`, `jwt`, and `secret_id` despite its `_id`)
  and a raw type (`String`, bytes, `Zeroizing<_>`, optionally in an `Option` or
  behind a reference). A field whose type is another workspace type inherits that
  type's `Debug`, which is checked where it is defined. What the name rule
  catches and is not a secret — a claim-type vocabulary token, a webvh path
  called `mnemonic`, the name of an entry in a secret store — is on a
  shrink-only list with what the field holds, and the census also refuses a
  stale entry and a walk that has stopped finding types.

  Not an API change: every type still implements `Debug`; only what it prints
  differs, and no test asserted on the old output.



## [0.4.4](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.4.3...vti-secrets-v0.4.4) — 2026-09-24


## [0.4.3](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.4.2...vti-secrets-v0.4.3) — 2026-09-23


## [0.4.2](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.4.1...vti-secrets-v0.4.2) — 2026-09-23


## [0.4.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.4.0...vti-secrets-v0.4.1) — 2026-09-22


## [0.4.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.3.17...vti-secrets-v0.4.0) — 2026-09-22


### Fixed

- **vta**: Contexts/secrets requires KeyExport (VTI-VTA-003) ([#1634](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1634))

`vta/contexts/secrets/1.0` (`get_context_secrets`) released a context DID's
  private keys to any `Application`-role caller in that context. Its only gate
  was the role floor (`require_write`, which also admits `Initiator`) plus the
  context scope. VTI-VTA-003 says an export of derived key material "MUST be
  gated by a capability distinct from the capability to use the key, and MUST
  be audited". The audit was already there; the separate capability was not.
  An `Application` can *use* its context's keys through the signing oracle, and
  under the old gate that also let it *take* them. That is the case the
  requirement exists for: keys that were taken stay with the caller after its
  authority is withdrawn.

  ## The gate

  `get_context_secrets` now requires `Capability::KeyExport`, the same
  capability `keys/export-secret` requires. It reads the caller's **entry**,
  like `ensure_may_mint` ([#1619](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1619)), so a narrowing that removes `key-export` from
  an admin stops the next fetch. With no entry, the role decides. A store error
  refuses the call. The gate replaces the `require_write` role floor. The
  existing `require_context` scope check and the per-key `key.secret_export`
  audit are unchanged.

  `KeyExport` stays exactly as #1619 left it: derived by `admin` alone, and not
  grantable to any other role. So the service that operates a context's DID
  must be an admin **scoped to that context**. Integrations onboarded through
  `provision-integration` already have that grant: the mediator, did-hosting
  and the VTC. They are not affected.

  ## Who is affected

  Any `application` or `initiator` entry that fetches its context's secrets
  through `VtaClient::fetch_did_secrets_bundle` or
  `vta_sdk::integration::startup`. The known one is **room-host**, whose
  enrolment instructions granted `--role application`. After upgrading, such a
  caller gets `permissionDenied`, which the SDK surfaces as
  `VtaError::Forbidden` on REST, DIDComm and TSP. The message names the command
  that fixes it for that caller's entry:

  - an existing non-admin scoped to the context:
    `pnm acl change-role --did <did> --from application --to admin`
    (this keeps the entry's contexts);
  - an entry with no contexts: `pnm acl update <did> --contexts <CONTEXT>`
    first. The fix never suggests promoting an unscoped entry, because that
    would mint a super-admin;
  - an admin narrowed without `key-export`:
    `pnm acl update <did> --capabilities <existing>,key-export`
    (the narrowing is restated, never `--capabilities-all`);
  - no entry: `pnm acl create --did <did> --role admin --contexts <CONTEXT>`.

  ## Also changed

  - room-host's `grant_instructions` and its missing-DID help now grant a
    context-scoped admin (`vta import-did --role admin --context <C>` /
    `pnm acl create --role admin --contexts <C>`).
  - `vti-secrets` gains `OnboardingTicket::admin_import_did_command`. Its module
    docs now separate integrations that only call the VTA (`application`) from
    those that load their DID's keys (context-scoped `admin`).
  - Doc comments on the task constant, the handler, the SDK method and
    `get_context_secrets`. `docs/02-vta/integration-guide.md` gains a
    "Who may fetch a context's secrets" section.

  ## Tests (VTI-VTA-003)

  - The `operations/export.rs` tests that asserted the old loosening are
    rewritten.
  - New tests cover these cases: an Application is refused, an Initiator is
    refused, a context admin gets the bundle, an admin narrowed without
    `key-export` is refused, an admin of another context is refused, an
    unscoped non-admin is told to scope first, and a reader is refused. The
    entitlement-before-existence non-leak test now runs against both gates.
  - A handler-level test checks that the refusal is `permissionDenied` and
    carries the fix command.



## [0.3.17](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.3.16...vti-secrets-v0.3.17) — 2026-09-21


## [0.3.16](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.3.15...vti-secrets-v0.3.16) — 2026-09-21


## [0.3.15](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.3.14...vti-secrets-v0.3.15) — 2026-09-21


## [0.3.14](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.3.13...vti-secrets-v0.3.14) — 2026-09-20


## [0.3.13](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.3.12...vti-secrets-v0.3.13) — 2026-09-18


## [0.3.12](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.3.11...vti-secrets-v0.3.12) — 2026-09-17


## [0.3.11](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.3.10...vti-secrets-v0.3.11) — 2026-09-16


## [0.3.10](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.3.9...vti-secrets-v0.3.10) — 2026-09-16


## [0.3.9](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.3.8...vti-secrets-v0.3.9) — 2026-09-16


## [0.3.8](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.3.7...vti-secrets-v0.3.8) — 2026-09-15


### Fixed

- **deps**: Bound aws-smithy-types below 1.7, which breaks aws-smithy-json 0.63 ([#1485](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1485))

A fresh dependency resolution stopped compiling:

      error[E0308]: expected `DocumentObject`, found `HashMap<String, Document>`
        --> aws-smithy-json-0.63.0/src/codec/deserializer.rs:707:37
      error[E0004]: non-exhaustive patterns: `&_` not covered
        --> aws-smithy-json-0.63.0/src/serialize.rs:36:15

  `aws-smithy-types` 1.7.0 changed `Document::Object` from
  `HashMap<String, Document>` to a new `DocumentObject`, and added a variant
  to an enum that is `#[non_exhaustive]` — a breaking change shipped as a
  MINOR bump. `aws-smithy-json` 0.63.0 declares `aws-smithy-types = "^1.6.1"`,
  which admits 1.7.0 and then does not compile against it.

  Cargo unifies `aws-smithy-types` to one version across the graph but keeps
  both `aws-smithy-json` 0.63 and 0.64 — 0.x minors are incompatible majors —
  so the two coexist and only the 0.63 copy breaks. We have both because
  `aws-sdk-secretsmanager` 1.116.0 moved to json `^0.64.0` while `aws-config`
  1.12.0, its newest release, still wants `^0.63.0`. Both reach us:
  `vti-secrets` behind `aws-secrets`, and `vta-tee` unconditionally, so a
  plain `cargo build --workspace` is affected as well as the secrets path.

  Cargo.lock already held 1.6.3, so committed builds were never affected and
  only a lockless resolution broke — which is what `cargo install --path`
  does unless given `--locked`. That is how this was met:

      cargo install --path vtc-service --no-default-features \
        --features setup,website,admin-ui,aws-secrets,tsp

  `--locked` remains the right flag for a reproducible install. This bound is
  what keeps `cargo update` and a lockless build honest too.

  The bound is declared once in `[workspace.dependencies]` with the
  reasoning, and referenced from the two crates that pull `aws-config` —
  Cargo only honours a version requirement from a crate that declares it, so
  a workspace entry alone would constrain nothing. Neither crate calls it.

  `>= 1.6.1, < 1.7` rather than `= 1.6.3`: 1.6.1 is aws-smithy-json 0.63.0's
  own floor, and the upper bound excludes the break without freezing out
  patch releases in the working line. **Remove it when `aws-config` ships a
  release on json 0.64.**

  Verified, on this branch:

    - without the bound, a lockless resolve picks aws-smithy-types 1.7.0 with
      aws-smithy-json 0.63.0 AND 0.64.0 — the failing combination
    - with it, a lockless resolve picks 1.6.3, json 0.63.0 alone, and backs
      aws-sdk-secretsmanager off to 1.115.0
    - Cargo.lock moves by two lines, both dependency edges; no version churn
    - `cargo check -p vti-secrets --no-default-features --features aws-secrets`
      and `cargo check -p vtc-service --no-default-features --features
      setup,website,admin-ui,aws-secrets,tsp` both pass



## [0.3.7](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.3.6...vti-secrets-v0.3.7) — 2026-09-12


## [0.3.6](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.3.5...vti-secrets-v0.3.6) — 2026-09-10


## [0.3.4](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.3.3...vti-secrets-v0.3.4) — 2026-09-09


## [0.3.3](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.3.2...vti-secrets-v0.3.3) — 2026-09-07


## [0.3.2](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.3.1...vti-secrets-v0.3.2) — 2026-09-07


## [0.3.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.3.0...vti-secrets-v0.3.1) — 2026-08-29


## [0.3.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.2.2...vti-secrets-v0.3.0) — 2026-08-28


### Chore

- **sdk**: Release vta-sdk 0.30.0 for the added CreateKeyBody field ([#1156](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1156))

`CreateKeyBody` gained a `key_id` field while the crate stayed at 0.29.0.
  The struct is exhaustively constructible through the public API, so an
  existing literal no longer compiles — a breaking change under 0.x rules,
  which the semver report has been flagging as its one real finding
  (195 pass, 1 fail) since the field landed.

  Bumps the crate and the nineteen intra-workspace requirements that pin it,
  so `cargo check --workspace` still resolves the path copy and a consumer
  resolving from the registry gets a version that admits the break.



## [0.2.2](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.2.1...vti-secrets-v0.2.2) — 2026-08-26


## [0.2.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.2.0...vti-secrets-v0.2.1) — 2026-08-22


## [0.2.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.1.16...vti-secrets-v0.2.0) — 2026-08-21


### Fixed

- **sdk/cli**: A credential store that cannot be opened must not read as "never logged in" ([#1032](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1032))

All four binaries treated an unavailable OS credential store as a warning
  and carried on. What happened next was worse than a silent fallback:
  `KeyringBackend` stayed registered, every `Entry::new` returned
  `NoDefaultStore`, and `SessionBackend::load` swallowed it and returned
  `None` — so the tool behaved exactly as though the user had never logged
  in. A silent fallback at least stores something; this silently forgets.
  OpenVTC hit the user-facing end of it: a profile kept in the Linux kernel
  keyring did not survive a reboot, and the error told the user to check
  their network.

  The four call sites are byte-identical, but their consequences are not,
  so the fix is not:

  - `pnm` and `cnm` keep their session — the admin DID and its private key
    — in the credential store and nowhere else. They now exit at startup
    via `keyring_init::install_default_store_or_exit`, which is the whole
    point: there is nothing they can usefully do next.
  - `vta` and `vtc` never construct an SDK `SessionStore`; they use the
    fjall-backed `KeyspaceSessionStore`, and their keyring use is the seed
    store, one of eight `[secrets] backend` options. Which one is in play
    is not known until config loads, long after `main` starts, so hard
    failing there would break every deployment on aws/gcp/azure/vault/k8s
    running on a host with no credential store — the normal server shape.
    They get `warn_store_unavailable`, and `KeyringSeedStore` — which
    already failed closed — now says which subsystem broke rather than
    "failed to create keyring entry".

  The second half is `FileBackend`. `default_backend` ended in an
  `#[allow(unreachable_code)]` fallback into it whenever no backend feature
  was enabled, writing the admin private key to `sessions.json` as
  plaintext at the process umask, announced by a WARNING on every access —
  which is to say, invisible. `pnm`'s own bootstrap-secrets path has always
  used 0600; the inconsistency was inside one tool.

  That fallback is gone. A build with no session store gets `RefusingBackend`,
  which refuses to save rather than inventing somewhere to put a private
  key. `FileBackend` is now reachable only by explicit choice — the
  `config-session` feature, or `VTI_SECURE_STORE=file` at runtime — and
  creates its file at 0600 inside a 0700 directory *before* writing, since
  writing and then hardening leaves a window at the umask. An existing
  world-readable file from an older build is re-hardened on the next write.

  The runtime override exists because requiring a rebuild to run on a
  headless host creates pressure to disable the check rather than make a
  choice. It parses strictly: `os` or `file`, and anything else — including
  a near-miss like `plaintext` — resolves to neither and refuses. Asking
  for `os` on a build with no `keyring` feature refuses too, rather than
  quietly substituting a file.

  One explanation now serves every tool, in `vta_sdk::secure_store`, taking
  the error as `Display` so it is available without the `keyring` feature —
  OpenVTC renders the same text and honours the same override, which was
  the stated goal: identical secret handling across vta, pnm, openvtc and
  vtc, hard failure rather than a fallback to open text files.



## [0.1.16](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.1.15...vti-secrets-v0.1.16) — 2026-08-20


## [0.1.15](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.1.14...vti-secrets-v0.1.15) — 2026-08-18


## [0.1.14](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.1.13...vti-secrets-v0.1.14) — 2026-08-17


## [0.1.13](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.1.12...vti-secrets-v0.1.13) — 2026-08-16


## [0.1.12](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.1.11...vti-secrets-v0.1.12) — 2026-08-16


## [0.1.11](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.1.10...vti-secrets-v0.1.11) — 2026-08-12


## [0.1.10](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-secrets-v0.1.9...vti-secrets-v0.1.10) — 2026-08-12

