# Changelog

Notable changes to the published crates. Generated from conventional commits by
[git-cliff](https://git-cliff.org) when a release is cut — do not edit by hand.
## [0.44.4](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-webvh-v0.44.3...vta-webvh-v0.44.4) — 2027-01-02


## [0.44.3](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-webvh-v0.44.2...vta-webvh-v0.44.3) — 2026-12-29


### Fixed

- **vta**: Act for another DID only with authority over its entry

A caller signs a document that acts at this VTA as another DID, releases that
  DID's keys, changes its document or deletes it only if the caller could itself
  write that DID's access-control entry. The rule covers every task and every way
  in, and is audited.

  - A DID log is imported only once it verifies, and only for a DID this VTA does
    not keep yet. Stored logs are checked at every start.
  - A DID's log is signed only with keys of the context its record is in.
  - A new key record is stored only where none is, under a name of its own DID.
  - The stored secret of an imported or internal key is used only for that key.
    Such a key keeps its name.
  - A backup, a restore and what reaches the whole VTA need an administrator whose
    entry is not narrowed.
  - `keys/derive-and-sign` signs its payload framed, as `keys/sign` does. A program
    that checks such a signature must frame the payload too.

  Two published functions now always need a caller they cannot name, and are
  deprecated: `operations::credentials::issue_credential` refuses, and
  `operations::vault::sign_trust_task::sign_envelope` refuses a document that acts
  at this VTA. Use the `credentials/issue` and `vault/sign-trust-task` tasks.

  For operators: with the VTA stopped, run `vta keys check` and
  `vta did-mgmt dids check-logs` after the update. docs/02-vta/did-webvh-update.md
  says what to do with each finding.


## [0.44.2](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-webvh-v0.44.1...vta-webvh-v0.44.2) — 2026-11-30


### Added

- **vtc**: The member portal's room chat, for VTI-Fig-R1 (#2931)

* chore: clear cargo manifest and feature-combination build warnings (#2819)

  * chore: clear cargo manifest and feature-combination build warnings

  - Workspace: drop the unused trust-tasks-proof workspace dependency and
    the workspace.package description / readme no member inherits
    (cargo::unused_workspace_dependencies, unused_workspace_package_fields).
  - vta-keys, vta-persona, vta-vault, vta-webvh, vta-policy: vta-keyspaces
    (and vta-config in vta-policy) is used only by #[cfg(test)] modules, so
    it moves to dev-dependencies (cargo::unused_dependencies). vta-keys'
    one intra-doc link to it becomes plain code.
  - vta-service: trust-tasks-tsp is optional behind tsp (only
    messaging::tsp_inbound reads it) and urlencoding behind webvh (only
    operations::vault::password_post, itself webvh-gated). from_toml's
    create_webs path is read only with webs; without it the binding is
    discarded instead of warning unused_variables.
  - vta-config: the retired collect_by_default overlay field is read only
    where the tee-only overlay is applied; allow dead_code elsewhere.
  - vtc-service: recursion_limit = 256, as vta-service has. Proving a
    Trust Task route future Send exceeds 128 on nightly
    (recursion_depth_exceeding_limit, rust-lang/rust#159228), a
    future-incompatibility warning in the fuzz build.


## [0.44.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-webvh-v0.44.0...vta-webvh-v0.44.1) — 2026-11-27


## [0.44.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-webvh-v0.43.0...vta-webvh-v0.44.0) — 2026-11-24


## [0.43.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-webvh-v0.42.0...vta-webvh-v0.43.0) — 2026-11-24


## [0.42.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-webvh-v0.41.0...vta-webvh-v0.42.0) — 2026-11-24


## [0.41.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-webvh-v0.40.0...vta-webvh-v0.41.0) — 2026-11-18


## [0.40.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-webvh-v0.39.0...vta-webvh-v0.40.0) — 2026-11-15


## [0.39.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-webvh-v0.38.0...vta-webvh-v0.39.0) — 2026-11-14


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



## [0.38.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-webvh-v0.37.0...vta-webvh-v0.38.0) — 2026-11-12


## [0.37.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-webvh-v0.36.0...vta-webvh-v0.37.0) — 2026-11-10


## [0.36.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-webvh-v0.35.0...vta-webvh-v0.36.0) — 2026-11-09


## [0.35.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-webvh-v0.34.0...vta-webvh-v0.35.0) — 2026-11-05


## [0.34.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-webvh-v0.33.0...vta-webvh-v0.34.0) — 2026-11-05


## [0.33.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-webvh-v0.32.0...vta-webvh-v0.33.0) — 2026-11-05


## [0.32.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-webvh-v0.31.0...vta-webvh-v0.32.0) — 2026-11-04


## [0.31.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-webvh-v0.30.0...vta-webvh-v0.31.0) — 2026-11-04


## [0.30.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-webvh-v0.29.0...vta-webvh-v0.30.0) — 2026-11-04


## [0.29.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-webvh-v0.28.0...vta-webvh-v0.29.0) — 2026-11-03


## [0.28.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-webvh-v0.27.0...vta-webvh-v0.28.0) — 2026-11-03


## [0.27.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-webvh-v0.26.0...vta-webvh-v0.27.0) — 2026-11-02


## [0.26.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-webvh-v0.25.0...vta-webvh-v0.26.0) — 2026-10-30


## [0.25.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-webvh-v0.24.0...vta-webvh-v0.25.0) — 2026-10-30


## [0.24.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-webvh-v0.23.0...vta-webvh-v0.24.0) — 2026-10-28


## [0.23.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-webvh-v0.22.0...vta-webvh-v0.23.0) — 2026-10-27


## [0.22.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-webvh-v0.21.0...vta-webvh-v0.22.0) — 2026-10-26


### Added

- **vta**: Did:scid:vh:1 identities, create/1.2, and VTA/VTC presentation config ([#2257](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2257))

* feat(vta-sdk): did:scid:vh:1 identity rules and did:scid secret kids (VTI-KEY-160 to VTI-KEY-164)



## [0.21.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-webvh-v0.20.0...vta-webvh-v0.21.0) — 2026-10-18


## [0.20.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-webvh-v0.19.0...vta-webvh-v0.20.0) — 2026-10-18


## [0.19.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-webvh-v0.18.0...vta-webvh-v0.19.0) — 2026-10-16


## [0.18.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-webvh-v0.17.0...vta-webvh-v0.18.0) — 2026-10-15


## [0.17.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-webvh-v0.16.0...vta-webvh-v0.17.0) — 2026-10-13


## [0.16.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-webvh-v0.15.0...vta-webvh-v0.16.0) — 2026-10-12


## [0.15.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-webvh-v0.14.0...vta-webvh-v0.15.0) — 2026-10-11


## [0.14.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-webvh-v0.13.0...vta-webvh-v0.14.0) — 2026-10-11


## [0.13.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-webvh-v0.12.0...vta-webvh-v0.13.0) — 2026-10-06


## [0.12.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-webvh-v0.11.0...vta-webvh-v0.12.0) — 2026-10-06


## [0.11.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-webvh-v0.10.0...vta-webvh-v0.11.0) — 2026-10-05


## [0.10.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-webvh-v0.9.0...vta-webvh-v0.10.0) — 2026-10-04


## [0.9.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-webvh-v0.8.0...vta-webvh-v0.9.0) — 2026-10-02


## [0.8.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-webvh-v0.7.0...vta-webvh-v0.8.0) — 2026-10-02


## [0.7.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-webvh-v0.6.0...vta-webvh-v0.7.0) — 2026-10-01


## [0.6.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-webvh-v0.5.0...vta-webvh-v0.6.0) — 2026-10-01


## [0.5.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-webvh-v0.4.0...vta-webvh-v0.5.0) — 2026-09-30


## [0.4.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-webvh-v0.3.0...vta-webvh-v0.4.0) — 2026-09-30

### Changed

- Breaking bump: this release moves the internal `vta-sdk` / `vti-common` requirements to their new compatibility range, which a patch release must not do (a caret dependent would resolve a second copy of either).


## [0.3.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-webvh-v0.2.25...vta-webvh-v0.3.0) — 2026-09-27


### Added

- **webvh**: Reach the DID hosting service with Trust Tasks only ([#1789](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1789))

* feat(webvh)!: reach the DID hosting service with Trust Tasks only

  Stage 2b of the webvh-service Trust Tasks plan (trust-tasks #661). The
  VTA's REST client to the hosting service and WebvhTransport::Rest are
  removed; one client, vta-service/src/webvh_host.rs, makes every call as a
  Trust Task typed with the generated did-management bindings, over the
  transport the seam picks (TSP > DIDComm > HTTPS POST {base}/trust-tasks).

  - The HTTPS base defaults to {WebVHHosting origin}/api, where the hosting
    service serves its binding; https:// only, or http:// to loopback.
  - Every reply must carry the host's proof (SignedByRecipient), thread to
    the request, be addressed to this VTA and have the asked-for type.
    Refusals are read from trust-task-error documents by spec code;
    did/problem-report is no longer read.
  - servers/domains reads me/domains; reconcile and retire-orphan read the
    paged did/list {records, total} and now work over Trust Tasks. A listing
    that disagrees with its total is refused.
  - The DID-auth handshake, the server-auth token cache, WebvhAuthLocks and
    the WebVHHostingService alias are gone. vta-webvh is the store only.

  The test hosting service is now a Trust-Task host that refuses unsigned
  requests and signs its answers; a forged answer is refused.



## [0.2.25](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-webvh-v0.2.24...vta-webvh-v0.2.25) — 2026-09-26


## [0.2.24](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-webvh-v0.2.23...vta-webvh-v0.2.24) — 2026-09-26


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



## [0.2.23](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-webvh-v0.2.22...vta-webvh-v0.2.23) — 2026-09-24


## [0.2.22](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-webvh-v0.2.21...vta-webvh-v0.2.22) — 2026-09-23


## [0.2.21](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-webvh-v0.2.20...vta-webvh-v0.2.21) — 2026-09-23


## [0.2.20](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-webvh-v0.2.19...vta-webvh-v0.2.20) — 2026-09-22


## [0.2.19](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-webvh-v0.2.18...vta-webvh-v0.2.19) — 2026-09-22


## [0.2.18](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-webvh-v0.2.17...vta-webvh-v0.2.18) — 2026-09-21


## [0.2.17](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-webvh-v0.2.16...vta-webvh-v0.2.17) — 2026-09-21


## [0.2.16](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-webvh-v0.2.15...vta-webvh-v0.2.16) — 2026-09-21


## [0.2.15](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-webvh-v0.2.14...vta-webvh-v0.2.15) — 2026-09-20


## [0.2.14](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-webvh-v0.2.13...vta-webvh-v0.2.14) — 2026-09-18


## [0.2.13](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-webvh-v0.2.12...vta-webvh-v0.2.13) — 2026-09-17


## [0.2.12](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-webvh-v0.2.11...vta-webvh-v0.2.12) — 2026-09-16


## [0.2.11](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-webvh-v0.2.10...vta-webvh-v0.2.11) — 2026-09-16


## [0.2.10](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-webvh-v0.2.9...vta-webvh-v0.2.10) — 2026-09-16


## [0.2.9](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-webvh-v0.2.8...vta-webvh-v0.2.9) — 2026-09-12


## [0.2.8](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-webvh-v0.2.7...vta-webvh-v0.2.8) — 2026-09-10


## [0.2.6](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-webvh-v0.2.5...vta-webvh-v0.2.6) — 2026-09-09


## [0.2.5](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-webvh-v0.2.4...vta-webvh-v0.2.5) — 2026-09-07


## [0.2.4](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-webvh-v0.2.3...vta-webvh-v0.2.4) — 2026-09-07


## [0.2.3](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-webvh-v0.2.2...vta-webvh-v0.2.3) — 2026-09-01


## [0.2.2](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-webvh-v0.2.1...vta-webvh-v0.2.2) — 2026-08-30


### Documentation

- **webvh**: The authenticate alias window has closed ([#1205](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1205))

`webvh_auth.rs` described did-hosting as recognising the historical
  `affinidi.com/webvh/1.0/authenticate` form "via its alias table during the
  migration window", and its test looked forward to "once that alias is dropped
  (Phase 3 cleanup on did-hosting)".

  It was dropped: affinidi-webvh-service #172 removed the alias from the three
  REST acceptors and moved their clients, and #174 moved the witness's DIDComm
  router. The canonical URI is not merely preferred now, it is the only one that
  routes anywhere.

  No behaviour change — this crate has always sent the canonical form. What
  changes is that the assertion is load-bearing rather than forward-looking, and
  a reader is no longer told a fallback exists that does not.



## [0.2.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-webvh-v0.2.0...vta-webvh-v0.2.1) — 2026-08-29


## [0.2.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-webvh-v0.1.14...vta-webvh-v0.2.0) — 2026-08-28


### Fixed

- **vta**: Re-case the extended error codes the Trust Tasks registry moved ([#1122](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1122))

* fix(vta)!: emit the re-cased extended error codes the registry now declares

  trustoverip/dtgwg-trust-tasks-tf#279 re-cased 200 extended error-code local
  parts to lowerCamelCase per SPEC §4.10 rule 4 — only the part after the `:`
  moved, the namespace is unchanged. This service still produced the snake_case
  spellings for 32 of them, so every one of those rejects carried a code the
  registry no longer defines and no conforming consumer can branch on.

  Every site here is an **emitter**: this repo decides what to send, and the
  registry decides what is correct to send, so each moves to the new spelling
  with no compatibility arm. The matcher side — where this repo reads a code a
  peer produced and cannot control that peer's deploy order — is handled
  separately in the following commit.

  Three of the vault emitters build their namespace by interpolation
  (`vault/{verb}:not_found`, `vault/{verb}:version_conflict`,
  `vault/{op}:not_found` in `vault_not_found`, `check_expected_version` and
  `refuse_if_not_active`), so the codes they produce do not appear as literals
  anywhere. Those helpers cover `vault/delete:{notFound,versionConflict}` and the
  `notFound` conflation the three consumer-facing use paths rely on for
  enumeration resistance.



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



## [0.1.14](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-webvh-v0.1.13...vta-webvh-v0.1.14) — 2026-08-26


## [0.1.13](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-webvh-v0.1.12...vta-webvh-v0.1.13) — 2026-08-22


## [0.1.12](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-webvh-v0.1.11...vta-webvh-v0.1.12) — 2026-08-21


## [0.1.11](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-webvh-v0.1.10...vta-webvh-v0.1.11) — 2026-08-20


## [0.1.10](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-webvh-v0.1.9...vta-webvh-v0.1.10) — 2026-08-18


### Fixed

- **webvh**: Read agent-name createdAt in both shapes the host sends ([#999](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/999))

* fix(webvh): read agent-name createdAt in both shapes the host sends

  A DID with at least one agent name could not be listed over DIDComm. The
  whole task failed with `agent-name list response parse error: invalid
  type: string "2026-08-18T08:58:13Z", expected u64`, which reached the
  operator as an internal error from a `set` that had in fact succeeded —
  the name was already in the DID document while the UI reported failure
  and showed an empty registry.

  `AgentNameEntryWire` is documented as the shape of the REST
  `GET /api/dids/{mnemonic}` `agentNames` array, where `createdAt` is Unix
  seconds as a number, and `webvh_didcomm::list_agent_names` reuses it to
  parse the DIDComm listing — where it is not. The published payload
  schema for `did-management/agent-name/list/0.1` types `createdAt` as
  `"string"` with `"format": "date-time"`, and the host projects it that
  way (affinidi-webvh-service, `did-hosting-control/src/messaging.rs`).

  Both producers are right. The same host emits *both* shapes: its DID
  record projection serialises the stored registry (numbers) while the
  list verb answers to the spec (strings), so one shape cannot simply be
  declared wrong. The consumer is the single place that sees both, so the
  wire type now accepts either and normalises to seconds — the VTA relays
  a `u64` outward in the canonical `AgentNameEntry`, so an RFC3339 input
  is converted rather than propagated. A third shape is a genuine contract
  break and still fails, quoting what arrived so it can be told apart from
  an unreachable host (R6.4).

  `chrono` moves from dev-dependencies to dependencies for the conversion.
  It was already in the build graph via `vta-service`.



## [0.1.9](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-webvh-v0.1.8...vta-webvh-v0.1.9) — 2026-08-17


## [0.1.8](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-webvh-v0.1.7...vta-webvh-v0.1.8) — 2026-08-16


## [0.1.7](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-webvh-v0.1.6...vta-webvh-v0.1.7) — 2026-08-16


## [0.1.6](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-webvh-v0.1.5...vta-webvh-v0.1.6) — 2026-08-14


### Added

- **webvh**: Find DIDs a host serves that this VTA has no record of ([#976](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/976))

A DID can exist on a hosting server and nowhere in the VTA that owns it. The
  delete path says so out loud: `delete_did_webvh` calls the host first and, when
  that call fails, logs "continuing local cleanup but DID is now orphaned on the
  daemon" and removes the local record anyway. The host keeps serving a DID whose
  controller has discarded its keys, and nothing since then could tell you.

  Found the hard way: the hosting UI listed a DID, a delegated edit against it was
  refused with `did not found: SCID … not found`, and from the outside that reads
  as lost keys rather than an orphan.

      pnm did-mgmt dids reconcile --server primary

  Read-only, and repairs nothing on purpose — a host-only entry wants removing at
  the host, a local-only entry wants its publish retrying, and neither is safe to
  infer from a list. Naming them is the job.

  **Only the VTA can answer it.** The operator holds no credentials for the
  hosting server; the host has no view of the VTA's records. So the VTA
  authenticates with its own credentials, reads `GET /api/dids?owner=<its own
  DID>`, and compares against its local records.

  Three decisions worth the reviewer's attention:

  - **`owner` is always sent**, though the endpoint allows omitting it. A VTA that
    administers its own host *is* an admin caller, and the host answers an admin
    who names no owner with every DID on the server — reporting every other
    tenant's DID as missing locally.
  - **Matched on the host's slot id, not the DID.** A slot reserved but never
    published to has no DID at all and is exactly as orphaned as one that was.
    Pinned by a test.
  - **Super-admin, and DIDComm-only registrations are refused.** The host has no
    notion of VTA contexts, so its listing cannot be filtered by
    `has_context_access` the way `dids list` filters local records — and scoping
    the *result* instead would hide orphans from everyone, since an orphan has no
    local record to carry a context. The host's listing is REST-only, so against a
    DIDComm-only server this errors rather than returning an empty diff: "nothing
    to report" is the one wrong answer available, because it is the answer an
    operator stops looking after.

  ## The registry cost, stated plainly

  This adds one URI — `vta/webvh/servers/dids/0.1` — that the published registry
  has no spec for, so it lands on **both** drift registers: the per-family census
  in `vtc-service` (spec/vta 36 → 37) and the per-URI
  `UNSPECCED_DISPATCHED_URIS` in this crate, whose own rule reads "author the spec
  upstream — growing the allowlist is the wrong fix".

  It is added knowingly. The spec cannot come first from inside this repo: it
  needs a PR to trustoverip/dtgwg-trust-tasks-tf and a `trust-tasks-rs` release
  before the URI resolves, which is how every entry on that list arrived. The
  disposition is **spec under `vta/`**, recorded in `registry-drift-triage.md`
  beside `servers/{list,register,remove}` and for the same reason: the subject is
  the VTA's own view of a host it uses, and `did-management/did/list/0.1` is the
  host's listing rather than the comparison against local records. The nearest
  sibling shows the way out — `servers/domains/0.1` relays the same host's domain
  view, went upstream as dtgwg-trust-tasks-tf#171, and is on neither list as a
  result.

  The alternatives were weighed and are worse: a REST-only route is unreachable
  from a TSP-transport CLI, and folding this onto `webvh/dids/list/1.0` makes a
  local read do network I/O and grows a response shape most callers never want.

  The `did-hosting-ui` half — the warning beside the delegated-edit button, and
  the hint that names this command when the agent answers "not found" — is
  affinidi/affinidi-webvh-service#163.



## [0.1.5](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-webvh-v0.1.4...vta-webvh-v0.1.5) — 2026-08-13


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


