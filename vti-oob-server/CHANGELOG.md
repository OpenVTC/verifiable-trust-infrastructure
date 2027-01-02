# Changelog

Notable changes to the published crates. Generated from conventional commits by
[git-cliff](https://git-cliff.org) when a release is cut — do not edit by hand.
## [0.44.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-oob-server-v0.44.0...vti-oob-server-v0.44.1) — 2027-01-02


## [0.44.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-oob-server-v0.43.0...vti-oob-server-v0.44.0) — 2027-01-02


### Fixed

- Take the new messaging release, hold approval rules for every version of a task, and bound what a service reads ([#3710](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3710))

* fix!: take the new messaging release, hold approval rules for every version of a task, and bound what a service reads

  This change moves `main` to `affinidi-messaging-sdk` 0.63, `affinidi-tdk` 0.65 and the mediator crates of 0.74.1. With it come clearer limits on what a VTA and a VTC read and keep, approval rules that hold a task in all its versions, and fixes to backups, elections, rooms and key changes.

  The release notes have the steps for operators.

  ## What and why

  **Messaging and documents**
  - Senders that a service knows have places of their own among the messages it handles. When there is no room, a message stays at the mediator and is fetched later.
  - Ids, encoded keys, signatures, lists of keys and sign-in documents have a stated maximum length. The same size applies to a sign-in document on every transport.
  - At most 8 proofs are read on one document, and all of them have to name one signer.
  - A service waits at most 5 seconds when it reads a partner's DID document again. A refusal says that a DID could not be looked up, and the log has the reason.
  - A sender with a `did:scid` is recognised with and without its source.

  **Approval rules**
  - A rule for one version of a task holds every version, and the tasks that do the same. If several rules hold a task, the strictest applies.
  - The passkey routes that the browser uses follow the rules of their tasks.
  - `pnm approvals explain` shows every rule that holds a task.

  **Credentials that others send**
  - A credential counts as a relationship when the holder accepted it: deposited by a client, fetched by the VTA, or issued by a community that the VTA asked to join.

  **Backups and keys**
  - A restored VTA never gives out a key path again. A damaged backup restores as far as it can, and says what is damaged.
  - `keys rotate-seed` and the task `vta/seeds/rotate` are switched off, because a VTA may not start again after a rotation. Imported keys work again in a VTA whose seed was rotated before.

  **Elections**
  - `pnm elections verify` compares the election with the ticket, and says what the board shows of a vote whatever its receipt is worth.
  - The VTA reads the DID documents of the ballot box and the trustees when it takes the ticket.
  - If a vote was sent and its receipt could not be checked yet, the VTA and `pnm` say so.

  **Rooms**
  - A room's profile whose author cannot be looked up is shown as not known yet.

  **Hosted Contexts (`hcp`, off by default)**
  - `hcp/management-client/get`, `set` and `removal-notice` are served in version 0.3, which takes long DIDs.
  - A withdrawn entry is `deleted` in every status. Earlier withdrawals are corrected once.

  **Logs and metrics**
  - Requests are logged and counted under their route. `http_requests_total` now counts.

  **Dependencies**
  - `curve25519-dalek` 4.1.4, the fixed version of the 4.x line (RUSTSEC-2026-0620). The exception for it in `deny.toml` is gone.

  ## Upgrade

  - **Did you ever rotate the seed of this VTA, and has it run without a stop since then?** Do not stop it, not even for this update. Export a backup first (`pnm backup export`), import it into a new VTA (`pnm backup import --move`), and then stop the old one for good.
  - **Backup first.** After you have restored a backup with this version, do not go back to an older one.
  - **Order:** the mediator, the VTA, the VTC, then `pnm`, `cnm` and other clients.
  - **Elections:** update the VTA and the clients that vote together. In an election with trustees, the first vote can be refused once. The VTA says when to try again.
  - **DID documents:** one with more than 64 keys in a list, or more than 8 long ones such as post-quantum keys, is refused. Take old keys out before you update, and do not list more than that afterwards: this version does not stop you.
  - **Approval rules:** if `policy.enforcement` is on, read the section on them in the release notes before you update. A rule may now ask for an approval where it did not before.
  - **Logs and dashboards:** the field `uri=` of the request log is now `route=`, and the label `path` of the VTA's metrics holds the route. Change saved searches, alerts and dashboards.
  - **Communities, groups and contacts** whose credentials nobody deposited in the VTA: deposit the credential once, or add the party to `[notifications] accept_from`.
  - **Code that uses the crates:** raise `affinidi-tdk` and `affinidi-messaging-sdk` in the same step as `vta-sdk`. `CompiledPolicy` of `vta-policy` is a type of its own. `StoredCredential` of `vta-vault` has a new field, `accepted`.

  ## Requirements

  VTI-APV-001, VTI-APV-010, VTI-CTX-036, VTI-CTX-037, VTI-NTF-030, VTI-VOT-011, VTI-VOT-053

  ## Backport

  None from this pull request. `release/fig` gets its own, because the code differs.

  ## Checklist

  - [x] Targets `main` (or is a backport / `release-direct` PR into `release/<name>`)
  - [x] No `version =` edits in any `Cargo.toml`
  - [x] Tests cover the change; `cargo fmt` and `cargo clippy --all-targets -- -D warnings` are clean



## [0.43.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-oob-server-v0.42.0...vti-oob-server-v0.43.0) — 2026-12-31


## [0.42.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-oob-server-v0.41.0...vti-oob-server-v0.42.0) — 2026-12-30


## [0.41.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-oob-server-v0.39.0...vti-oob-server-v0.41.0) — 2026-12-27

### Changed

- No functional change. Moves to the new versions of the workspace crates it depends on.

## [0.39.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-oob-server-v0.38.0...vti-oob-server-v0.39.0) — 2026-12-27


## [0.38.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-oob-server-v0.37.0...vti-oob-server-v0.38.0) — 2026-12-26


### Added

- An optional OIDC provider for wallet sign-in (vti-oidc-provider) ([#3449](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3449))

* docs(oidc): propose an optional OIDC provider for wallet sign-in

  A design note and build plan for an optional sidecar that is an auth/oob relying party on one side and an ordinary OpenID Connect provider on the other, so an existing web app can offer wallet sign-in by configuration alone. Admission is an allow list of DIDs, closed by default; apps receive a pairwise subject and never a verified email.

  The plan breaks the work into steps, each its own commit in this branch: shared-crate prerequisites (inbound cookies, the Ed25519 JWS algorithm name), the provider crate, safe identity linking, conformance, operations, back-channel logout and admission from VTC membership.

- **vti-oob-server**: Serve auth/oob/redeem 0.7 ([#3482](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3482))

The VTC serves `auth/oob/redeem` 0.7 beside 0.2, and the member portal and
  admin console starter speaks 0.7.

  Under 0.7 a request not yet decided is a 202 next step (`resubmit`, naming
  `redeem/0.7`, with a `PendingHint`); a declined or cancelled request is the
  `{state}` response; `reason` is sent only beside `declined`, only as the one
  value 0.7 declares (`notAdministrator`), and only for a decline decided after
  the approver approved. A failed membership re-check at redeem is `declined`
  with no reason; an expired, consumed or lapsed request is `requestExpired`.
  A long poll whose hold ends re-dispatches on what the request became, so a
  deadline passing or an approval landing during the hold is answered by its
  state, never as an internal error.

  0.2's wire is unchanged. `vtc-client` (and so `vtc-mcp` sign-in) still sends
  0.2 for communities that serve only 0.2; moving it needs a version fallback.
  The F.2 register row for redeem stays open until 0.2 is retired.



## [0.37.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-oob-server-v0.36.0...vti-oob-server-v0.37.0) — 2026-12-23


### Added

- Accept level-2 approvals signed for authentication (grant 0.5, approve-response 0.8, decision 0.3) ([#3464](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3464))

At key assurance level 2 or 3 an identity's `assertionMethod` lists only
  attestation keys, which may not sign Trust Task documents (VTI-KEY-081,
  VTI-VTA-009), so a level-2 identity could not sign an approval. The new task
  versions sign approvals with the operational key for `authentication`
  (VTI-KEY-089); this change is the receiving side (VTI-KEY-234, VTI-KEY-235).

  - Pins `auth/oob/grant/0.5`, `auth/oob/respond/0.5`,
    `auth/step-up/approve-response/0.8`, `task-consent/decision/0.3` and
    `vault/sign-trust-task/0.4` (pinned, not yet served).
  - `vta_sdk::trust_task_proof::required_proof_purpose` chooses the purpose by
    version: `assertionMethod` for the earlier versions, `authentication` for the
    new ones; any other version of an approval task is refused by the verifier
    and the signer.
  - The approval verifier refuses a key the signer lists under
    `keyRoles.authenticator`, and, for a signer that separates its keys by role,
    any key not under `keyRoles.operational` (VTI-KEY-234).
  - vti-oob-server serves respond 0.5 carrying grant 0.5 with the same recipient,
    freshness, context and replay checks, and refuses a key acting for someone
    else on every grant version (VTI-KEY-235).
  - The VTC serves respond 0.5, approve-response 0.8 and decision 0.3 and refuses
    a console or portal key on every approval; the VTA dispatches approve-response
    0.8 and decision 0.3, and a step-up hold names both 0.7 and 0.8.
  - `pin` decision evidence is refused for now: no executor outside the vault
    holds a PIN verifier.
  - The vault's `sign-trust-task` 0.1/0.2 path refuses an approval signed for
    `authentication` for every principal until 0.4 with its per-document user
    verification is served (VTI-KEY-089).



### Fixed

- **vti-oob-server**: Tell a decline reason only after the approver approved ([#3477](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3477))

A console sign-in told the browser that started it why an identity was
  refused ("notAnAdmin") as soon as that identity proved its DID at prove,
  before the person had seen the requester and sameNetwork signals or
  approved anything. Relaying a console QR code to a chosen person showed
  whether they were a member but not an administrator (VTI-OPS-035;
  auth/oob CONVENTIONS §5 rule 7; redeem 0.7 service item 3b).

  - vti-oob-server: a decline reason reaches the starter only for a decline
    decided after the approver approved (an approving grant at respond, or
    redeem's re-check). A told refusal at prove is a plain refusal, and
    decline_telling drops any starter reason not made from the identified
    state, for every host.
  - The wallet's prove and respond notAuthorized are generic: no details and
    no host message; the reason stays in the audit row and the log.
  - vtc-service: prove checks membership only; the administrator check runs
    at an approving respond and again at redeem, both audited. The told value
    is notAdministrator, and the console says "This identity is not an
    administrator of this community."
  - redeem 0.2 still carries details.reason on declined, as dtgwg-vti-spec's
    register records, until browsers move to redeem 0.7.

- **vti-oob-server**: Hold refused auth/oob proves to a floor and read a key-role node's keys by role only ([#3473](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3473))

Two weaknesses every host of the shared crates inherited, found reviewing
  did-hosting's move onto vti-oob-server.



## [0.36.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-oob-server-v0.35.0...vti-oob-server-v0.36.0) — 2026-12-20


### Added

- **vti-oob-server**: Serve auth/oob claim 0.4 and prove 0.6 so a level-2 community answers wallet sign-in (VTI-KEY-087) ([#3417](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3417))

## What

  Wallet sign-in for a community at key assurance level 2. The VTC now serves the **operational exchange** of `auth/oob/*` beside the **attested** one it already served:

  | Exchange | Wallet sends | How step 1 and step 2 are signed | Served |
  |---|---|---|---|
  | Operational (new) | `claim/0.4`, `prove/0.6` (carrying `identify/0.2`), `respond/0.4` (carrying `grant/0.4`) | a key listed under `authentication`, `proofPurpose: authentication`, addressed to the lock key `K_a` | every level |
  | Attested | `claim/0.2`, `prove/0.3` (carrying `identify/0.1`), `respond/0.3` (carrying `grant/0.3`) | `assertionMethod` | level 1 only |

  The browser's tasks (`request/0.2`, `redeem/0.2`, `cancel/0.1`) and the portal are unchanged. `purpose` stays `login`. `deviceEnrol` (4-digit match numbers, an ACL entry at redeem) belongs to a VTA acting as the service and is out of scope here.

  ## Why

  VTI-KEY-087 / VTI-KEY-088 (vti-spec #192, trust-tasks-tf #1595; divergence-register row *observed 2026-12-16*). A level-2 community holds no `attestation` key in the service process. Until now `Issuer::sign_attested_response` refused every step 1/2 response with a 503, so members of a level-2 community could never sign in with a wallet. This blocks new VTCs defaulting to level 2.

  ## How

  **`vti-oob-server` (breaking):**
  - `OobHost::sign_step(response, StepProof)` replaces `sign_step(response)`. `StepProof` (`#[non_exhaustive]`) is `Attestation` or `Authentication`.
  - New `OobHost::serves_attested_steps()`. When it is `false`, `claim/0.2` and `prove/0.3` are refused with `unsupportedVersion` before anything is read or changed. The refusal names the versions that are served.
  - `respond` and `cancel` replies are signed with the proof of the request's last step, or for `authentication` once the attested exchange is not served (VTI-KEY-081).
  - `respond` accepts only the grant version that its `prove` offered (CONVENTIONS 0.2 §5 rules 3a/3b). Otherwise it answers `notAuthorized` and the request declines.
  - A `grant/0.4` must carry `purpose` equal to the request's purpose (respond/0.4 item 3, `contextMismatch`). A login `grant/0.4` must have `sessionEndsAt` and must not have `aclScope`.
  - `OobRequest` gains `step_proof` and `grant_type` (serde-defaulted, so rows already stored still load).



### Fixed

- **vti-oob-server**: Name what a refused respond/0.3 is answered by; document in-flight upgrade (VTI-KEY-087) ([#3426](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3426))

Follow-up to #3417 (VTI-KEY-087 / VTI-KEY-088). Fixes the LOW items left by its re-review.

  ## Changes

  1. **respond/0.3 refusal message** (`vti-oob-server/src/tasks.rs`). When a request was identified with `prove/0.6` and a level-1 service gets a `respond/0.3` for it, the refusal used to say the service "answers only claim/0.4, prove/0.6 and respond/0.4". That is wrong at level 1, which does serve `respond/0.3`. A new `unsupported_for_request` refusal now says the request was identified with `prove/0.6`, so only `respond/0.4` carrying `grant/0.4` answers it (CONVENTIONS 0.2 §5 rules 3a and 3b). The level-2 refusal is unchanged and accurate. `respond_0_3_is_refused_as_unsupported_after_prove_0_6_and_at_level_2` now checks the message in both cases.
  2. **In-flight requests across a level-1 to level-2 upgrade fail closed.** `serves_attested_steps` is asked on every attested step. So a request claimed with `claim/0.2` at level 1 behaves like this once the service is at level 2:
     - its `prove/0.3` or `respond/0.3` is refused as `unsupportedVersion`, and the request stays as it was until it expires;
     - its `prove/0.6` or `respond/0.4` counts as the other exchange: refused with `notAuthorized`, and the request is declined.

     Such a request is never accepted, and the wallet starts sign-in again. This is now documented in `tasks.rs`, `vtc-service/src/trust_tasks/oob_tasks.rs` and `docs/03-vtc/website-and-admin.md`, and the new test `an_attested_request_in_flight_across_an_upgrade_to_level_2_fails_closed` covers both the claimed and the identified case.
  3. **Stale wording.** The `refuse_unserved` doc, `oob_tasks.rs` (module doc and `serves_attested_steps`) and the portal guide named only `claim/0.2` and `prove/0.3` as refused at level 2. They now name `respond/0.3` too, and the guide lists the versions served. Also fixed:
     - the doc of `Signer::sign_attested_response` now says it covers the attested exchange's steps only;
     - the guide's `grantId` line now says `grant/0.3` or `grant/0.4`;
     - a "see below" that should have been "see above".
  4. **Dead branch** (`vta-service/src/operations/vault/oob_sign_in.rs`). `IdentifyFields.digits` was always `&[2]`, so the "two or four digits" branch could never run. The field is removed and the check is now `len() == 2`. Behaviour and the error message are unchanged.

  No public API change.

  ## Checks
  - `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`
  - `cargo nextest run -p vti-oob-server`, `-p vtc-service -p vtc-client`, `--workspace --exclude vtc-service --exclude vtc-client`, plus the doc tests
  - `python3 scripts/check-docs.py`

  Local results: vti-oob-server 30/30, vtc-service + vtc-client 4270 passed (1 skipped), workspace 10400 passed with 2 timeouts under load. Rerun on their own: `vta-backup every_backed_up_keyspace_survives_a_round_trip` passed (226 s). `vta-service every_consequential_task_records_an_audit_entry` hit the 300 s nextest timeout again with the workspace feature set, but passed in 22 s with `cargo test -p vta-service --lib`. These changes don't touch either test.



## [0.35.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-oob-server-v0.33.0...vti-oob-server-v0.35.0) — 2026-12-18


## [0.33.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-oob-server-v0.31.0...vti-oob-server-v0.33.0) — 2026-12-17


### Added

- **vta-sdk**: Verify Trust Task proof sets, all or nothing (trust-tasks-rs 0.47, messaging-sdk 0.57) ([#3377](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3377))

* chore(deps): trust-tasks-rs 0.47 / trust-tasks-proof 0.49 and did-common 0.6.6

  TrustTask.proof is now a ProofOrSet (framework SPEC §4.7.4). Signers wrap
  their one proof with .into(); the messaging/account/update document is
  built as JSON, since its payload type is the messaging SDK's and is
  generated for that SDK's own trust-tasks-rs.

  affinidi-did-common 0.6.6 brings posture::crypto_posture, which the
  proof-set verifier reads.



## [0.31.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-oob-server-v0.30.0...vti-oob-server-v0.31.0) — 2026-12-16


## [0.30.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-oob-server-v0.29.0...vti-oob-server-v0.30.0) — 2026-12-15


## [0.29.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-oob-server-v0.28.0...vti-oob-server-v0.29.0) — 2026-12-14


### Changed

- Affinidi-did-webs 0.17; drop chrono from vta-sdk and vti-common ([#3282](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3282))

* refactor!: affinidi-did-webs 0.17; drop chrono from vta-sdk and vti-common

  Moves the did:webs stack to affinidi-did-webs 0.17 (affinidi-keri 0.11,
  did-scid 0.8, affinidi-did-resolver-cache-sdk 0.11.1) and affinidi-vc 0.4,
  and removes chrono from vta-sdk and vti-common, so a consumer of those two
  (webvh-service, trust-registry) no longer needs the RUSTSEC-2026-0543 ignore
  on VTI's account. Time is std `SystemTime` / `Duration` and the first-party
  `affinidi-time` crate.

  affinidi-tdk stays at 0.55: 0.56 changes only the optional did-webs / did-scid
  dependencies VTI does not enable, and test-mediator 0.62 (a dev-dependency)
  needs ^0.55, so 0.56 would put two affinidi-tdk copies in the graph. VTI takes
  did-webs 0.17 directly; every crate above resolves to one copy, with no new
  cargo-deny skip. deploy/nitro/enclave-proxy moves with it.

  Wire formats are unchanged:
  - Trust Task `issuedAt` / `expiresAt` and every `_secs` stamp keep whole
    seconds with `Z`; serde timestamps keep chrono's form (`Z`, 0/3/6/9
    fractional digits).
  - Audit chain digests, checkpoint signatures, audit storage keys and the
    audit-log `recordedAt` keep chrono's `to_rfc3339` form (`+00:00`), so
    existing chains and checkpoints verify unchanged.
  - Response bodies built with `json!` (chunked backup and HCP transfer,
    room blob targets, website uploads, the MCP bridge's `retryAfter`) write
    RFC 3339, never `SystemTime`'s own serde form.
  - Expiry, freshness and window checks compare instants and refuse on
    overflow (fail closed): card and statement windows, auth retry windows,
    provisioning credential and request validity, the acceptance window,
    presigned-URL reuse, idempotency grace.

  Behaviour changes:
  - Timestamps are parsed as strict RFC 3339: chrono's lenient forms (a space
    for `T`) are refused. An HTTP-date `Retry-After` is read by a std parser
    (IMF-fixdate and `+hhmm` offsets; RFC 850 and asctime forms are refused).
  - A timestamp past year 9999 cannot be written: where a request states one,
    it is refused (`BadIssuedAt`, `Validation`) instead of formatted as
    `+10000-…`.
  - `VtaError::Unavailable` / `RateLimited` and `TaskConsentError::Expired`
    display their instant as RFC 3339 instead of chrono's `… UTC` form.
  - provision/integration refuses a `vcValiditySeconds` that is not positive
    rather than issuing an already-expired credential, and the VTA's
    `--vc-validity-hours` refuses one that is not positive and finite.

  Breaking API changes (vta-sdk, vti-common and the crates on them):
  - Every `chrono::DateTime<Utc>` in a public type, field or signature is
    `std::time::SystemTime`; every `chrono::Duration` is `std::time::Duration`.
    This includes the SDK's wire and client types, `VtaError::Unavailable` /
    `RateLimited` (`retry_after`), `TaskConsentError::Expired`,
    `vetting::card::{MAX_CARD_VALIDITY, CLOCK_SKEW}`,
    `vetting::max_statement_age` / `parse_iso8601_duration`,
    `provision_integration::{DEFAULT_VALIDITY, VtaAuthorizationParams::with_validity}`,
    `ProvisionRequestBuilder::validity`, `BootstrapRequest::sign`,
    `verify_template_bootstrap`, vti-common's `trust_task::ACCEPTANCE_WINDOW`,
    `AcceptanceWindow { max_age, clock_skew, expiry_horizon }`,
    `acceptance::retain_until`, `IdempotencyStore::claim_retained`'s grace,
    `blob_store` presigned requests, the telemetry filter and the backup
    bundle records.
  - `vta_sdk::tt_time`: `to_chrono`, `to_naive_date` and `to_rfc3339_date` are
    gone; `to_timestamp` / `stamp` take `impl Into<SystemTime>`; new
    `rfc3339_secs`, `stamp_secs`, `now_rfc3339_secs`, `rfc3339_offset`,
    `now_rfc3339_offset`, `truncate_to_seconds` and `parse_http_date`.
  - `vti_common::backup_transfer::sweeper::RETENTION_DURATION_HOURS` is `u64`.
  - vta-sdk's `vetting` feature still pulls chrono through dtg-credentials 0.18,
    whose API is chrono's; it is used only at that boundary. vti-common's
    `policy` (regorus) and `blob-s3` / `blob-gcs` (object_store) features pull it
    through those crates.
  - vta-audit, vti-trust-task-server, vti-oob-server, vta-test-support and
    vta-webvh drop chrono too. The other crates keep it internally and convert
    at the SDK boundary.



## [0.28.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-oob-server-v0.27.0...vti-oob-server-v0.28.0) — 2026-12-13


## [0.27.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-oob-server-v0.26.0...vti-oob-server-v0.27.0) — 2026-12-12


## [0.26.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-oob-server-v0.25.0...vti-oob-server-v0.26.0) — 2026-12-08


## [0.25.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-oob-server-v0.24.0...vti-oob-server-v0.25.0) — 2026-12-06


## [0.24.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-oob-server-v0.23.0...vti-oob-server-v0.24.0) — 2026-12-05


### Added

- **specs**: Pin the latest trust task versions ([#3024](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3024))

Re-resolve every pin against https://trusttasks.org and pin the newer
  versions of tasks VTI already speaks.

  - Drafts changed in place, re-pinned: the auth/oob request, claim,
    identify, prove, respond, grant and redeem versions served now,
    auth/step-up/approve-request 0.5, push/register 0.2, rooms/keys/list
    0.2 and rooms/records/put 0.1-0.5 (deprecation notes only), and
    rooms/{epoch,keys}/chain 0.3, whose EpochFloorAuthority text adds the
    notAhead check and states that its recipient and age are not checked.
    The key holder already does all three (room_group::verify_floor_authority).
  - Newly pinned beside the versions served: auth/oob claim 0.3, grant 0.4,
    identify 0.2, prove 0.4, redeem 0.3, request 0.3 and respond 0.4 (device
    enrolment, 4-digit match numbers); auth/step-up/approve-request 0.6;
    push/register 0.3 (selfControl); rooms/records/put 0.6 (2 MiB request
    documents); vta/did-templates/{create,get,list,update} 3.2 (keyRoles,
    schemaVersion 3). None is served or sent yet; the versions still
    served carry allow(deprecated) with the reason.
  - vta-sdk: room_list asks rooms/keys/list 0.3, falling back to 0.2 at a
    VTA without it, and answers the 0.3 response (readMarker under
    includePersonal).
  - vti-rooms holds an open record's members to put 0.6's schema, whose
    members are 0.5's.

  Not pinned: vta/webvh/dids/rotate-keys 2.0 and update 2.1, retired in the
  registry in favour of vta/dids/keys/rotate and vta/dids/update.



## [0.23.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-oob-server-v0.21.0...vti-oob-server-v0.23.0) — 2026-12-03


## [0.21.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-oob-server-v0.20.0...vti-oob-server-v0.21.0) — 2026-12-02


## [0.20.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-oob-server-v0.18.0...vti-oob-server-v0.20.0) — 2026-12-01


## [0.18.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-oob-server-v0.17.0...vti-oob-server-v0.18.0) — 2026-12-01


## [0.17.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-oob-server-v0.16.0...vti-oob-server-v0.17.0) — 2026-11-28


## [0.16.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-oob-server-v0.12.0...vti-oob-server-v0.16.0) — 2026-11-24


## [0.12.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-oob-server-v0.10.0...vti-oob-server-v0.12.0) — 2026-11-15


## [0.10.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-oob-server-v0.9.0...vti-oob-server-v0.10.0) — 2026-11-14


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



## [0.9.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-oob-server-v0.8.0...vti-oob-server-v0.9.0) — 2026-11-12


## [0.8.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-oob-server-v0.7.0...vti-oob-server-v0.8.0) — 2026-11-10


## [0.7.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-oob-server-v0.6.0...vti-oob-server-v0.7.0) — 2026-11-09


## [0.6.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-oob-server-v0.1.0...vti-oob-server-v0.6.0) — 2026-11-04


## [0.1.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/releases/tag/vti-oob-server-v0.1.0) — 2026-11-04


### Changed

- **vtc-service**: Wallet sign-in (auth/oob/*) as the vti-oob-server crate ([#2425](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2425))

* refactor(vtc-service): wallet sign-in (auth/oob/*) as the vti-oob-server crate

  The auth/oob key-grant flow (a wallet approving a browser's key K_b)
  moves out of vtc-service into a new workspace crate, so the VTN service
  can serve the same flow instead of a copy.

  The crate owns the request store and compare-and-set, the claim and
  decision clocks, the redeem long poll and its caps, the did:key precheck
  (T21), the carried-document checks (T7, T15) and the check order of
  request, claim, prove, respond, redeem and cancel. A host implements
  OobHost: records keyspace, DID, origin and name, step signer,
  carried-proof verifiers, accepted-id record, a per-audience gate at three
  fixed points, signingScope, audit, and redeem's completion. Audiences
  are the host's associated type, and the default is never stored or
  signed, so VTC rows and signatures are byte for byte unchanged. The
  generic half of delegated signing (scope match, exclusions, record,
  armed over the host's row and liveness) moves too.

  vtc-service keeps SessionAudience, the member and admin gates,
  PORTAL_SIGNING_SCOPE, the audit events, session and cookie minting, its
  delegation row, the session liveness check, and the DID-document checks.
  Behaviour is unchanged. Every existing test passes unmodified.


