# Changelog

Notable changes to the published crates. Generated from conventional commits by
[git-cliff](https://git-cliff.org) when a release is cut — do not edit by hand.
## [0.79.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.79.0...vta-keys-v0.79.1) — 2027-01-02


## [0.79.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.78.0...vta-keys-v0.79.0) — 2027-01-02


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



## [0.78.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.77.0...vta-keys-v0.78.0) — 2026-12-31


## [0.77.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.76.0...vta-keys-v0.77.0) — 2026-12-30


### Fixed

- Hold DID and key changes, passkeys and rooms to the rights of the entry ([#3606](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3606))

* fix(vta-sdk): refuse a key its DID document marks as revoked or expired

  A key that a DID document marks as `revoked`, or gives an `expires` that has
  passed, verifies no proof (VTI-KEY-127), whatever `created` the proof states
  (VTI-KEY-135). `authorised_method` refuses it although the document lists it
  under the proof's purpose. This is a security fix.

  Any `revoked` counts, one still to come or not a time included, and so does
  an `expires` that is not a time. Such a key does not count among
  the algorithms an identity publishes either (VTI-KEY-222).



## [0.76.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.75.0...vta-keys-v0.76.0) — 2026-12-29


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

  For operators: with the VTA stopped, run `vta keys check` and
  `vta did-mgmt dids check-logs` after the update. docs/02-vta/did-webvh-update.md
  says what to do with each finding.



## [0.75.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.74.0...vta-keys-v0.75.0) — 2026-12-27

### Changed

- No functional change. Moves to the new versions of the workspace crates it depends on.

## [0.74.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.73.0...vta-keys-v0.74.0) — 2026-12-27


### Added

- **vta-sdk**: Add the mlkem1024p384 key type ([#3495](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3495))

* feat(vta-sdk): add the mlkem1024p384 key type

  Adds KeyType::MlKem1024P384, the JOSE HPKE-10-KE (MLKEM1024-P384)
  post-quantum hybrid key-agreement key of keys/_shared/0.6.

  - No multicodec exists for it: both prefixes are empty and the key is never
    chosen by prefix (`from_public_multibase` skips empty-prefix types). Both
    halves are `u` + unpadded base64url: the public key (1,665 bytes) and the
    32-byte seed.
  - Listed from keys/_shared/0.6; the older `listed_before_*` helpers exclude it.
  - Bundle loaders skip the key with a warning, as for any type without a
    loader, so the other keys in a bundle still load; loading it directly, or
    as a verifier key, is refused. No derivation, custody or DID publication
    yet.



## [0.73.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.72.0...vta-keys-v0.73.0) — 2026-12-26


### Fixed

- **vta-service**: Refuse a non-admin's primary-DID change and a key copied across contexts ([#3485](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3485))

Two holes in DID creation, both found reviewing #3476.

  A context's primary DID is set only by an administrator (VTI-CTX-028).
  `webvh/dids/create` defaulted `setPrimary` to true and checked only the
  node-identity case, so any `key-mint` holder could repoint the primary DID of
  any context it reached; `did:webs` create honoured an explicit `setPrimary`
  the same way. Both now call `require_primary_authority` (administrator within
  act scope) before anything is minted; a refusal is audited as
  `context.primary_did_denied` with `security_alert` and names the fix
  (`--no-primary`, then `pnm contexts update-did`). The creator's `did:key`
  path through `vta/contexts/update-did` is unchanged.

  A key is recorded again only in its own context (custody rule 9,
  `check_key_of_context` / `require_key_of_context`). A caller-named
  `signingKeyId` / `kaKeyId` must belong to the target context and, if derived,
  lie on a path that context owns (the deepest base strictly above it); it is
  also held to the entry's `allowed_keys` (`require_key_nameable`). Release and
  export (`release_key_secret`) apply the same owner test to every derived
  record, closing a child's key copied into its parent, which rule 6 passed.
  The owner test reads contexts through a strict listing that refuses, audited,
  when any context row is unreadable; a release lists contexts once.



## [0.72.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.71.0...vta-keys-v0.72.0) — 2026-12-23


### Fixed

- **vta-service**: Resume a part-finished room retirement on its own ([#3447](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3447))

A `rooms/owner/retire/0.1` retirement interrupted after its durable record
  (VTI-VTA-021) is now resumed by `room_list_delivery`'s sweep, the single retry
  owner: the final revocation list is signed once, retained and delivered to every
  host the record names, then the room's DID is deactivated, its watches stopped and
  its keys retired, in that order. Each step runs only while the record lacks it,
  so nothing is signed twice, and room keys are used only under a RetirementPass.

  - A host's delivery is retained before deactivation; a retain failure no longer
    stops the retirement silently. A host past the 64-host cap whose retain fails
    is answered `unreachable` (not sent, nothing carries it on, repeat naming it),
    and a repeat of a complete retirement answers from the record and is audited.
  - An undecryptable seed generation is a key-derivation failure (vta-keys
    `seeds::UndecryptableSeedGeneration`), so a deactivation that cannot be signed
    is held back (Refused) with a security alert rather than retried as a store
    failure. REST routes that derive keys now answer such a failure with 400
    instead of 500; Trust Task callers still see `internalError`.



## [0.71.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.70.0...vta-keys-v0.71.0) — 2026-12-20


## [0.70.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.68.0...vta-keys-v0.70.0) — 2026-12-18


## [0.68.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.67.0...vta-keys-v0.68.0) — 2026-12-17


## [0.67.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.66.0...vta-keys-v0.67.0) — 2026-12-17


## [0.66.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.65.0...vta-keys-v0.66.0) — 2026-12-16


### Added

- **sealed-transfer**: Trust Tasks carry the v3 ML-KEM-1024 recipient key ([#3327](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3327))

The follow-ups to sealed transfer v3 (#3270, trust-tasks-tf #1558): every
  Trust Task that names a sealed-transfer recipient now carries an ML-KEM-1024
  key at its new version, so v3 is reachable end to end.

  - provision/integration/0.5: the holder's VP carries `mlKem1024Key` under its
    proof; the VTA seals v3 to it, and the holder refuses any other version. A
    VP naming both `kemKey` and `mlKem1024Key` is refused.
  - vta/attestation/mnemonic-export/1.3: a request may carry `mlKem1024Key`
    (at most one KEM key); the seed is sealed v3 to it.
  - keys/import-wrapping-key/0.3: the wrapping key publishes `mlKem1024Key`
    beside `kemKey`; the custodian opens v1, v2 and v3. Producers seal v3 when
    it is present (`Recipient::for_published_key`), and the DidSigned v3
    assertion binds the wrapping key's ML-KEM key.
  - vtc/storage/credentials/recipient/0.4: the community publishes an
    ML-KEM-1024 key derived from its signing seed and opens v3 blocks; `cnm`
    asks 0.4, then 0.3, then 0.2.
  - `RequestedSuite::V3`, and v3 in `open_bundle_by_version`.
  - `--suite v1|v2|v3` on `vta`/`pnm bootstrap provision-request` and
    `bootstrap request` (`cnm` too); `ProvisionRequestBuilder::sealed_transfer_v3`.
    Requests stay v2 by default: v3 is opt-in.
  - `[crypto] min_sealed_transfer_version = 3` is accepted, with a boot warning
    naming what it refuses (every external credential among them: no DID
    publishes an ML-KEM-1024 key to seal to).
  - Docs: the floor (security model, post-quantum design note), the suite
    choice in provision-integration, and the VTC note on storage credentials:
    the floor that matters for a `vta` config is the community's VTA's, which
    at 2 refuses a community whose DID publishes no X-Wing key.



## [0.65.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.64.0...vta-keys-v0.65.0) — 2026-12-15


### Added

- **dids**: Advertise the hybrid post-quantum DIDComm profile on the VTA's own DID ([#3311](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3311))

The VTA's own DID now advertises `didcomm/v2;env=pq-hybrid` (keeping
  `didcomm/v2`) exactly when it is safe: `[crypto] pq_hybrid_didcomm` is on,
  the document lists an ML-KEM-1024 key in keyAgreement, and the VTA holds
  every such key's secret. It is managed on every `vta/dids/keys/add` and
  `vta/dids/update` entry of the own key-role identity and never added to a
  DID whose DIDComm someone else receives. Nothing is republished
  automatically: an identity already carrying an ML-KEM key gains the profile
  at its next update.

  Boot loads the own ML-KEM-1024 key-agreement secrets through key custody
  (`load_own_ml_kem_secrets`, `RecordKey::ml_kem_1024_secret`) and the
  messaging session copies them as optional secrets; a `keys/add` of one to
  the own identity installs it into every holder when it applies. The
  key-role `vta/dids/update` now publishes the plan's own document, as
  `keys/add` does.

  `pq_hybrid_didcomm` defaults to off: a 0.63 mediator reads a forwarded
  envelope's header before storing it for a local recipient and rejects
  `ECDH-1PU+MLKEM1024+A256KW` (its didcomm 0.17.2 knows only the 768
  authcrypt alg). Turn it on once the VTA's mediator is 0.64 or later.

- **keys**: ML-KEM-1024 key-agreement keys ([#3265](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3265))

* feat(keys)!: ML-KEM-1024 key-agreement keys

  Add KeyType::MlKem1024 (FIPS 203), derived from the full 64-byte HMAC-SHA512
  output under `ml-kem-1024-key-derivation`. An ML-KEM key only agrees keys:
  the messaging role admits it beside X25519, a second (non-`ka`) template
  key-agreement slot may name it, and it never signs.

  Pin the Trust Task versions over keys/_shared/0.4 (keys list/0.5,
  create/0.4, import/0.5, show/0.4, set-exportability/0.4, export-secret/0.4;
  vta/dids create/1.4, keys/list/1.2, keys/add/1.4, update/1.3,
  keys/rotate/1.3, upgrade/1.3; vta/did-templates 3.4). Earlier versions
  leave such a key out, answer it absent or refuse it. The SDK client asks
  the newest version first and falls back. Add `didcomm_service_post_quantum`
  for the `didcomm/v2;env=pq-hybrid` accept profile, and `--key-type
  mlkem1024` to the CLIs.

  affinidi-tdk-rs is patched to a git rev until its ML-KEM-1024 release.



## [0.64.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.63.0...vta-keys-v0.64.0) — 2026-12-14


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



## [0.63.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.62.0...vta-keys-v0.63.0) — 2026-12-13


## [0.62.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.61.0...vta-keys-v0.62.0) — 2026-12-12


### Added

- **keys**: ML-DSA-87 keys, keys/* over keys/_shared/0.3 and keys/sign-document/0.3 with mldsa87-jcs-2024 ([#3223](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3223))

Pin the Trust Task versions tt-tf #1531 published for ML-DSA-87 and the
  mldsa87-jcs-2024 suite, beside the versions they supersede, and serve them:

  - keys/{create,show,set-exportability,export-secret,sign,sign-jws,
    sign-document}/0.3, keys/{import,list}/0.4
  - vta/dids/create/1.3, and vta/did-templates/{create,get,list,update}/3.3
  - vta/dids/keys/*, recover, update and upgrade at their new versions are
    pinned but not served: no version of them has a handler yet.

  A version that cannot name mldsa87 never answers with it:

  - keys/list < 0.4 leaves an mldsa87 key out.
  - keys/show < 0.3 answers it absent.
  - keys/export-secret and keys/set-exportability < 0.3 refuse it as not found
    before acting.
  - keys/sign-jws and keys/sign-document < 0.3 refuse it keyTypeUnsupported.
  - vta/dids/create/1.2 refuses an mldsa87 layout with unsupportedKeyType.
  - vta/did-templates < 3.3 neither accepts nor returns a template naming
    mldsa87.

- **signing**: Sign and verify with ML-DSA; keys/sign and keys/sign-jws accept ML-DSA-44/65 keys ([#3220](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3220))

vta-signing gains ML-DSA (FIPS 204) for all three parameter sets:
  Algorithm::MlDsa44/65/87 (JOSE names ML-DSA-44/65/87, RFC 9964),
  PublicKey::MlDsa44/65/87 (length-checked, multicodec 0x1210/0x1211/0x1212),
  and SigningSecret::ml_dsa_from_seed, holding the 32-byte FIPS 204 seed in
  zeroizing memory and expanding it per signature. Signatures are pure
  ML-DSA, empty context, deterministic, as RFC 9964 specifies for a JWS.
  JWS prepare/finish/verify take the alg from the key; verify_jws refuses a
  header naming another parameter set or family before any signature work.
  Over RustCrypto ml-dsa 0.1.1, the version the TDK already resolves, with
  default features off (no RNG, no PKCS#8).

  The signing oracle signs with ML-DSA-44 and ML-DSA-65 keys the VTA derives:
  SignAlgorithm gains MlDsa44/MlDsa65 (wire "ML-DSA-44"/"ML-DSA-65", the
  values the pinned keys/sign 0.1/0.2 and keys/sign-jws schemas list), with
  SignAlgorithm::for_key_type as the one key-to-algorithm rule used by
  sign_payload_recorded's three origin checks and protocol_signing_key.
  RecordKey::sign_message signs from the same domain-separated seed the
  record's published key is derived from (one label table in derivation.rs),
  so the two cannot disagree. The role-key use gate and every other check of
  the chokepoint run unchanged. keys/sign-csr and keys/sign-document still
  refuse an ML-DSA key (keyTypeUnsupported); keys/sign-sshsig stays
  EdDSA/ES256. ML-DSA-87 has no SignAlgorithm or KeyType variant: no pinned
  keys/* schema names it, so the VTA would refuse its own response.

- **sealed-transfer**: Trust Tasks carry the post-quantum v2 recipient key ([#3184](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3184))

* feat(sealed-transfer): Trust Tasks carry the post-quantum v2 recipient key

  Pins provision/integration/0.4, vta/attestation/mnemonic-export/1.2,
  keys/import-wrapping-key/0.2, keys/import/0.3 and
  vtc/storage/credentials/recipient/0.2 from trustoverip/dtgwg-trust-tasks-tf#1518's
  branch, and serves the VTA's four:

  - provision/integration/0.4: the holder's VP carries kemKey (derived from its
    seed), the VTA seals v2 to it, and the holder refuses a v1 bundle.
  - vta/attestation/mnemonic-export/1.2: a kemKey is sealed v2 to.
  - keys/import-wrapping-key/0.2: an X-Wing key pair is generated with every
    wrapping key and held like its private half; every opener opens v1 or v2
    by the armor's version, and clients seal v2 when kemKey is present.
  - keys/import/0.3: served without privateKeyJwe; 0.1/0.2 and their JWE
    opener stay until they are unpinned.



### Security

- **vta-sdk**: Key records carry the purpose the VTA minted them for (VTI-KEY-021) ([#3205](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3205))

A KeyRecord said how a key was made and where it lives, never what it is
  for, so the VTA could not tell a DID's verification-method key from a
  free-standing admin credential ([#3198](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3198)). VTI-KEY-021: "A key authorized for
  one purpose MUST NOT be used for another."

  KeyRecord gains `purpose: Option<KeyPurpose>` (didVerificationMethod,
  didUpdate, adminCredential, didKeyIdentity, freeStanding), set by the VTA on
  the path that creates the key and never taken from a caller:
  `save_key_record` and `derive_and_store_did_key` / `KeyEngine::did_key` take
  the purpose; keys/create and keys/import write freeStanding; DID mints and
  updates write didVerificationMethod, pre-rotation and next keys didUpdate;
  provision-integration's admin mint writes adminCredential and its
  integration did:key didKeyIdentity; a committed did:webs next key becomes a
  verification method.

  Storage only: the keys/_shared KeyRecord has no such member
  (additionalProperties: false), so wire_record strips it beside
  owner_handle. It survives keys/rename, which a DID URL id does not.

  Records written before this are backfilled at boot from the id the VTA
  stored them under (a DID URL other than a did:key's own is that DID's key:
  keys/create, import and rename refuse such ids); `effective_purpose` reads
  the same inference until then. A did:key:<mb>#<mb> record stays unmarked.

- **keys**: Free-standing key names are unique per owner (VTI-B084) ([#3173](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3173))

* security(keys)!: free-standing key names are unique per owner (VTI-B084)

  keys/_shared/0.2 CONVENTIONS §6, served as keys/{create,import,show,rename,
  revoke,set-exportability,export-secret,sign,sign-sshsig,sign-jws,sign-csr,
  sign-document}/0.2 and keys/list/0.3 beside the earlier versions.

  - A key created or imported is stored in the authenticated caller's owner
    namespace, so another owner's name no longer refuses it, and
    keys:alreadyExists speaks only of the caller's own names.
  - A bare keyId resolves in the caller's namespace and nowhere else; keyOwner
    names another owner's; a DID URL names its key on its own (keyOwner beside
    it is keys:invalidArgument).
  - On every 0.2 door a key out of reach is answered exactly as an absent one
    (keys:notFound; keys/show answers key: null).
  - An owner's namespace moves with its ACL entry on acl/swap-key and on a
    hand-off rollover.
  - At boot, records written before owner namespaces are attributed to the
    creator the audit log names, else to the VTA (idempotent, marked done).
  - SDK: KeyRef (keyId + optional keyOwner), KeyRecord.owner, the 0.2 / 0.3
    URIs, retry-safety rows, keys:alreadyExists read as Conflict. CLIs: --owner.

  Pins are from the merged specification (trustoverip/dtgwg-trust-tasks-tf#1516).



## [0.61.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.60.0...vta-keys-v0.61.0) — 2026-12-08


### Changed

- **vta-keys**: The signing oracle signs inside key custody ([#3141](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3141))

Slice 8 of the key engine (post-quantum design note, section 5.8.1:
  signing in the engine). The signing oracle, sign_payload_bytes, used to
  build signing secrets itself. It took an imported key's bytes from the
  engine, and a derived key's Ed25519 seed or P-256 scalar from its
  RecordKey. Both now sign where the key lives:

  - RecordKey::sign_message signs with the record's key, EdDSA or ES256
    as its key type says, and refuses any other type.
  - KeyEngine::sign_with_imported unwraps an imported key and signs with
    it, zeroizing the secret before it returns.

  The oracle keeps every gate, its compatibility check between algorithm
  and key type, and its audit row. Only the signature comes back to it.

  Still to move: holder_keys (SD-JWT and mdoc), did:webs and did:webvh,
  and the VTA's own secrets resolver. Each builds a signer object that a
  foreign library requires, so each needs that library's signer trait
  backed by the engine.

  New test: a_record_key_signs_with_its_own_key_and_type.

- **vta-service**: AppState holds the key engine, not the seed store ([#3140](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3140))

Slice 7 of the key engine (post-quantum design note, section 5.8.1, census
  target: AppState holds Arc<KeyEngine>, not seed_store). The seed store is
  now reachable only through the engine, and the only accessor is
  KeyEngine::instance_seed_store. It serves seed rotation, a backup's
  sealed seed and a restore's seed adoption. Each of those is gated on
  instance authority and listed in the key-custody census, which now
  matches the accessor by name.

  Breaking changes to vta-service's public structs:

  - AppState and VtaState no longer have seed_store.
  - ProvisionIntegrationDeps, ServiceOpDeps and did_webs::WebsDeps lose
    seed_store. They already carried key_engine, and the seed store was
    only passed along, never used.
  - The persona test fixtures take &KeyEngine in place of a seed store.

- **vta-external**: Sealed secrets open through the key engine ([#3131](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3131))

Slice 4 of the key engine (post-quantum design note, section 5.8.1). Three
  subsystems loaded the seed themselves only to wrap and unwrap secrets
  under the imported-secret KEK. Each now asks the engine, which never hands
  out the seed. Those subsystems are the PCS engine state, the calendar
  connectors' OAuth tokens and CalDAV passwords, and external accounts'
  secrets.

  - KeyEngine gains imported_secret_under and store_imported_secret_under.
    Both are pinned to a named seed generation, so a secret still opens
    under the generation that sealed it after a seed rotation.
  - vta_external::store::{store_secret, load_secret} take &KeyEngine in place
    of &dyn SeedStore. This is a breaking change to a published crate.

  The key custody census loses its entries for vta-external/src/store.rs,
  operations/calendar_connectors/mod.rs and operations/pcs.rs.

- **vta-keys**: Did:webvh update and rotation derive through the key engine ([#3129](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3129))

Slice 3 of the key engine (post-quantum design note, section 5.8.1). The
  did:webvh update path held the seed store and derived keys itself: four raw
  seed accesses in update/keys.rs and two in update/rotate.rs. They now go
  through the engine and the custody doors.

  - Public keys for new update keys and rotated methods come from
    KeyEngine::public_key_at, which returns only the public key.
  - Secrets for signing an update come from a new custody door,
    derive_secret_in_base. It derives a key recorded outside the key store
    only when its path lies strictly within the DID's context base and
    outside the instance-secret root (m/26'/10'). A refusal is logged with
    security_alert and returned as Forbidden. Before this, a stored handle
    naming any path was derived without a check.
  - WebvhDeps carries key_engine in place of seed_store. This is a breaking
    change to that struct and to passkey_vm_cleanup's signature.

  The key custody census drops the six update-path entries. custody.rs
  grows by one for the new door.

- **vta-keys**: Mint fresh keys through the key engine ([#3117](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3117))

The key engine now mints. Fresh keys at paths allocated under a base the
  caller has already authorized come back from the engine; the seed they
  were derived from never leaves vta-keys. The engine operations are
  `entity_keys`, `entity_keys_with_preference`, `additional_signing_key`,
  `pre_rotation_keys`, `sealed_transfer_key`, `did_key` and `public_key_at`.
  `store_imported_secret` wraps an imported key under the seed KEK.

  Moved behind the engine:
  - `keys/create` (`public_key_at`) and `keys/import` (`store_imported_secret`)
  - provision-integration's did:key mint
  - did:webs create, update and rotation keys
  - did:webvh create: entity, slot, sealed-transfer and pre-rotation keys

  `CreateDidWebvhDeps` loses its `seed_store` field, so creation cannot
  reach the raw seed.

  Which base or path a caller may mint under is still the operation's
  question, asked before it calls the engine (the context ACL,
  `authorize_explicit_key_path`).

- **vta-keys**: Custody doors derive through a key engine ([#3109](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3109))

The custody doors in `vta_keys::custody` now take a `KeyEngine` instead of
  a `&dyn SeedStore`. The engine owns the node's seed store and loads the
  seed only for a door in vta-keys (`KeyEngine::load_seed` is crate-private),
  so code handed an engine reaches keys only through the doors. This is the
  first slice of the key engine.

  - `AppState` (and the DIDComm `VtaState`) carry `key_engine: Arc<KeyEngine>`;
    every custody call site passes it.
  - New door `derive_delegated_identity_key`: `operations::key_custody`
    no longer loads the seed itself.
  - `KeyEngine::imported_secret` unwraps one named imported key under the
    seed KEK, so key export, the signing oracle and did:webvh key loading no
    longer load the raw seed.
  - The deps bundles that reach a door (`CreateDidWebvhDeps`, `WebsDeps`,
    `ServiceOpDeps`, `ProvisionIntegrationDeps`, `ExportDeps`,
    `SigningContext`) carry the engine.



## [0.60.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.59.0...vta-keys-v0.60.0) — 2026-12-06


## [0.59.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.58.0...vta-keys-v0.59.0) — 2026-12-06


### Added

- **vta-keyspaces**: Declare every VTA keyspace's key layout and attach it at store open ([#3068](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3068))

* feat(vti-common): attach declared key layouts by keyspace name



### Security

- Close check-then-act races with atomic store writes (SEC-4254) ([#3074](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3074))

Replace read-then-write sequences with the store's existing atomic
  primitives (insert_if_absent, move_if_unchanged, conditional batches) or,
  where none fits, a per-key serialisation, and add concurrency tests that
  race the operations.

  - VTI-B083: internal key create. vta-keys `internal::generate` stores the
    secret with insert_raw_if_absent; the KeyRecord write is insert_if_absent.
    Concurrent creates of one id no longer overwrite the winner's secret.
  - VTI-B098: acl/swap-key checks newSubject against the verified holder
    inside the operation (new `swap_acl_to`) before anything is written, and
    the rotation is one move_acl_entry_if_unchanged instead of store+delete.
  - VTI-B173: acl create is one conditional batch: subject absent and the
    granter's own row unchanged since its authority was checked.
  - VTI-B064: the SDK's file session backend replaces sessions.json by
    temp file + fsync + rename under an exclusive lock file, and refuses to
    overwrite a file that does not parse.
  - VTI-B125: member departure re-checks "nothing left to remove" under the
    executor's lock, so a racing second removal is notFound rather than a
    second departure, audit row and notice.
  - VTI-B132 (and B183): join submit is serialised per applicant from the
    open-request check to the store, so one applicant cannot hold two open
    requests.
  - VTI-B147: every write of a room row is a compare-and-set (update_room),
    so an epoch prune and a record write cannot roll back each other's
    next_version / epoch_floor; advance_epoch is atomic too, and
    create_room uses insert_if_absent.
  - VTI-B155: put_record and curate_record make the record write
    conditional on the row they checked, so expected_version / create-only
    hold without relying on the caller's lock.
  - VTI-B091: room anchor publish pins expected_version_id to the log head
    its witness check read.



## [0.58.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.57.0...vta-keys-v0.58.0) — 2026-12-05


## [0.57.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.56.0...vta-keys-v0.57.0) — 2026-12-04


## [0.56.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.55.0...vta-keys-v0.56.0) — 2026-12-03


## [0.55.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.54.0...vta-keys-v0.55.0) — 2026-12-02


## [0.54.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.53.0...vta-keys-v0.54.0) — 2026-12-02


## [0.53.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.52.0...vta-keys-v0.53.0) — 2026-12-01


## [0.52.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.51.0...vta-keys-v0.52.0) — 2026-12-01


### Added

- **vtc**: Anonymous and persona event registration on the PCS (VTI-EVT-212 – 218, 230 – 232) ([#2865](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2865))

* feat(vtc): anonymous and persona event registration on the PCS (VTI-EVT-212 – 218, 230 – 232)

  Serves the rest of phase 5: class credentials, anonymous registration and persona
  registration at the community, and the member's events engine at the VTA. Experimental:
  the community builds it only with `vetting-pcs` and serves it only under
  `[events] anonymous` (off by default).

- **hcp**: Vta-hcp core, the per-request check and StubHcp (A2) ([#2862](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2862))

* feat(hcp): vta-hcp provider trait, context, errors and VerifiedGrant (A2, surface)

  The public surface of the vta-hcp core (docs/05-design-notes/hcp-tasks.md
  A2) that A3-A6 and A8 build against, with bodies still to come:

  - HcpProvider (object-safe, async-trait), one method per served hcp/* task
    plus the consent decision and the notice answer; StubHcp and its fixtures.
  - HcpCtx, RequestOrigin (what the spine proved, never authority),
    ManagementAuthority (sender == proven issuer == enrolled admin DID, hcp.md
    4.4) and HcpKeys, the key-custody port for the subject.id and ref secrets.
  - HcpError (non_exhaustive) and HcpError::refusal: hcp:invalidToken only as
    the answered task declares it, permissionDenied with one fixed message
    (HCP 5.5, SPEC 8.2.1), malformedRequest for HCP invalid request; never
    scope-denied or invalid-token on this wire.
  - VerifiedGrant, a typestate with private fields that only
    check::verify_grant builds; Demand.
  - AccessToken (256-bit, Zeroizing, redacting Debug) and TokenHash (SHA-256,
    the only stored form).
  - The stored records and HcpStores over the hcp_* keyspaces.
  - events: the HCP 8.1 vocabulary as hcp.* VtaOperation dotted actions, the
    single source the tasks record through (VTI-AUD-003, VTI-AUD-005).

  vta-keyspaces gains HCP_AUDIT_INDEX (hcp_audit_index), to be excluded from
  backup as rebuilt from the audit chain; like the other HCP names it joins ALL
  with the change that first writes it.



## [0.51.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.50.0...vta-keys-v0.51.0) — 2026-11-28


## [0.50.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.49.0...vta-keys-v0.50.0) — 2026-11-28


## [0.49.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.48.0...vta-keys-v0.49.0) — 2026-11-27


## [0.48.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.47.0...vta-keys-v0.48.0) — 2026-11-24


## [0.47.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.46.0...vta-keys-v0.47.0) — 2026-11-24


## [0.46.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.45.0...vta-keys-v0.46.0) — 2026-11-24


## [0.45.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.44.0...vta-keys-v0.45.0) — 2026-11-18


### Added

- **vta-signing**: A small signing library the VTA and its callers share ([#2745](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2745))

* feat(keys): keys/sign-jws/0.1 — a VTA-built compact JWS walled off to JWT types

  Add a `keys/sign-jws/0.1` Trust Task that produces a compact JWS (a JWT) over
  a caller-supplied JOSE header and claims set, signed by a stored key. Unlike
  `keys/sign/0.1` it is not a general signing oracle: the VTA assembles the
  `b64url(header).b64url(payload)` signing input itself and signs it under
  `SigningDomain::ProtocolDefined`, so the result verifies as a JWS rather than
  as a VTA opaque-signing payload.

  The task is walled off so it can never be pointed at producing a credential or
  issuer artifact:

  - the finalized protected header's `typ` must be on a small allow-list of JWT
    profiles (`JWT`, `at+jwt`, `oauth-id-jag+jwt`, `dpop+jwt`, `logout+jwt`);
    anything else — e.g. a Verifiable Credential media type — is refused before
    the key is touched;
  - the VTA, not the caller, sets `alg` from the key, so a caller cannot request
    a signature under an algorithm the key does not implement or mislabel one;
  - the payload must be a JSON object (a JWT claims set); raw bytes still go
    through the opaque oracle, not here.

  Authorized exactly as `keys/sign` is — per the key's context — so the same
  context separation that walls off a signer's identities applies. Added to the
  dispatch table with the spec's (none / none / actsAsSubject) class, and
  acknowledged in `UNSPECCED_DISPATCHED_URIS` pending an upstream spec in
  trustoverip/dtgwg-trust-tasks-tf (dispatched unvalidated like any
  unknown-schema task until then).

  Enables the Agent Gateway to delegate JWT signing (STS access tokens, ID-JAG)
  to the VTA while keeping the JWT-signing path structurally separate from
  credential signing.



### Fixed

- **deps**: Affinidi-did-webs 0.13.9, so a did:webs VTA resolves its own DID ([#2754](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2754))

did-webs compared a service's `type` as written, so "TSPTransport" and
  ["TSPTransport"] were different services. A did:webs host serves the array
  form, so a did:webs VTA's readiness gate could not resolve its own DID
  (DocumentMismatch: "did.json's services differ from those the stream
  authorises") and never connected to its mediator. 0.13.9 compares types as a
  set (affinidi/affinidi-tdk-rs#1173).

  - Workspace lockfile: affinidi-did-webs 0.13.4 -> 0.13.9 (with
    affinidi-did-common 0.4.10, affinidi-crypto 0.3.4).
  - Enclave proxy lockfile: 0.13.3 -> 0.13.9. It also leaves affinidi-crypto 0.2
    (secrets-resolver 0.5.21, data-integrity 0.8.11, did-resolver-cache-sdk
    0.8.57, rdf-encoding 0.1.11), so one crypto version remains and it builds.
  - vta-keys: a test moves from the deprecated `affinidi_crypto::p256::verify`
    to `verify_signature` (deprecated in affinidi-crypto 0.3.4).



## [0.44.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.43.0...vta-keys-v0.44.0) — 2026-11-15


## [0.43.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.42.0...vta-keys-v0.43.0) — 2026-11-14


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



## [0.42.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.41.0...vta-keys-v0.42.0) — 2026-11-12


## [0.41.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.40.0...vta-keys-v0.41.0) — 2026-11-10


## [0.40.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.39.0...vta-keys-v0.40.0) — 2026-11-09


## [0.39.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.38.0...vta-keys-v0.39.0) — 2026-11-05


## [0.38.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.37.0...vta-keys-v0.38.0) — 2026-11-05


## [0.37.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.36.0...vta-keys-v0.37.0) — 2026-11-05


## [0.36.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.35.0...vta-keys-v0.36.0) — 2026-11-04


## [0.35.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.34.0...vta-keys-v0.35.0) — 2026-11-04


## [0.34.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.33.0...vta-keys-v0.34.0) — 2026-11-04


## [0.33.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.32.0...vta-keys-v0.33.0) — 2026-11-03


## [0.32.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.31.0...vta-keys-v0.32.0) — 2026-11-03


### Added

- **vetting**: Recover or reset a lost hidden-vetting key (pcs-binding/show, pcs-binding/reset, vta/pcs/vetter/recover) ([#2406](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2406))

* feat(vtc): recover or reset a lost hidden-vetting key (pcs-binding/show, pcs-binding/reset)

  A vetter is bound to the PCS identifier of their first enrolment, and a
  second identifier is refused with pcs-root:identifierRebound. The binding
  was never cleared, so a vetter whose key was lost was locked out of hidden
  vetting for as long as they stayed a member; revoking and re-granting the
  role did not help.

  - vtc/vetting/vetters/pcs-binding/show/0.1: a member reads their own
    binding (identifier, enrolled labels, any pending reset), so their client
    can recover the matching key. Membership is the entitlement;
    notAMember otherwise.
  - vtc/vetting/vetters/pcs-binding/reset/0.1: an administrator holding
    vtc.vetting.manage (as vetters/grant) resets a member's binding with a
    reason. Idempotent; notBound for a member who never enrolled. Audited as
    HiddenVetterBindingReset, never with the identifier.
  - Enrolment after a reset: the recorded identifier cancels it
    (HiddenVetterResetCancelled); a new one is refused (identifierRebound)
    while any label the old one enrolled under is live, judged at each
    request against the caller's configuration and the stored one under the
    enrolment lock, and bound once none is (HiddenVetterRebound) with its
    labels afresh. The old labels are retired on the record.
  - vtc/vetting/hidden/publish refuses to make a retired label live again,
    checked before the consent gate and again under the enrolment lock
    before the write. publish/0.1 declares no code for it, so it is a
    validation refusal.
  - Admin console: a "Reset a hidden-vetting key" card under Vetting ->
    Vetters, shown when discovery lists the task.
  - EnrolmentRecord gains optional reset and retiredLabels members; rows
    without them read and write as before.

  The two specifications are pinned from a locally built registry ahead of
  their publication; trust-tasks.lock records that registry until they are
  re-pinned against trusttasks.org.



## [0.31.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.30.0...vta-keys-v0.31.0) — 2026-11-02


## [0.30.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.29.0...vta-keys-v0.30.0) — 2026-10-30


## [0.29.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.28.0...vta-keys-v0.29.0) — 2026-10-30


## [0.28.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.27.0...vta-keys-v0.28.0) — 2026-10-28


## [0.27.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.26.0...vta-keys-v0.27.0) — 2026-10-27


## [0.26.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.25.0...vta-keys-v0.26.0) — 2026-10-26


### Added

- Growth types in published crates are #[non_exhaustive] ([#2196](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2196))

A new variant on a public enum, or a new field on a public struct a consumer
  can build with a literal, is a breaking change in a published crate. It kept
  happening on types that were always going to grow (#1231, #1234, #1244, #1247,
  #1250); #1262 fixed it for Capability and AuditEvent only.

  This marks the rest once. 143 enums are marked: every error and refusal enum
  (VtaError, AppError, ...) and the growth vocabularies (kinds, statuses,
  reasons, codes, transports, SealedPayloadV1). 32 structs are marked: config
  and response bags that no caller builds with a literal. Adding the attribute
  is itself breaking, once. After it, additions to these types are minor
  changes.

  Left exhaustive on purpose, and pinned that way by the census:
  VerifiedAssertion, AssertionProof, ActScope, ApproveScope, ContextDirection,
  SigningDomain, TokenStatus and Role. For each of these, every arm must be
  considered, and a downstream wildcard would be the bug.

  Every downstream match in the workspace gets a `_ =>` arm that takes the most
  restrictive or most generic reading: an internal error, a hidden or refused
  entry, a stale attribute. None is unreachable!().

  vta-sdk/tests/non_exhaustive_census.rs fails on a public enum in a published
  library crate whose name ends in Error, Refusal, Violation, Kind, Event,
  Status, Capability, Reason or Code and that is not #[non_exhaustive], unless
  it is listed as deliberately exhaustive with a reason. It also fails when a
  listed enum gains the attribute or disappears.



## [0.25.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.24.0...vta-keys-v0.25.0) — 2026-10-18


## [0.24.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.23.0...vta-keys-v0.24.0) — 2026-10-18


## [0.23.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.22.0...vta-keys-v0.23.0) — 2026-10-16


## [0.22.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.21.0...vta-keys-v0.22.0) — 2026-10-15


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



## [0.21.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.20.0...vta-keys-v0.21.0) — 2026-10-13


### Added

- **vta**: The VTA as hidden-vetting (PCS) engine — vta/pcs/* for clients that cannot run PCS ([#2056](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2056))

* feat(vta)!: the VTA as hidden-vetting (PCS) engine — vta/pcs/* for clients that cannot run PCS

  A community that runs hidden vetting admits an applicant on a zero-knowledge
  proof that distinct eligible vetters vetted them. Every vetter and applicant
  holds a PCS secret key, and until now the member side ran only in a client
  linking the PCS library, so a mobile wallet (Keyring) could not take part.

  The VTA now holds those keys and runs every member-side operation (design
  vetting-hidden-vetters-pcs.md §13 C7); the client carries messages and never
  holds a key. Twelve Trust Tasks (trust-tasks-tf #756):

  - applicant: applications/{create,show,delete}, verify-attestation, prove
  - vetter: root-request, root-accept, tokens/{request,accept,abandon}, attest,
    vetter/show



## [0.20.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.19.0...vta-keys-v0.20.0) — 2026-10-12


## [0.19.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.18.0...vta-keys-v0.19.0) — 2026-10-11


### Added

- **vta-sdk**: Foreign-protocol DID identities — JWK key slots, an unpublished update key, P-256 slots, and a swiyu-verifier template ([#1988](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1988)) ([#2036](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2036))

A VTC that verifies swiyu wallet presentations (OpenID4VP) needs an identity of
  its own, shaped by the Swiss Profile Anchor: a did:webvh with one P-256 key
  published as a publicKeyJwk (publicKeyMultibase is forbidden), no keyAgreement,
  service or @context, the Ed25519 update key kept to the log's updateKeys, and
  portable=false. DID templates could express none of that. This adds what they
  were missing, and the template.

  - `{SLOT}_KEY_JWK`: every key slot now also renders as a JWK object (kty, crv,
    x, y, alg), beside `{SLOT}_KEY_MB`. Either publishes the slot; a JWK
    placeholder for an undeclared slot, or declared as a variable, is refused
    like its multibase twin.
  - `KeySlot::publish` (default true; **breaking** — a new public field). Only the
    `signing` slot, the did:webvh update key, may be `publish: false`, and then
    the document must not use it. Its key record is named by its did:key, as the
    log names it, instead of a guessed `#key-0`.
  - Templates that declare slots but no `ka` slot get no key-agreement key
    published or recorded.
  - Additional signing slots may be P-256 (`derive_p256`'s domain-separated
    derivation).
  - `defaults.portable: false` is binding: the VTA mints the DID non-portable
    whatever the caller asked (pnm defaults to true). Only that direction.
  - Minted key records are matched to the document by publicKeyJwk as well as
    publicKeyMultibase.
  - Built-in `swiyu-verifier` template. Mint it serverless at the swiyu
    identifier-registry slot URL, then upload the log to that slot.



## [0.18.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.17.0...vta-keys-v0.18.0) — 2026-10-11


### Added

- **vta**: External accounts — short-lived provider credentials with no inbound surface ([#2016](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2016))

* feat(vta): external-accounts capabilities and keyspaces

  Adds the two capabilities the external/* family (trust-tasks-tf #740) gates on: external-accounts-manage, derived by admin alone, and external-auth-use, derived by every role that holds sign (the account's binding, not the role, bounds a consumer). Both are non-additive members of the non-exhaustive Capability enum.

  Registers two keyspaces: external_accounts (settings, bindings, state) in BACKED_UP, and external_secrets (wrapped provider secrets) in EXCLUDED_FROM_BACKUP, so a portable password-protected backup is never a way to take a provider secret away. DID deletion: an account's binding names its consumer, so external_accounts blocks; external_secrets is unrelated.

  The device-binding Capability registry (device/_shared 0.2) does not list the two yet, so device listings carry them under ext until it does.



## [0.17.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.16.0...vta-keys-v0.17.0) — 2026-10-06


## [0.16.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.15.0...vta-keys-v0.16.0) — 2026-10-06


## [0.15.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.14.0...vta-keys-v0.15.0) — 2026-10-05


## [0.14.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.13.0...vta-keys-v0.14.0) — 2026-10-04


## [0.13.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.12.0...vta-keys-v0.13.0) — 2026-10-02


## [0.12.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.11.0...vta-keys-v0.12.0) — 2026-10-02


## [0.11.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.10.0...vta-keys-v0.11.0) — 2026-10-01


## [0.10.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.9.0...vta-keys-v0.10.0) — 2026-10-01


## [0.9.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.8.2...vta-keys-v0.9.0) — 2026-09-30


## [0.8.2](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.8.1...vta-keys-v0.8.2) — 2026-09-30


## [0.8.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.8.0...vta-keys-v0.8.1) — 2026-09-27


## [0.8.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.7.1...vta-keys-v0.8.0) — 2026-09-27


### Added

- **vta**: Health, restore status, session revoke and the wrapping key are Trust Tasks ([#1790](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1790))

* feat(vta)!: health, restore status, session revoke and the wrapping key are Trust Tasks

  Four REST routes become spine-dispatched, signed Trust Tasks reachable over
  TSP, DIDComm and HTTPS (`/trust-tasks`), from trust-tasks-rs 0.23.6, and the
  routes are removed rather than deprecated.

  vta/health/details/0.1 (replaces GET /health/details)
  - Public: in `vta_sdk::trust_tasks::PUBLIC_URIS`, so an anonymous HTTPS caller
    (on the unauthenticated limiter) and a DIDComm/TSP sender the ACL does not
    know are answered; request proof optional, response signed.
  - Returns only the fixed non-identifying flags the schema admits: status,
    mediatorUrl/mediatorDid, teeStatus (as vta/attestation/status answers it,
    `sev_snp` spelled `sev-snp`, absent without a provider), sealed,
    storageEncrypted, tspEnabled. The same answer for every asker; never the
    software version or the restore record.

  vta/restore/status/0.1 (the version and restore half of GET /health/details)
  - Administrators of the VTA only (any admin, scoped or not, read from the ACL
    now rather than the token); anyone else is `permissionDenied` before any
    restore state is read. Request proof required, response signed.
  - Answers `version`, `restored`, and the VTI-VTA-051 `restore` record from
    `keys ▸ restore:provenance` exactly when restored. The SDK refuses a reply in
    which the two disagree. `pnm health` gains a Deployment section showing both
    tasks' answers.

  auth/revoke-session/0.2 (replaces GET /auth/sessions, DELETE
  /auth/sessions/{id}, DELETE /auth/sessions?did=)
  - Adds the `subject` form and implements `all: true` (0.1 refused it). A caller
    may end another subject's sessions exactly when it could remove that
    subject's ACL entry (VTI-SES-043, VTI-ACL-050, `may_manage_subject`); outside
    that, `permissionDenied`, decided before the subject's sessions are read and
    identical whether or not the subject exists. A named session outside the
    caller's authority is answered as a missing one (`revokedCount: 0`).
  - The payload is checked against its schema and the one-form rule is enforced
    in the handler on the validated JSON, not left to the generated type: two
    forms, none, or `all: false` are `malformedRequest`.
  - Every revocation and refusal is audited with caller and subject; `reason`
    goes to the audit detail.
  - 0.1 is no longer served (every 0.1 payload is a valid 0.2 payload);
    vta-mobile-core's builders move to 0.2. The hand-written
    `RevokeSessionRequest`/`RevokeSessionResponse` are deleted in favour of the
    generated types. Listing another subject's sessions has no replacement: no
    published task enumerates them.

  keys/import-wrapping-key/0.1 (replaces GET /keys/import/wrapping-key)
  - The wrapping key is now an Ed25519 keypair returned as a `did:key`, with
    `keyId` and `expiresAt`; only its X25519 counterpart is kept, in memory,
    single-use, 60 seconds. Admin only, as keys/import. Response signed.
  - `VtaClient::get_wrapping_key` returns the generated response and always
    verifies the reply's proof (a client with no identity is refused, and
    `trusting_unsigned_replies` does not apply to this task). `pnm keys import`
    seals to the did:key's X25519. The sealed path over HTTPS works through the
    task; the cleartext carrier stays refused there.



## [0.7.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.7.0...vta-keys-v0.7.1) — 2026-09-26


## [0.7.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.6.10...vta-keys-v0.7.0) — 2026-09-26


### Security

- **vta**: Key custody — seed and key material only through audited, scope-checked doors (FTL-29904) ([#1715](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1715))

Every key the VTA holds is a pure function of the master seed and a BIP-32
  path, so choosing a path is holding a key. FTL-29904 reported that a
  context-scoped admin could list and rotate the instance-wide seed; the review
  found the same mistake, a gate asking about the caller's role or context and
  never about the path or key it named, in five more places:

  - seeds list/rotate: gated on the admin role on REST, Trust Task AND DIDComm
    (the report named two transports). Now super-admin, enforced once in the
    operation so all three share one audited refusal (VTI-ACL-022, VTI-ACL-092).
  - keys/create accepted any derivationPath and recorded the key under the
    caller's own context, so keys/export-secret released it: another tenant's
    key or the VTA's own did:webvh update key. Only a super-admin may choose a
    path, and the path must belong to the record's context (VTI-KEY-030/032).
  - keys/derive-and-sign(-document) signed as any path for any admin. Now
    super-admin only and confined to the delegated-identity subtree m/26'/9';
    every signature is audited with a digest of what was signed (VTI-VTA-006).
  - vault/sign-trust-task and vault/proxy-login loaded the entry's signingKeyId
    under InternalAuthority with no scope check, so an entry naming
    {vta_did}#key-0 made the VTA sign as itself (reachable by `initiator`). The
    key must now be in the entry's context subtree, at use and at upsert.
  - credentials/issue and credentials/revoke (VTA-signed VCs over caller-chosen
    claims) required only the admin role. Now super-admin.
  - vault/credentials/receive could bind an mdoc to a context-less key without
    super-admin.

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



## [0.6.10](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.6.9...vta-keys-v0.6.10) — 2026-09-24


## [0.6.9](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.6.8...vta-keys-v0.6.9) — 2026-09-23


## [0.6.8](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.6.7...vta-keys-v0.6.8) — 2026-09-23


## [0.6.7](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.6.6...vta-keys-v0.6.7) — 2026-09-22


## [0.6.6](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.6.5...vta-keys-v0.6.6) — 2026-09-22


## [0.6.5](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.6.4...vta-keys-v0.6.5) — 2026-09-21


## [0.6.4](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.6.3...vta-keys-v0.6.4) — 2026-09-21


## [0.6.3](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.6.2...vta-keys-v0.6.3) — 2026-09-21


## [0.6.2](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.6.1...vta-keys-v0.6.2) — 2026-09-20


## [0.6.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.6.0...vta-keys-v0.6.1) — 2026-09-18


### Added

- **did-webvh**: Mint the keys a template's `keys` block asks for ([#1555](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1555))

* fix(did-templates): a key slot beyond the historical pair, and the literal it used to publish

  `slot_var`'s `{SLOT}_KEY_MB` rule is mechanical, and before this it was
  mechanical in one direction only. A `schemaVersion` 2 template could *declare* a
  third key slot — a post-quantum signing key beside the classical pair, which is
  the shape a hybrid-credential issuer needs — and then could not be loaded,
  because the placeholder that slot's own rule produces was rejected:

      Invalid("undeclared placeholder(s) { PQ_SIGNING_KEY_MB } in document
               — add them to requiredVars or optionalVars")

  Only `SIGNING_KEY_MB` and `KA_KEY_MB` were ambient, because only those two are
  in `RESERVED_VARS`. So `keys` at schemaVersion 2 ([#1530](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1530)) could express exactly
  the pair it was introduced to move beyond.

  ## Following the error's advice published a literal into a write-once log

  The advice is the defect. `optionalVars` supplies a **default**, and the
  renderer substitutes a default for any name the caller did not supply — and the
  minting flow does not supply a slot's key under a name it has never heard of.
  So declaring `PQ_SIGNING_KEY_MB` to get past the rejection passed validation
  *and rendered*:

      {
        "id": "did:webvh:x#key-2",
        "type": "Multikey",
        "publicKeyMultibase": "PLACEHOLDER-NEVER-SUBSTITUTED"
      }

  — inside `assertionMethod`, in a `did:webvh` log that is signed once and cannot
  be re-signed. `check_key_slots` already refuses a slot the document never
  publishes: a key minted and thrown away. This is the same failure wearing the
  other hat, a key published and never minted, and it arrived through the one door
  that check does not watch.

  ## What changes

  - `DidTemplate::slot_vars()` — the placeholder names the declared slots occupy,
    built from `key_slots()` rather than a second fixed list. For a v1 template it
    is exactly the two already in `RESERVED_VARS`, so v1 behaviour is untouched;
    it is what lets a v2 template name a third slot at all.
  - `check_placeholders_declared` treats those names as ambient. An author cannot
    declare a value they have no way to know.
  - `check_slot_vars_not_declared` refuses the reverse — a slot's placeholder in
    `requiredVars` or `optionalVars` — naming the slot and saying why. A v1
    template still gets `ReservedVar` from the check that runs first, unchanged.
  - An undeclared placeholder that is *shaped* like a slot's is told to declare a
    **slot**, not a variable. The generic advice pointed at exactly what the new
    check refuses; an error that recommends the defect is worse than no error.

  ## The state this leaves

  A third slot is expressible, and a VTA that cannot yet mint for it fails at
  render with `Unresolved` naming the placeholder — rather than emitting a
  document with a hole in it. Wiring derivation to the `keys` block is the next
  change; until then the loud failure is the correct one.

  Found while tracing what stands between a VTC and a second signing key: nothing
  in the chain from template to `LocalSigner::with_additional_key` could carry one.



## [0.6.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.5.2...vta-keys-v0.6.0) — 2026-09-17


### Added

- **keys**: A derived key carries the algorithm it was minted with ([#1532](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1532))

* feat(keys)!: a derived key carries the algorithm it was minted with

  `DerivedEntityKeys` gains `signing_key_type` / `ka_key_type`, and
  `derive_entity_keys_with_preference` mints the first algorithm a template's
  `keys` block asks for that this build can produce.

  ## The defect this closes

  Every `save_key_record` call for a signing key passed the algorithm as a
  literal:

      save_key_record(ks, &vm_ids.signing, &derived.signing_path,
                      SdkKeyType::Ed25519,        // asserted, not carried
                      &derived.signing_pub, ...)

  Correct only while nothing else could be minted. The moment a template can ask
  for ML-DSA, that record names an algorithm the key is not — and a later signing
  operation reaches for a suite the key cannot work in, failing somewhere far from
  the place that decided wrongly. Same shape as the verificationMethod
  mislabelling fixed in #1528, one layer down: a type asserted where it should
  have been carried.

  The imported-key path reads the type from the stored `KeyRecord` rather than
  assuming, because for an imported key the record is where the truth about its
  algorithm lives — assuming Ed25519 there would mislabel an imported ML-DSA key
  at the one moment the system is being told what it is.

  ## Deviation from the plan, deliberately

  The plan said `DerivedEntityKeys` grows "from two fixed fields to a slot map".
  Counting the call sites changed the answer: the two slots are used in 53 places,
  and a map turns every one into a lookup that can fail while *removing* a
  property that is true and worth holding in the type — a DID document has exactly
  one signing key and at most one key-agreement key. `slots["signing"]` returning
  `Option` is a worse description of reality than a field that cannot be absent.

  What the plan was really asking is that a slot's **algorithm** stop being
  implied, which is what the two new fields do. A third slot — two signing keys at
  once, for hybrid credentials — has no consumer until Phase 3, and an empty map
  now would be a mechanism with no users, the thing this plan criticises elsewhere
  about `sign_multi`. The reasoning is recorded on the struct.

  ## Preference semantics

  An algorithm this build cannot mint is **skipped**, not refused — that is what a
  fallback is for, and refusing would make `["mldsa44", "ed25519"]` useless on a
  VTA without post-quantum support. Running out is an error naming what was asked
  for, never a quiet downgrade to Ed25519: the quiet downgrade is the whole
  hazard, because a deployment meant to be post-quantum would ship classical keys
  and nothing would say so.

  The key-agreement slot takes no preference. X25519 is the only algorithm that
  can serve it in a DID document; ML-KEM key agreement is TSP's hybrid KEM, not a
  verification method.

  ## Breaking

  `DerivedEntityKeys` gains two fields, so struct literals no longer compile —
  two in `vta-service`, fixed here.

  Three tests. The one that matters asserts the recorded type and the actual key
  **agree**, and was checked for non-vacuity by making them diverge: it fails with
  "signing_key_type says ML-DSA-44 but the key is 34 bytes".



## [0.5.2](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.5.1...vta-keys-v0.5.2) — 2026-09-16


## [0.5.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.5.0...vta-keys-v0.5.1) — 2026-09-16


### Added

- **keys**: Derive ML-DSA keys from the BIP-32 chain ([#1505](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1505))

`Bip32Extension` gains `derive_ml_dsa_44` and `derive_ml_dsa_65`, and the five
  sites that refused post-quantum derivation now do it: key creation, both export
  paths, and the offline `vta keys secrets` CLI. This is what stands between "a
  `KeyRecord` can carry a post-quantum key" and "a VTA can mint one".

  ## Domain separation is the whole of it

  `derive_ed25519` hands the SLIP-0010 output straight to the key constructor, and
  FIPS 204 KeyGen takes a 32-byte seed — so the obvious implementation lines up,
  compiles, and is wrong: **the ML-DSA seed would equal the Ed25519 private key at
  the same path**, and compromising either would yield the other. Both values are
  32 bytes, which is exactly why it reads as correct.

  `derive_p256` already solved this, and these follow its construction exactly —
  HMAC-SHA512 over the derived signing key and chain code, keyed by a label, first
  32 bytes taken. The label differs *per parameter set*, because ML-DSA-44 and
  ML-DSA-65 are different algorithms and a holder of one must not be able to
  reconstruct the other.

  `ml_dsa_seed_is_independent_of_the_ed25519_key_at_the_same_path` is the test for
  it, and it is not theoretical: built against the naive version it fails with
  exactly that message. `the_two_ml_dsa_parameter_sets_get_independent_seeds`
  covers the second half.

  Simpler than P-256 in one respect — xi is 32 arbitrary bytes with no
  group-order constraint, so there is no reduction and no retry.

  The shared helper exists because the two derivations differ only in the label,
  and a second copy is how they would eventually disagree about how a seed is
  produced. That is unrecoverable rather than merely wrong: the key cannot be
  re-derived afterwards.

  ## Internal keys still refuse, and the comment now says why

  Not blocked on cryptography any more — `affinidi_crypto::ml_dsa` signs and this
  change derives. What is missing is a decision. An internal key is deliberately
  the opposite of a derived one: CSPRNG-generated, no derivation path, absent from
  the mnemonic, so losing the keyspace loses it and everything it authorises.
  Whether a VTA should hold an *unrecoverable* post-quantum signing key is a
  question about that trade, and it should not be inherited from a change whose
  subject was derivation.

  Enables `affinidi-secrets-resolver`'s `ml-dsa` feature, which nothing in this
  workspace had turned on — so `Secret::generate_ml_dsa_44` was not compiled here
  at all.

  121 test suites green under `--no-fail-fast`, clippy clean under `-D warnings`,
  rustfmt clean.



## [0.5.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.4.9...vta-keys-v0.5.0) — 2026-09-16


### Added

- **keys**: ML-DSA key types, and one codec table instead of two ([#1502](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1502))


## [0.4.9](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.4.8...vta-keys-v0.4.9) — 2026-09-14


### Fixed

- **webvh**: Key records follow the document's verification-method ids, and a repair for the ones that don't ([#1466](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1466))

* fix(webvh): name a created DID's key records after the document it published

  A key record's id **is** a verification-method id. `save_entity_key_records`
  says so in its own name, and `vta_sdk::did_secrets::select_secret_kid` rule 1
  depends on it: the kid a mediator matches inbound JWE recipients against is the
  record id, on the reasoning that "the DID document decided what the key is
  called".

  Create never read the document to find out. It named the records `{did}#key-0`
  and `{did}#key-1` while the document was whatever the caller or the template
  said — and the `room` and `room-host` built-in templates number their methods
  from `#key-1`. So on every room and every room host this VTA has ever minted:

  - the document's `#key-1` is the **signing** key and the keystore's `#key-1` is
    the **x25519** one. One name, two keys, no error anywhere. Hand the id the
    document publishes to `keys/sign` — the natural thing to do, having read it
    off the document — and the oracle fetches an x25519 record for an EdDSA
    signature;
  - the document's `keyAgreement` (`#key-2`) matches no record at all, so an
    authcrypt message addressed to it finds no local secret. That is the storm.ws
    outage of #337 reached from the other side: there a decorative label
    overwrote the right kid, here the right kid was never stored;
  - `next_fragment_id` was stored as the constant 2, so the DID's first rotation
    allocates `#key-2` — over the id its key-agreement method is already
    published under.

  Room credentials still verify, which is why this stayed quiet: `RoomKeySigner`
  hardcodes `{room_did}#key-1` to match the template, and the public keys line up
  positionally, so the proof names a method that resolves to the key that signed
  it. Everything that addresses a key *by name* is what breaks.

  ## The fix reads the document rather than renumbering the templates



## [0.4.8](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.4.7...vta-keys-v0.4.8) — 2026-09-12


## [0.4.7](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.4.6...vta-keys-v0.4.7) — 2026-09-10


## [0.4.5](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.4.4...vta-keys-v0.4.5) — 2026-09-09


## [0.4.4](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.4.3...vta-keys-v0.4.4) — 2026-09-07


## [0.4.3](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.4.2...vta-keys-v0.4.3) — 2026-09-07


## [0.4.2](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.4.1...vta-keys-v0.4.2) — 2026-09-01


## [0.4.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.4.0...vta-keys-v0.4.1) — 2026-08-29


## [0.4.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.3.0...vta-keys-v0.4.0) — 2026-08-28


### Chore

- **deps**: Aes-gcm 0.11, and stop the nonce conversions panicking ([#1173](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1173))
- **sdk**: Release vta-sdk 0.30.0 for the added CreateKeyBody field ([#1156](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1156))

`CreateKeyBody` gained a `key_id` field while the crate stayed at 0.29.0.
  The struct is exhaustively constructible through the public API, so an
  existing literal no longer compiles — a breaking change under 0.x rules,
  which the semver report has been flagging as its one real finding
  (195 pass, 1 fail) since the field landed.

  Bumps the crate and the nineteen intra-workspace requirements that pin it,
  so `cargo check --workspace` still resolves the path copy and a consumer
  resolving from the registry gets a version that admits the break.



## [0.3.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.2.9...vta-keys-v0.3.0) — 2026-08-26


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



## [0.2.9](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.2.8...vta-keys-v0.2.9) — 2026-08-22


## [0.2.8](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.2.7...vta-keys-v0.2.8) — 2026-08-21


## [0.2.7](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.2.6...vta-keys-v0.2.7) — 2026-08-20


## [0.2.6](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.2.5...vta-keys-v0.2.6) — 2026-08-18


## [0.2.5](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.2.4...vta-keys-v0.2.5) — 2026-08-17


### Added

- **vta-keys**: Add non-extractable internal signing keys ([#995](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/995))

An ordinary VTA key is BIP-32 derived, so anyone holding the 24-word mnemonic
  can reconstruct it offline. That is what makes the VTA recoverable, and equally
  what makes "the operator cannot obtain this key" false — the second limb of what
  eIDAS calls sole control.

  An internal key is generated from the system CSPRNG, has no derivation path, and
  is never returned by any surface. The VTA acts only as a signing oracle for it.

  Deliberately not a flag on the imported-key path. That path wraps its secrets
  under a KEK derived from the master seed (derive_kek(seed, salt)), so a
  non-extractable flag on it would be decorative: the boundary it claims to
  enforce has already been walked around. Internal keys get their own keyspace,
  INTERNAL_KEYS, with no seed involvement at any point, and that keyspace is in
  EXCLUDED_FROM_BACKUP by design — a backup carrying it would be an export of keys
  the VTA promises never to export, and restoring it elsewhere would clone a
  signer.

  Refused for did:webvh log entries, enforced in code rather than left to
  guidance. WebVH is append-only and each entry is authorised by the update key
  the previous entry named; an unrecoverable update key means that if storage is
  lost the DID can never be updated again by anyone, permanently, and every
  integration pinned to it is stranded. Credentials can be re-issued, an
  append-only identity log cannot. Internal keys remain fine as a signing
  verificationMethod inside a published document, where loss costs the ability to
  produce new signatures rather than control of the identity.

  The export refusal is not a permission check — admin is not a bypass, because
  the value of the origin is that no caller holds this power. There are two
  refusals (an early return and an in-match arm); removing either leaves the other,
  and removing both does not compile, since the match over KeyOrigin becomes
  non-exhaustive. An export path cannot silently reopen.

  Operator surfaces carry the cost prominently: `pnm keys create --internal`
  prints what is lost and requires the operator to type a confirmation phrase
  rather than mash y, the response repeats the warning, and docs/02-vta/
  internal-keys.md covers when to use one, what actually protects it (enclave
  measurement + KMS, not a mnemonic), and the two things that genuinely destroy
  it.



## [0.2.4](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.2.3...vta-keys-v0.2.4) — 2026-08-16


## [0.2.3](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.2.2...vta-keys-v0.2.3) — 2026-08-16


## [0.2.2](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keys-v0.2.1...vta-keys-v0.2.2) — 2026-08-13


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


