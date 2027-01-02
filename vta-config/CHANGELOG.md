# Changelog

Notable changes to the published crates. Generated from conventional commits by
[git-cliff](https://git-cliff.org) when a release is cut — do not edit by hand.
## [0.78.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.78.0...vta-config-v0.78.1) — 2027-01-02


## [0.78.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.77.0...vta-config-v0.78.0) — 2027-01-02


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

- Refuse a backup of a half-restored VTC, and four small fixes ([#3635](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3635))

- vtc/backup/export and backup/initiate-export are refused while a backup
    import runs or after one that did not finish, and when an import began
    while the backup was being taken. What is stored then is part of the old
    community and part of the restored one.
  - vtc/members/update with `label: null` clears the label, as its
    specification says. It was read as absent and changed nothing.
  - `vtc acl list` prints each DID whole, and `vtc acl remove` ends with an
    error when the DID has no entry. It printed "nothing to remove" and
    exited 0, also for a DID copied in its short form from the list.
  - vta-config writes the config file with vti-common's `replace_file`
    instead of a copy of it. It still writes in place.
  - The VTA warns at start when its config file holds a secret and group or
    others can read it, as the VTC does.



## [0.77.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.76.0...vta-config-v0.77.0) — 2026-12-31


## [0.76.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.75.0...vta-config-v0.76.0) — 2026-12-30


## [0.75.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.73.0...vta-config-v0.75.0) — 2026-12-27

### Changed

- No functional change. Moves to the new versions of the workspace crates it depends on.

## [0.73.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.72.0...vta-config-v0.73.0) — 2026-12-27


### Fixed

- **vta-service**: Change the config file and the running config together ([#3563](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3563))


## [0.72.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.71.0...vta-config-v0.72.0) — 2026-12-26


### Added

- **acl**: Replace the withdrawn hand-off with claimBy bootstrap entries (VTI-ACL-004/053/059, CLT-014/029) ([#3503](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3503))

* fix(bootstrap): refuse the TEE first-boot claim once any administrator exists (VTI-ACL-059)

  VTI-ACL-059 item 3 says the node honours one claim only, "and none once
  any administrator entry exists, whether the claim wrote it or not".
  `enrol_mode_b` checked only the carve-out sentinel, so a host that
  deleted the sentinel (or a torn write that lost it) reopened the claim
  for the configured claim key on a node that already had an
  administrator.

  The claim is now also refused (410 Gone, as a consumed carve-out) when
  the ACL holds any administrator entry: `Role::Admin` or
  `Role::Initiator`, live or expired. The new
  `vti_common::acl::any_administrator_entry` fails closed: a row that does
  not deserialize counts as an administrator. The refusal is logged as a
  security alert and audited (`bootstrap.claim`, denied).

  A torn write that leaves {ACL entry, no sentinel} now stays closed; the
  claim DID still holds its bootstrap entry and can roll it over.



## [0.71.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.70.0...vta-config-v0.71.0) — 2026-12-23


## [0.70.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.69.0...vta-config-v0.70.0) — 2026-12-20


## [0.69.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.67.0...vta-config-v0.69.0) — 2026-12-18


## [0.67.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.66.0...vta-config-v0.67.0) — 2026-12-17


## [0.66.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.64.0...vta-config-v0.66.0) — 2026-12-16


## [0.64.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.63.0...vta-config-v0.64.0) — 2026-12-15


## [0.63.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.62.0...vta-config-v0.63.0) — 2026-12-14


## [0.62.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.61.0...vta-config-v0.62.0) — 2026-12-13


## [0.61.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.60.0...vta-config-v0.61.0) — 2026-12-12


### Added

- **vta**: Give DID-hosting node DIDs the wallet sign-in services ([#3219](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3219))

* feat(vta): give DID-hosting node DIDs the wallet sign-in services

  A DID-hosting node whose DID this VTA minted from `did-host-didcomm` or
  `did-host-tsp` lacked `TrustTaskHTTPS` and `SignInPortal`, so wallets refused
  its sign-in links ("This code can't be used", VTI-LNK-102). The node cannot
  fix its own document: the VTA holds the update keys.

- **vta-config**: Upgrades tolerate retired config settings ([#3216](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3216))

An upgraded VTA no longer refuses to start over a config.toml line this
  version only ignores. `vta_config::retired::RETIRED_SETTINGS` is the one
  registry of retired settings. Each entry is either Ignore (no effect, or
  dropping it is as safe or safer: warn and continue) or Refuse (dropping it
  would weaken a control or change data silently: the load fails, naming the
  fix). `AppConfig::load` applies it before deserializing. Retiring a setting
  never turns a control off: `[hardened] enabled = false` loads as `true`.



## [0.60.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.59.0...vta-config-v0.60.0) — 2026-12-08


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

- **vta**: Ask for passkey attestation when enrolling a verification method (enroll-challenge 0.2) ([#3106](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3106))

The VTA verifies and records a passkey verification method's attestation
  ([#3075](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3075)), but could not ask for one: enroll-challenge 0.1's response has no
  conveyance member, so the wallet decided alone.

  vta/passkey-vms/enroll-challenge/0.2 (extends 0.1; pinned in vti-specs-vta)
  adds `attestation`, WebAuthn's AttestationConveyancePreference, to the
  response. The VTA states `[webauthn.attestation] passkey_vm` there:
  "direct" by default, "none" or "indirect" by configuration. It is what the
  relying party's own options request, and a preference only:
  finish_enrollment still verifies whatever statement comes back and enrols
  one that is weaker than asked, or none ("allow, record verified").

  0.1 is still served, superseded by 0.2 (a SUPERSEDED_TASKS row counts it
  and names the successor at document level). Its response never carries
  `attestation`: 0.1's schema is closed and its generated Response is
  deny_unknown_fields, so an older wallet would refuse the member. An older
  wallet keeps choosing its own conveyance and still enrols. The REST
  challenge route always carries the member, and the auth portal and
  examples/vta-auth-demo now pass it to navigator.credentials.create instead
  of a hard-coded "none".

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

- Retire a cryptosuite by configuration (VTI-KEY-013) ([#3099](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3099))


### Security

- **hcp**: Cap the live entries one Context Client creates per context ([#3132](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3132))

A Context Client may hold at most [hcp] max_entries_per_client live HCP entries it created in one context (default 10000); a create past it is refused unavailable with retryAfter, counted under the one namespace lock.



## [0.59.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.58.0...vta-config-v0.59.0) — 2026-12-06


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



## [0.58.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.57.0...vta-config-v0.58.0) — 2026-12-06


### Added

- **vta**: A VTA's store is always encrypted (D8) ([#3084](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3084))

* feat(vta)!: a VTA's store is always encrypted (D8)

  [hardened] enabled defaults to true and false is refused, with the fix
  named, by the daemon, the embedded VTA, setup and the offline CLI. The
  setup wizard no longer asks; it mints a per-VTA salt. The enclave drops
  its now-meaningless warning.

  A VTA set up with hardened off moves its plaintext store to the encrypted,
  hidden-key form on its next boot ([#3076](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3076)). Because hardened is now always on,
  the existing refusal of cleartext seed backends (the plaintext seed file and
  an inlined [secrets] seed) applies to every non-TEE VTA; an upgraded VTA on
  one of them stops at boot naming the backends to move to, until the
  automatic seed move lands.

  Docs say the same throughout. Offline-CLI, setup and embedded tests run
  against an encrypted store, from an inlined test seed, the mock keyring or
  a passphrase-keyed encrypted seed file.

- **vta**: Move a hardened VTA's store to hidden keys at boot ([#3076](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3076))

* feat(vti-common): switch a store to hidden keys and migrate rows into the hidden form

- **hcp**: Re-check VC Evidence status before disclosure, credential states and import (H3) ([#3063](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3063))

HCP 14.7, 14.6, 5.4.3 on top of the H3 ingest verifier:

  - Every status list goes into one bounded process-wide cache. A disclosure to
    a Context Client (query and get) reads only that cache, never fetching, and
    withholds an entry whose lists are not cached within the policy's
    credential_status_interval ([hcp] credential_status_interval_secs, 60 to
    86400, default 3600; out of range refuses to start).
  - The HCP sweep re-reads each list in use at half the interval and moves
    entries to revoked (terminal for the sweep) or suspended and back, flipping
    revoked or suspended supporting credentials to failed. Each change records
    the new context.credentialStatus event before its compare-and-set. A revoked
    or suspended entry is left by the issuer's revision only with a new
    credential.
  - An active entry whose credential has expired reads expired to the
    Management Client and is kept from get as well as query.
  - Import re-verifies every credential; a failed content credential is rejected
    as credential invalid.
  - The vault's status-list resolver refuses a list credential outside its own
    validity period.

- **hcp**: Keyring follow-ups: unverified requesting party in consent, configurable C9 windows, idempotent key sweep, revoke on unknownRequest, per-grant relinquish budget ([#3045](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3045))

- Consent: with no Client Operator configured, the hcpClient summary names
    the request's requestingParty, marked as stated by the agent and not
    verified; detail carries requestingParty and requestingPartyVerified=false.
  - [hcp] election_window_secs (60..=3600) and renewal_horizon_days (1..=365),
    refused at boot outside range; defaults unchanged.
  - pnm hcp: one shared print_json_or_human helper for --json output.
  - Management Client: writers serialised in-process; apply_due never
    re-audits a removal it already audited with the same outcome. Key history
    pruning documented as not safely possible here.
  - hcp/grants/issued:unknownRequest: the provider revokes the unused grant
    through the one revocation path ([#3030](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3030)).
  - hcp/grants/relinquish with a verifying token is budgeted per grant, never
    to the shared unauthenticated budget (question 62, trust-tasks-tf #1481).



## [0.57.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.56.0...vta-config-v0.57.0) — 2026-12-05


### Added

- **hcp**: Management Client keys for several devices, with delayed removal ([#3034](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3034))

* feat(hcp)!: Management Client keys for several devices (trust-tasks-tf #1505)

  The Management Client becomes an ordered list of up to 8 keys with one
  primary. hcp/management-client/set gains action (set|add|remove|primary)
  and compromised/compromisedSince on remove, with tooManyKeys, notListed
  and lastKey; get reports keys, maxKeys and formerKeys.

  Any listed key governs, mints and presents a Management Client token,
  asks hcp/grants/fetch-request and answers the HCP task-consent decision;
  a held request is put to the primary. The stored record keeps a key
  history, never deleted, that decides provenance: a write by a key marked
  compromised from before it is withheld from Context Clients until the
  person confirms it from a sound key. The person's subject.id derives
  from the first key stored, so it is one id whichever key acts. A record
  holding one stored DID is read as a one-key list.

  pnm hcp management-client gains add, remove [--compromised [--since]]
  and primary; the SDK gains the matching calls. Both specs re-pinned.

- **hcp**: Management Client tasks, request 0.3 and per-grant notice delivery ([#3029](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3029))

VTI support for dtgwg-trust-tasks-tf #1501 (the suite's questions 74, 76).

  - Pins hcp/management-client/{get,set}/0.1, hcp/grants/request/0.3 and
    hcp/disclosures/summary/0.2.
  - The Management Client in effect is [hcp] management_client, else the
    DID set through hcp/management-client/set while still an unrestricted
    admin (kept in the new backed-up hcp_settings keyspace), else the sole
    unrestricted admin, else none. get answers any admin with the source,
    per-transport sightings (vti_common::tsp_reach::sightings) and
    readiness; set follows the spec's rules (fixedByProvider, notEligible,
    unchanged, alreadySet unless the current one replaces itself) and is
    audited before a compare-and-set write.
  - grants/request 0.3 refuses a first submission with no Management
    Client as managementClientNotConfigured {reason, setWith}; 0.1 and 0.2
    keep unavailable. A hold awaiting election names electBy in the 0.3
    hint.
  - disclosures/summary 0.2 gives each revoked grant its notice delivery
    (status, attempts, lastAttemptAt, lastOutcome; notOwed with none). The
    push engine reports each settled attempt through
    PushReissuer::attempt_settled.
  - SDK methods, pnm hcp management-client get|set, census lists and docs.



## [0.56.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.55.0...vta-config-v0.56.0) — 2026-12-04


## [0.55.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.54.0...vta-config-v0.55.0) — 2026-12-03


## [0.54.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.53.0...vta-config-v0.54.0) — 2026-12-02


## [0.53.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.52.0...vta-config-v0.53.0) — 2026-12-02


## [0.52.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.51.0...vta-config-v0.52.0) — 2026-12-01


### Added

- **vta**: Connector ways in — Microsoft device code, provider discovery and busy from a private iCal address (VTI-CAL-119 – 126) ([#2972](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2972))

Pins and serves vta/calendar/connectors/{create,list,show,update}/0.2 and
  providers/list/0.1 beside the 0.1 tasks the browser extension still sends,
  and adds `pnm calendar connect`, a guided wizard over them.

  - providers/list (VTI-CAL-119, 125): each provider, whether it is available
    and why not, its ways in in the order recommended (a Microsoft device code
    first where a client allows it), the redirect kinds an authorization code
    accepts, whether a built-in client stands behind a way, and CalDAV's hosts.
    Never a client id or secret. Never a device code for Google.
  - Microsoft device code (VTI-CAL-120 – 122): `flow: deviceCode` opens a
    device authorization for the connector scopes alone, only for a client with
    `device_code = true` (Entra "Allow public client flows"; vta-config
    `OAuthClientConfig::device_code`, `BuiltinClient::with_device_code`). The
    user code is answered once and never recorded — create/update 0.2 are in
    BEARER_RESPONSES — and the device code is wrapped at
    `cconn-device:<id>` in external_secrets (excluded from backups). The
    connector shows `awaitingUser` while the VTA polls the token endpoint
    itself, never sooner than its interval and five seconds slower after each
    `slow_down`, from a per-connector watcher and the sweeper's minute. A
    refused or lapsed first grant goes `reauthorizationRequired` with
    `authorizationDenied` / `authorizationExpired`; a refused renewal restores
    the earlier state and keeps the earlier grant.
  - icsBusy (VTI-CAL-123, 124): busy time from a private iCalendar address,
    writing nothing. The address arrives only sealed — new additive variant
    `SealedPayloadV1::CalendarIcsAddress`, `seal_calendar_ics_address` — is
    kept as the connector's credential, and is never answered, logged, audited,
    exported or backed up. HTTPS only (webcal:// read as https://, up to three
    redirects each checked); anything not an iCalendar object is
    `addressRejected`. A new reader (`calendar_connectors/ics.rs`) keeps only
    each event's times and free/cancelled marks and expands a bounded RRULE
    subset in the event's own zone (DAILY/WEEKLY/MONTHLY/YEARLY, INTERVAL,
    COUNT, UNTIL, BYDAY incl. monthly ordinals, BYMONTHDAY, EXDATE,
    RECURRENCE-ID overrides); any other rule counts its first instance only.
    `[calendar.connectors] ics_busy` (default on).
  - Audit (VTI-CAL-126): calendar.connector.device.open,
    calendar.connector.device.outcome and calendar.connector.address.replace,
    by connector id and provider only.
  - 0.1 compatibility: a 0.1 caller never sees an icsBusy connector, reads
    `awaitingUser` as `authorizing`, and reads the new fault classes as the
    nearest 0.1 has.
  - Divergence: there is no remove/0.2, and remove/0.1's connector cannot name
    `icsBusy`; such a connector is removed and answered in the 0.2 connector
    shape (checked against show/0.2's schema) until remove/0.2 is published.
    Recorded in the specification's divergence register.

- **vta**: Built-in OAuth clients for calendar connectors, operator-overridable ([#2967](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2967))

The VTA now ships the Google and Microsoft OAuth clients OpenVTC publishes
  (vta-config/src/builtin_oauth_clients.rs), the way a desktop calendar
  application ships its publisher's client, so a principal connects a calendar
  by signing in with nothing registered by the operator first (VTI-CAL-102,
  107). The table is empty until OpenVTC registers the clients; filling it is
  one reviewed change (docs/04-reference/openvtc-oauth-clients.md).

  The operator's own clients come first and override the built-ins
  (CalendarConnectorsConfig::google_clients / microsoft_clients merge them,
  selected by redirect as before); [calendar.connectors] builtin_clients =
  false turns the built-ins off. A connector records whether its client is
  built in (client_builtin) and keeps refreshing with it. The config
  attestation view lists the built-in ids in use (builtin_in_use) and never a
  secret; the configuration file never carries the table. providerUnavailable
  now says the operator must configure a client.

  Google's Web client for the browser extension has a confidential secret, so
  a built-in one ships only if the maintainers accept publishing it; the
  checklist and module docs say so. This reverses the 2026-11-30 decision that
  each operator registers its own clients; the design note records why.



### Fixed

- **vta**: Several OAuth clients per calendar provider, chosen by redirect ([#2953](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2953))

Google issues a Desktop app client for pnm's loopback redirect and a
  separate Web application client, with its own id, for the browser
  extension's https://<extension-id>.chromiumapp.org/connectors redirect.
  [calendar.connectors.google] held one client, so an operator could
  serve pnm or the extension, not both.

  - vta-config: OAuthProviderConfig holds several clients
    ([[calendar.connectors.<provider>.clients]]), each with its own
    client_id, client_secret, redirect_uris and tenant; the original
    one-client table shape is still read as the provider's first client.
    client_for_redirect picks the client listing the redirect exactly,
    else one admitting it as a loopback address on another port
    (VTI-CAL-102); every secret is redacted in Debug and stripped from
    the attestation view.
  - vta-service: the grant records the client it was asked with, the
    code is redeemed with it, and the connector keeps its id only once
    redeemed, so every refresh uses the client the credential was issued
    to and an abandoned reauthorization through another client changes
    nothing. A connector made before this uses the client admitting its
    redirect.
  - vti-specs-vta: re-pin vta/calendar/connectors/* 0.1 from the
    registry (tt-tf #1464 removed the CalDAV account from the connector
    schema; VTI never sent it).
  - docs: the extension's redirect, the two-client Google set-up and the
    Microsoft registration with both platforms; corrects the claim that
    loopback addresses were admitted unlisted.



## [0.51.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.50.0...vta-config-v0.51.0) — 2026-12-01


### Added

- **vta**: Calendar connectors — Google and CalDAV (VTI-CAL-100 – 118) ([#2949](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2949))

A principal's calendar at Google or a CalDAV server (iCloud, Fastmail,
  Nextcloud) that the VTA writes events into and reads busy time back from,
  over vta/calendar/connectors/{create,authorize/complete,list,show,update,remove}/0.1.
  The connection lives in the VTA; a client only starts the grant and relays the code.

  - Grant: PKCE S256, a 256-bit single-use state kept as its digest, 10 minutes;
    the client's loopback or registered redirect (VTI-CAL-101, 102).
  - Credentials wrapped under the imported-secret KEK in external_secrets,
    excluded from backups; a restored connector reports reauthorizationRequired.
    CalDAV passwords arrive only as the additive SealedPayloadV1::CalendarCredential
    (VTI-CAL-106). Nothing answers, logs or audits a credential or the account.
  - Writes only into a calendar the VTA created; off / busy / titles per context
    and community; per-connector UIDs; a diff outbox driven by the calendar
    sweeper with backoff (VTI-CAL-103, 104, 108, 109).
  - Busy pull through Google freeBusy or CalDAV free-busy-query, falling back to
    a calendar-query reading only times (VTI-CAL-110 - 113).
  - Remove deletes the calendar, revokes the grant, forgets (VTI-CAL-116); limit 8
    (VTI-CAL-115). Provider fetches use the foreign-fetch client only.
  - pnm calendar connectors {create,complete,list,show,update,remove} with a
    loopback redirect listener; MCP guard rows; docs with operator OAuth
    registration and the egress allowlist.

  Microsoft Graph is not yet implemented: create answers providerUnavailable
  (VTI-CAL-105 stays open).

- **hcp**: Hold hcp/grants/request for the person's consent (A3) ([#2867](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2867))

HCP V0 task A3 (docs/05-design-notes/hcp-tasks.md; hcp.md §4.1, §5;
  decisions 3, 4, 10, 18, 19, 22; the suite's hcp/grants/request 0.1,
  "Holding while the person decides" and "After approval").



### Fixed

- **hcp**: Sweep ended holds and tie governance to the Management Client ([#2875](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2875))

Ended holds and their consent: rows were kept in hcp_holds forever. The VTA
  now forgets a hold once no resubmission on its thread can be answered with
  anything but a refusal (hcp.md §5.2, §10; the suite's rule 6 and "After
  approval"): vta_hcp::request::remembered_until is the hold's expiry, the
  600-second window in which an approval is collected
  (policy::APPROVAL_COLLECT_WINDOW, the single-use consent grant's life, pinned
  by a test) and the one-hour resubmission window. sweep_ended_holds removes
  those holds and every consent: row whose hold is gone; vta-service runs it
  every minute (operations::hcp::sweep_loop), off the startup path.

  Governance (hcp/grants/revoke, hcp/audit/read, hcp/disclosures/summary) and a
  tokenless hcp/entries/create accepted any unrestricted admin, while a held
  request went to the one resolved Management Client. They now accept only that
  DID (hcp.md §4.4, "the enrolled admin DID"): another unrestricted admin is
  permissionDenied (NotPermitted(NotManagementClient)) with an audit row, and
  while no Management Client resolves (none configured and not exactly one
  unrestricted admin) nobody governs.



## [0.50.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.49.0...vta-config-v0.50.0) — 2026-11-28


## [0.49.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.48.0...vta-config-v0.49.0) — 2026-11-28


## [0.48.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.47.0...vta-config-v0.48.0) — 2026-11-27


## [0.47.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.46.0...vta-config-v0.47.0) — 2026-11-24


## [0.46.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.45.0...vta-config-v0.46.0) — 2026-11-24


## [0.45.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.44.0...vta-config-v0.45.0) — 2026-11-24


## [0.44.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.43.0...vta-config-v0.44.0) — 2026-11-18


## [0.43.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.42.0...vta-config-v0.43.0) — 2026-11-15


## [0.42.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.41.0...vta-config-v0.42.0) — 2026-11-14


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



## [0.41.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.40.0...vta-config-v0.41.0) — 2026-11-12


### Added

- **vta**: A TEE VTA can take a key-role did:webs as its own DID at first boot ([#2696](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2696))

A TEE operator asks for a key-role did:webs as the enclave's identity with
  `[tee.kms.vta_did_webs]` (server_did, domain, optional path / server_id), in an
  image built with vta-enclave's new `webs` feature and `[dids] webs_enabled`.
  Additive: absent, first boot is unchanged; exclusive with `vta_did_template`.

  First boot mints it inside the enclave from the KMS-bootstrapped seed through
  `operations::did_webs::create_own_identity` — the one create `vta setup`'s
  `create_webs` now calls too, on first-boot authority (no claims; refused once
  the VTA has an identity; no transport reaches it) — records it unpublished and
  persists the DID as `tee:vta_did`, so later boots restore it store-first. A
  boot that died before that adopts what it minted. Startup publishes it exactly
  as for a plain VTA (`publish_own_webs_identity`, self-certifying
  `did/register/0.1`). A refused mint is fatal on Nitro: never another
  identifier (VTI-KEY-001, VTI-KEY-009).

  The enclave proxy allowlists the identity's host and domain from the same
  table; `extract_host_from_did` reads did:webs and honours a `%3A` port for
  every method (it dropped the port before).

  A restore that replaces another identity now detaches did:webs slots as well
  as did:webvh ones: the record keeps its slot and loses its server, so nothing
  is published to the source's host.

- **vta**: Serve vta/webs/dids/create/0.2 — DID classes, did:webs service DIDs, templates ([#2689](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2689))

Pin vta/webs/dids/create/0.2 beside 0.1 (0.1 is now marked superseded
  upstream and stays served) and serve it.

  - Every 0.2 create states a DID class (relationship | persona | service,
    VTI-KEY-190 – 193), which WebsDidRecord now keeps (`didClass`, serde
    default; a 0.1 create records none and none is inferred). Setup records
    this VTA's own did:webs identity as `service`.
  - A level-1 did:webs service DID is enabled separately from creation by
    the new `[dids] webs_service_dids` (default false,
    VTA_DIDS_WEBS_SERVICE_DIDS), the name the specification's example uses;
    off refuses `service` with serviceDidNotPermitted (CONVENTIONS 0.2 §1.1).
  - didClassConflict (§1.2): a persona/relationship DID made primary of a
    context whose primary is a service DID (this VTA's own DID, or a service
    did:webs it created) — details.requiredClass "service"; a service DID
    replacing a persona did:webs primary. The MAY rule is implemented too:
    a template whose kind names only a node (mediator, dtg-witness,
    push-gateway, trust-registry, vtc-host, room-host, ballot-box,
    did-host-*) under a class other than service.
  - DID templates (§9): template/templateContext/templateVars resolve
    context → global → built-in (the webvh resolver), variables are checked
    (templateVarsInvalid with missing/unknown), and the document is checked
    against §9.2 by a new pure checker in vta-sdk
    (`did_templates::webs::{check_key_shape, map_webs_document}`, returning
    the first failing reason and the JSON Pointers it refused, or the
    designations). The template is rendered and checked once with
    placeholder keys before any key is derived, then again with the real
    DID and keys after the inception: create_did_webs now computes the
    inception (and so the AID and DID) before writing the designations, and
    still publishes before recording anything (R2.1).
  - `resolvedMethods`, carried by VTI's node built-ins, is refused as
    documentMember as §9.2 is written (trustoverip/dtgwg-trust-tasks-tf#1164);
    the fix, should the specification honour it, is one line in
    DOCUMENT_MEMBERS, and a test pins today's behaviour. `ai-agent` and
    `room` are representable today.
  - SDK: TASK_VTA_WEBS_DIDS_CREATE_0_2, retry-safety Keyed,
    VtaClient::create_did_webs_classed, fixes for the new codes.
    pnm webs create gains --class (sends 0.2; without it, 0.1), --template,
    --template-context and --var.

  Specification choices (conservative readings):
  1. 0.2 with didClass service and setPrimary on the context holding this
     VTA's own DID: 0.2 declares no code for "a create cannot re-identify
     this node", and its serviceDidNotPermitted now means only the switch,
     so it is the framework's permissionDenied. 0.1 still answers
     serviceDidNotPermitted.
  2. A templateContext the caller may not act in is permissionDenied
     (CONVENTIONS §8), not a silent fall-through to the global scope.
  3. An unresolved placeholder is reported in templateVarsInvalid's
     details.missing (the details schema has only missing and unknown).
  4. #1164: the specification's own dtg-witness example is refused under
     §9.2 as written.
  5. Setup's own key-role identity is recorded as class service; the service
     switch gates level-1 service DIDs only (key roles are not this family).
  6. A context provisioned for a VTC, VTN or host service carries no marker,
     so §1.2 item 1's second case is not refused (gap documented in
     docs/02-vta/did-webs.md).

  The designated aliases of a did:webs also carry its did:web twin and
  did:keri form (affinidi-did-webs designates them, as for 0.1), beyond the
  specification's example responses.

  Also fixes two clippy findings on this stack (Option::replace in role-key
  rotation, an item after a test module in webs_store).

- **vta**: Create, get and list did:webs DIDs (operation layer; no wire yet) ([#2561](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2561))

Step 4 of docs/05-design-notes/did-webs-in-the-vta.md, without the Trust Task
  handlers: the vta/webs/dids/* family is being specified, and the handlers will
  call these operations.

  - `webs` keyspace (vta-keyspaces): in ALL and BACKED_UP (a restored VTA must
    be able to continue the key event log); purged with its context
    (context_delete_effect Purged, and the purge is real:
    webs_store::purge_context, read on `contextId` alone so it runs without the
    feature); Orphaned for a DID deletion until vta/webs/dids/delete exists.
    `Keyspaces::webs` is not feature-gated, since a gated field changes the
    struct for every crate that builds one once any crate enables it.
  - `webs_store`: one WebsDidRecord per DID (the published keri.cesr, the
    ControllerState, the signing, successor and key agreement key ids).
  - `operations::did_webs::create_did_webs`: KeyMint and context gates; refused
    unless `[dids] webs_enabled` (new, default false, VTA_DIDS_WEBS_ENABLED);
    Ed25519 signing, X25519 key agreement and one pre-rotated successor derived
    under the context's base as did:webvh's are; KERI v2 inception (kt 1, nt 1)
    through affinidi-did-webs create_controlled; designated #didcomm and #tsp
    through this VTA's mediator; published to the did-hosting server as
    `method: "webs"` at slot `{path}/{AID}`, then (R2.1) key records and the
    row. The DID is computed as the host builds it, and a host that answers
    with another DID leaves nothing recorded. `get_did_webs` / `list_did_webs`.
  - `WebvhHostClient::publish_webs` and a `WebsHost` seam the operation is
    tested through.
  - vta-service feature `webs` (default on, not in vta-enclave), with
    affinidi-did-webs 0.12 (`create`), affinidi-keri 0.7, keri-core 0.7,
    keri-crypto 0.7. `affinidi-keri` brings LMDB (heed) that the controller
    path does not use; making it optional upstream is a follow-up.
  - Census entries: one raw seed access in did_webs/mod.rs (fresh keys at
    allocated paths), and two `mnemonic` slot paths that are not BIP-39.



### Fixed

- **vta**: A did:webs node acts toward any peer; withdraw the resolvedMethods gate (VTI-KEY-003, VTI-KEY-008) ([#2697](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2697))

* fix(vta,vtc)!: a did:webs node acts toward any peer; withdraw the resolvedMethods gate (VTI-KEY-003, VTI-KEY-008)

  Each party chooses its own identity method and still works with every
  other: a did:webs client talks to a did:webvh service, and a did:webs
  node reaches any peer. dtgwg-vti-spec#123 makes did:webs a required
  method every node resolves, with the key-role designation extension
  (VTI-KEY-003); a node never requires a peer to use a particular durable
  method (VTI-KEY-001); VTI-KEY-008, the resolvedMethods declaration gate,
  is withdrawn with its methodNotDeclared refusal; VTI-KEY-009 keeps only
  the receiving side.



## [0.40.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.39.0...vta-config-v0.40.0) — 2026-11-10


## [0.39.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.38.0...vta-config-v0.39.0) — 2026-11-09


### Fixed

- **vta-config**: Make the config attestation view canonical JSON ([#2510](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2510))

The view `vta/attestation/config-report` returns, and whose SHA-384 the
  enclave's evidence binds, was `serde_json::to_vec` of the config. The
  config holds `policy.approver_sets`, a `HashMap`, whose iteration order
  is seeded per map, so the same configuration produced a different view
  and digest in every process: two enclaves of one fleet, or one enclave
  before and after a restart, attested different digests for identical
  configurations. The task specification calls the view canonical.

  The view is now RFC 8785 canonical JSON (serde_json_canonicalizer), so
  equal configurations are equal bytes whatever their field types.



## [0.38.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.37.0...vta-config-v0.38.0) — 2026-11-05


### Added

- **collection**: Collection by default is a stored setting of each trust context, with an off-only operator suspension (VTI-NTF-094 – 098) ([#2467](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2467))


## [0.37.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.36.0...vta-config-v0.37.0) — 2026-11-05


## [0.36.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.35.0...vta-config-v0.36.0) — 2026-11-05


## [0.35.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.34.0...vta-config-v0.35.0) — 2026-11-04


## [0.34.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.33.0...vta-config-v0.34.0) — 2026-11-04


### Added

- **rate-limit**: VTA and VTC limits run on affinidi-rate-limit ([#2414](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2414))

* feat(rate-limit)!: VTA and VTC limits run on affinidi-rate-limit

  The per-IP limits and the trusted-proxy client-address rule now come from
  affinidi-rate-limit, the crate the mediator, the DID resolver cache and the
  DID hosting service use, rather than three separate copies of the rule.

  - vti-common's TrustedProxyKeyExtractor delegates to the crate's
    ClientIpExtractor. Its constructor now returns a Result: a range covering
    every address (0.0.0.0/0, ::/0) is refused.
  - The VTA's limiters run on the crate with the same quotas, runtime quota
    swaps and 429 contract.
  - The VTC's unauthenticated limiter is the crate's layer, sharing one
    budget with the Trust Task admission limits, which also run on the crate.

  Behaviour changes. An X-Forwarded-For chain from a trusted proxy that
  cannot be read (a malformed entry, more than 64 entries) is refused with
  400 instead of being charged to the proxy, which gave its sender a second
  bucket and hid a misbehaving proxy. trust_xff_cidrs refuses 0.0.0.0/0 and
  ::/0 at load, on the VTA and the VTC. The VTC's sign-in and room limiters
  refuse a new address once 10,000 are live, where they used to sweep and
  grow. The VTC's unauthenticated 429 no longer carries tower_governor's
  informational x-ratelimit-after header; Retry-After is unchanged.



## [0.33.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.32.0...vta-config-v0.33.0) — 2026-11-04


### Added

- **vta**: Collection for the principal's identifiers — claims, the collector, collection by default off (VTI-NTF-080 – 093) ([#2421](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2421))

* feat(vti-specs): pin vta/collection/{claim,release,list} 0.1

  From trustoverip/dtgwg-trust-tasks-tf#1023 and #1024: a client's
  collection claim on a persona DID, its release, and the listing of who
  collects for each of a context's identifiers (VTI-NTF-080 – VTI-NTF-093).



## [0.32.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.31.0...vta-config-v0.32.0) — 2026-11-03


### Added

- **notifications**: Notify/relay, the VTA's held notifications and the election notice (VTI-NTF-001 – 063) ([#2397](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2397))

* feat(notifications)!: notifications/notify + relay, the VTA's held notifications, and the election notice to a member party (VTI-NTF-001 – 063)

  Implements the Notifications chapter of the VTI specification
  (dtgwg-vti-spec #91, VTI-NTF-001 – 063, Appendix G `election`) over the
  tasks pinned from dtgwg-trust-tasks-tf #1012: notifications/notify/0.1 and
  notifications/relay/0.1 (vti-specs-core), vta/notifications/{list,show,
  dismiss}/0.1 (vti-specs-vta).

  - vta-sdk: `notifications::verify_delivery` -> `VerifiedDelivery`, the one
    way to a notification's members: every layer's type and pinned schema,
    each proof over the JSON as received as its own issuer, each forwarded
    document addressed to the relay carrying it, at most four relays,
    `relayable` honoured (VTI-NTF-042). TASK_* constants, retry_safety
    (notify/relay/dismiss RetrySafe, list/show ReadOnly), typed and `_json`
    client methods for list/show/dismiss.
  - VTA: notify/relay are counterparty tasks (zero-authority claim for a
    sender the ACL does not know); the stated acceptance policy
    (`[notifications]`: an ACL entry, an issuer of a membership credential or
    a party of a relationship credential held in the context, `accept_from`,
    `accept_any`) counts the delivering relayer, never the originator
    (VTI-NTF-030/031); one record per (addressee, originator, notificationId),
    higher revision replaces, dismissal kept (VTI-NTF-022); the same receipt
    whatever was done (VTI-NTF-023); bounds per originator and deliverer
    (VTI-NTF-033); held per context in the new `notifications` keyspace
    (backed up), listed/read/dismissed only with standing there
    (VTI-NTF-050 – 052); lapsed records swept after `retain_lapsed_days`.
  - VTC as originator: an election under a credential roll naming a member
    party is notified to that party once registered and withdrawn (higher
    revision) if cancelled or closed before voting closes (VTI-NTF-060/061);
    the notice is recorded before it is sent and queued on the durable member
    push by the election sweeper, its one sender.
  - VTC as recipient and relayer: notify/relay on the open door, verified and
    held by its stated policy in its own `notifications` keyspace (backed up);
    a relay engine that refuses a decision which has not acknowledged what
    the relay discloses (VTI-NTF-046), relays the document exactly as
    received to every member, keeps whom it relayed to until the period ends
    (30 days without one) and relays every later revision, withdrawals
    included, to them (VTI-NTF-044). No remote surface for the relay decision
    yet: the specification defines no administrator task for it.
  - pnm: `pnm notifications list|show|dismiss`.



## [0.31.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.30.0...vta-config-v0.31.0) — 2026-11-02


## [0.30.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.29.0...vta-config-v0.30.0) — 2026-10-30


## [0.29.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.28.0...vta-config-v0.29.0) — 2026-10-30


## [0.28.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.27.0...vta-config-v0.28.0) — 2026-10-28


## [0.27.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.26.0...vta-config-v0.27.0) — 2026-10-27


## [0.26.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.25.0...vta-config-v0.26.0) — 2026-10-26


### Added

- **vta**: Did:scid:vh:1 identities, create/1.2, and VTA/VTC presentation config ([#2257](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2257))

* feat(vta-sdk): did:scid:vh:1 identity rules and did:scid secret kids (VTI-KEY-160 to VTI-KEY-164)

- **vta**: Operation budgets for Trust Task work (VTI-TRN-029) ([#2264](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2264))

* feat(vta)!: operation budgets for Trust Task work (VTI-TRN-029)

  A VTA offered more Trust Task work than it can serve stops answering in
  time; on a TEE appliance health checks then fail and the watchdog restarts
  the enclave. Three budgets now bound that work, each unset by default:

  - operation_rate_limit_per_sec (+ _burst): the whole appliance, shared by
    REST, DIDComm and TSP.
  - operation_rate_limit_per_subject_per_sec: each client with standing, by
    its DID, charged before the appliance budget.
  - operation_rate_limit_unauthenticated_per_sec: DIDComm / TSP senders
    without an ACL entry (login steps, public tasks, counterparties,
    approvers, refusals), apart from the clients' budget. Past it there is no
    reply, so a flood cannot cost a signature per message.

  A task is charged its weight in signs (vault release 2, DID create and
  delete 10, others 1), after authentication and before it runs. REST
  answers 429 with x-rate-limit-source: vta and scope operations or
  operations-subject; DIDComm and TSP a signed, retryable unavailable with
  retryAfter. A refused document is not recorded (VTI-OPS-026), so a resend
  is a retry.

  The keys are config and tenant-overlay only, never config/patch, so a TEE
  enclave restart keeps them. A zero is refused at load. pnm and cnm explain
  operations and operations-subject refusals.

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



### Fixed

- **vta**: Bound each client and unauthenticated peers by default (VTI-TRN-029) ([#2274](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2274))

VTI-TRN-029 is a MUST: a node bounds what any one subject can consume, and
  bounds unauthenticated peers separately. The operation budgets shipped unset,
  so a VTA nobody sized met neither clause. The per-client share now defaults to
  100 operations a second and the budget for DIDComm / TSP senders without
  standing to 50; there is no setting that turns either off, and a higher value
  loosens them. The appliance budget stays unset by default: its right value is
  a property of the hardware.

  The budgets read an injectable clock (`BudgetClock`), so their tests run on a
  manual clock that does not refill while they run, rather than racing the
  monotonic one. Two tests that send more than the default share in under a
  second (every dispatched verb from one stranger; filling the contact-list cap)
  size the budget they need.



## [0.25.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.24.0...vta-config-v0.25.0) — 2026-10-18


## [0.24.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.23.0...vta-config-v0.24.0) — 2026-10-18


## [0.23.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.22.0...vta-config-v0.23.0) — 2026-10-16


### Added

- **witness**: Witness 0.2 — the member presentation and personhood outcome evidence as spec members, and vta/witness/list ([#1068](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1068)) ([#2147](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2147))

* feat(witness)!: witness 0.2 — the member presentation and personhood outcome evidence as spec members ([#1068](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1068))



## [0.22.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.21.0...vta-config-v0.22.0) — 2026-10-15


### Added

- **vta**: Vta/witness/{open,present,accept} — the VTA is its principal's witnessed party, the client carries the documents ([#1068](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1068)) ([#2123](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2123))

The VTA side of witnessing (P3), per trustoverip/dtgwg-trust-tasks-tf#779
  (rules in vta/_shared/0.5/CONVENTIONS.md). A witness checks that each
  document's transport-proven sender is its issuer and replies to that sender,
  and the relationship DID's one mediator socket belongs to the client holding
  the relationship, so the VTA builds, signs and verifies while the client
  carries every document. The VTA never contacts the witness and never signs as
  itself. vta/witness/request/0.1 is retired upstream and not implemented.

  - open: key custody for the relationship DID (and the member DID) in the
    caller's contexts, distinct DIDs, the VRC/VMC by vault handle, the
    member-link carriage and witness resolution, all checked before anything is
    disclosed. Returns the witness/session document signed as the relationship
    DID and opens a session record.
  - present: checks the handed-back session #response against the record (type,
    issuer = witness, recipient = relationship DID, thread, witness proof)
    through VerifiedWitnessAnswer, re-reads the bound credentials, and returns
    the signed witness/session/submit. Under the member link that carries a
    member presentation in ext["org.openvtc.witness"].memberPresentation.
  - accept: checks the submit #response the same way, then verifies the VWC as
    a VerifiedWitnessOutcome: witness issuer and assertionMethod proof,
    taskContext and task digest over the session document, subject and object
    digest, vwcDigestMultibase. Stores the VWC in the relationship key's context
    with both evidence documents (vault tags witness:session / witness:outcome).
    A repeated accept of the same outcome is answered again and stores nothing.

  The session record lives in a new keyspace, witness_sessions: encrypted,
  excluded from backup, cascades on DID delete, swept by the storage thread. It
  moves opened -> presented -> accepted with compare-and-set transitions.
  sessionUnknown is one answer for unknown, expired, out-of-scope and
  wrong-state sessions.

  Supporting changes:

  - Capability::WitnessRequest (witness-request) is derived by admin and
    initiator, never by application, and is not satisfied by sign.
  - persona_key_for gains a did:peer arm: the document is derived with no I/O,
    and its methods are matched against key records in the caller's contexts.
  - New [witness] config: session_ttl_secs and member_link_witnesses.
  - retry_safety: all three RetrySafe.
  - vta-mcp guard: open and present are Sensitive, accept is Mutating.
  - SDK: VtaClient::witness_{open,present,accept}.
  - trust-tasks-rs floor raised to 0.31.7.

- **vta**: Gate the TEE first-boot admin claim on a pre-registered c… ([#1987](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1987))

* feat(vta)!: gate the TEE first-boot admin claim on a pre-registered claim DID

  POST /bootstrap/request (Mode B) accepted an anonymous caller: whoever
  reached a fresh TEE VTA first claimed admin, gated only by the carve-out
  sentinel, which a hostile host can make vanish by forging its absence or
  dropping its write.

  - pnm: `bootstrap claim-did create|show|discard` mints an Ed25519 claim
    DID before the VTA exists; the private key lives only in the OS
    keyring (file store refused). `bootstrap connect --slug` signs the
    request with it and drops the key once attestation verifies.
  - vta-sdk: optional `claim_signature` on the sealed BootstrapRequest,
    over a domain tag || client pubkey || nonce.
  - vta-config: `tee.bootstrap_claim_did`, settable only via the tenant
    overlay (deny_unknown_fields kept; admin_did still forbidden),
    validated at boot and covered by the attested config digest.
  - vta-service: verify the signature, require client_did == the
    configured claim DID (403, nothing written), then the carve-out;
    burn the claim DID with the sentinel on success.



## [0.21.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.20.0...vta-config-v0.21.0) — 2026-10-13


## [0.20.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.19.0...vta-config-v0.20.0) — 2026-10-12


### Added

- **services**: Complete DIDComm enable with a soft restart and a readiness wait ([#2045](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2045))

* feat(services): complete DIDComm enable with a soft restart and a readiness wait

  `services didcomm enable` published the DID document change but left the
  VTA without a running messaging runtime until the next manual restart. The
  operation now signals `ext["org.openvtc"].restarting` and performs a soft
  restart after the reply reaches the transport send boundary, and `pnm`
  waits for the restarted listener before returning.

  Also fixes a TEE fleet image that could not boot REST-only, by removing the
  baked `[messaging]` placeholder that pre-empted the tenant overlay's
  "materialize messaging only when a mediator_did is supplied" branch.



### Security

- **config**: Runtime config write-backs never write the boot-injected JWT key ([#2046](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2046))

Every runtime operation that persists configuration — `config/patch`, audit
  retention, `services {didcomm,webauthn} {enable,update,disable}` — wrote it
  back by serialising the whole in-memory `AppConfig`. On a hardened or
  KMS-backed VTA that includes `auth.jwt_signing_key`, which boot injects into
  memory precisely so it never reaches `config.toml`; the first such operation
  put it on disk. `VTA_AUTH_JWT_SIGNING_KEY` leaked the same way, replacing the
  file's own key with the environment's.



## [0.19.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.18.0...vta-config-v0.19.0) — 2026-10-11


## [0.18.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.17.0...vta-config-v0.18.0) — 2026-10-11


## [0.17.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.16.0...vta-config-v0.17.0) — 2026-10-06


## [0.16.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.15.0...vta-config-v0.16.0) — 2026-10-06


## [0.15.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.14.0...vta-config-v0.15.0) — 2026-10-05


## [0.14.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.13.0...vta-config-v0.14.0) — 2026-10-04


## [0.13.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.12.0...vta-config-v0.13.0) — 2026-10-02


## [0.12.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.11.0...vta-config-v0.12.0) — 2026-10-02


## [0.11.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.10.0...vta-config-v0.11.0) — 2026-10-01


## [0.10.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.9.0...vta-config-v0.10.0) — 2026-10-01


## [0.9.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.8.3...vta-config-v0.9.0) — 2026-09-30


## [0.8.3](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.8.2...vta-config-v0.8.3) — 2026-09-30


## [0.8.2](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.8.1...vta-config-v0.8.2) — 2026-09-28


### Added

- **storage**: Optional Fjall memory settings for the VTA and VTC ([#1803](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1803))

Add STORAGE_FJALL_BLOCK_CACHE, STORAGE_FJALL_WRITE_BUFFER and
  STORAGE_FJALL_MAX_JOURNAL, plus a matching [fjall] config-file table, so
  an operator can keep fjall's block cache, buffered writes and startup
  journal replay inside a pod's Kubernetes memory limit.

  All three are optional and shared, unprefixed names for every consumer
  (vti_common::config::FjallTuning, apply_fjall_env_overrides). Unset
  leaves fjall's own defaults byte for byte; an env var overrides the
  config file; an invalid, zero, or absurdly small value is refused at
  startup naming the setting. Values accept a plain byte count or a
  suffixed size ("64MiB", "512MB", "1GiB").



## [0.8.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.8.0...vta-config-v0.8.1) — 2026-09-27


## [0.8.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.7.1...vta-config-v0.8.0) — 2026-09-27


### Added

- **attestation**: The TEE attestation reads are public Trust Tasks, over any transport ([#1776](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1776))

* feat(attestation)!: the TEE attestation reads are public Trust Tasks, over any transport

  A TEE VTA answered three attestation reads only as unauthenticated REST routes
  (`GET /attestation/status`, `GET`/`POST /attestation/report`,
  `POST /attestation/config-report`), plus a bare DIDComm protocol arm that
  nothing sent to. Under the rule that every remote API is a spec-first,
  spine-dispatched Trust Task reachable over TSP, DIDComm and HTTPS, they are now
  `vta/attestation/{status,report,config-report}/0.1` (trustoverip/
  dtgwg-trust-tasks-tf#654, trust-tasks-rs 0.23.2), dispatched on the spine.

  Public tasks
  - `vta_sdk::trust_tasks::PUBLIC_URIS` names the tasks a caller may send with no
    identity: no session, no ACL entry, no request proof. A verifier asks before
    it trusts the VTA; the nonce bound into the evidence is what makes a report
    its own, and every response is the VTA's signed operational document.
  - HTTPS: `/trust-tasks` takes an optional credential. An anonymous caller may
    send only a public task (anything else is 401), capped at 64 KB, and those
    requests are charged to the unauthenticated limiter — which charges only
    requests presenting no credential, decided by the extractor's own rule
    (`vti_common::auth::extractor::presents_credential`), so a junk header cannot
    move a request between the two classes.
  - DIDComm/TSP: a sender the ACL does not know gets a zero-authority claim for a
    public task, and `bind_document_to_sender` accepts it unsigned — the spec
    makes the request proof OPTIONAL and HTTPS accepts it unsigned, so refusing it
    here would make the requirement depend on the transport (VTI-OPS-021). An
    attached proof is still verified and bound.
  - A census (`every_public_task_is_proof_optional_and_read_only`) fails if a task
    whose spec requires a proof, or whose dispatch class changes state, discloses
    a secret or acts as its subject, is ever added to `PUBLIC_URIS`.

  Behaviour
  - `report` and `config-report` require a 32-byte verifier nonce; the cached,
    nonce-less report is not carried over — evidence nobody asked for is evidence
    anybody can replay.
  - Failures carry the specs' declared codes: `notAttested` (no provider),
    `noConfigSnapshot` (only the enclave front-end captures one),
    `evidenceUnavailable` (the platform refused a quote).
  - The VTA still requires `issuedAt` on every document (bounding its replay
    record), stricter than the spec; the deploy README examples send it.

  Removed (breaking)
  - The REST routes above and the DIDComm `firstperson.network/vta/1.0/
    attestation/*` arms, with their SDK constants; `TASK_ATTESTATION_{STATUS,
    REPORT}_1_0` become `TASK_ATTESTATION_{STATUS,REPORT,CONFIG_REPORT}_0_1` and
    leave `REST_ROUTED_URIS`.
  - The `TeeAttestation` DID-document service, which pointed at the REST route
    (user decision: removed, not re-pointed). `tee.embed_in_did` and
    `VTA_TEE_EMBED_IN_DID` are **refused** at config load as retired, naming the
    replacement, rather than silently ignored. The shipped Nitro configs drop the
    key; the deploy scripts' health hints point at `/health`.



## [0.7.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.7.0...vta-config-v0.7.1) — 2026-09-26


## [0.7.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.6.8...vta-config-v0.7.0) — 2026-09-26


### Security

- **resolver**: One bounded DID-document cache per node, re-resolved once before a verification fails (VTI-KEY-134) ([#1737](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1737))

* security(resolver)!: one bounded DID-document cache per node, re-resolved once before a verification fails (VTI-KEY-134)

  The VTC ran two DID-document caches: the app resolver built in
  `init_auth`, and a second one the messaging TDK built for itself
  because it was given none. Both used the SDK defaults of a 300 s TTL and
  100 entries. Every DIDComm and TSP message on the mediator socket was
  checked against a cache the REST and Trust Task paths could not see or
  evict. Neither cache was ever refreshed when a verification failed, so
  a peer that rotated was refused as a forger until its entry aged out.

  Bounded TTL (key-roles, dtgwg-vti-spec #42: VTI-KEY-060/062/122/123/134):

  - A new `[did_cache]` section (`vti_common::config::DidCacheConfig`)
    holds `ttl_secs` (default 60, refused outside 1..=300) and `capacity`
    (default 1000). The VTA and the VTC read the same type.
  - The TTL is what bounds how long a key revoked for compromise keeps
    verifying: VTI-KEY-123 allows no overlap, and nothing else notices a
    removal. A new key does not wait on the TTL, because of the refresh
    below. 60 s caps the revocation window at a minute, for one resolution
    per active DID per minute. 300 s, the SDK default and the old
    behaviour, is the ceiling.
  - `vta_sdk::resolver::build_verifier_did_cache_config` builds it, with
    the webvh host policy the VTA already used. The VTC now uses that
    policy too, so the private-host opt-in reaches it as well.

  One cache:

  - The VTC messaging TDK is handed the app resolver.
  - The VTA already shared its resolver. Its fallback when there is no
    app resolver now gets the same bounds, not the SDK defaults.

  Re-resolve once, then fail closed (`vta_sdk::did_refresh`):

  - `resolve_for_vm`: when a cached document does not list the method a
    proof names, re-resolve it fresh once. This covers every Trust Task
    proof on both nodes (`TrustTaskVmResolver`) and the VTC credential/VP
    resolver (`DidVmResolver`).
  - `verify_trust_task_proof_with`: when verification fails and the
    signer's document came from the cache, evict it and verify once more.
    This covers a key id kept with its material replaced.
  - `unpack_refreshing_sender`: when an authcrypt unpack fails, evict the
    sender named in the protected header (`skid`) and retry once. It is
    used on the REST DIDComm auth and refresh paths of both nodes.
  - Each forced refresh is rate-limited per DID (5 s, with at most 4096
    DIDs tracked). A failing proof is something anyone can send, and
    without the limit each one would make this node fetch a third party's
    document.



## [0.6.8](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.6.7...vta-config-v0.6.8) — 2026-09-24


## [0.6.7](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.6.6...vta-config-v0.6.7) — 2026-09-23


## [0.6.6](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.6.5...vta-config-v0.6.6) — 2026-09-23


## [0.6.5](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.6.4...vta-config-v0.6.5) — 2026-09-22


## [0.6.4](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.6.3...vta-config-v0.6.4) — 2026-09-22


## [0.6.3](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.6.2...vta-config-v0.6.3) — 2026-09-21


## [0.6.2](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.6.1...vta-config-v0.6.2) — 2026-09-21


## [0.6.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.6.0...vta-config-v0.6.1) — 2026-09-21


## [0.6.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.5.3...vta-config-v0.6.0) — 2026-09-20


### Fixed

- **rate-limit**: Key the per-IP limiter on trusted-proxy CIDRs, not a global XFF flag ([#1562](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1562))

* fix(rate-limit)!: key the per-IP limiter on trusted-proxy CIDRs, not a global XFF flag

  Replaces the boolean `trust_xff` flag with `trust_xff_cidrs: Vec<CIDR>` (VTA + VTC). The per-IP rate limiter now reads `X-Forwarded-For` only when the request's peer address falls inside an explicit trusted-proxy CIDR allowlist, keying on the rightmost entry.

  Fixes two issues with the old flag: an untrusted peer could forge a leading XFF entry to evade its own limit, and every request behind a trusted proxy shared one bucket — one client's burst could 429 unrelated clients.

  Breaking config change: replace `trust_xff = true/false` with `trust_xff_cidrs = ["<cidr>", ...]`.



## [0.5.3](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.5.2...vta-config-v0.5.3) — 2026-09-18


## [0.5.2](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.5.1...vta-config-v0.5.2) — 2026-09-17


## [0.5.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.5.0...vta-config-v0.5.1) — 2026-09-16


## [0.5.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.4.9...vta-config-v0.5.0) — 2026-09-16


### Added

- **vta-service**: Give did.jsonl its own rate limiter and make VTA 429s attributable ([#1510](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1510))

* feat(vta-service)!: give did.jsonl its own rate limiter and make VTA 429s attributable

  One per-IP tower_governor bucket (burst 10, one token every 5 s) guarded the
  whole unauthenticated branch, including the public did.jsonl routes. A pnm
  command against a self-hosted VTA DID resolves the log and then runs challenge
  + authenticate from the same address, so a few commands in a row were refused;
  the mediator and the VTA's readiness gate fetch the log too. Serving the log is
  a store read with no crypto.

  - The DID-log routes (/.well-known/did.jsonl, the canonical catch-all,
    /did/{did}/log, TEE /attestation/did-log) move to their own per-IP limiter,
    keyed by trust_xff exactly as before, with new [server] keys
    did_log_rate_limit_interval_secs (default 1) and did_log_rate_limit_burst
    (default 60). The auth limiter keeps rate_limit_interval_secs /
    rate_limit_burst. The catch-all stays the only root wildcard, an opaque bare
    404, rate-limited and body-capped.
  - Every 429 from a VTA limiter carries x-rate-limit-source: vta,
    x-rate-limit-scope (auth | did-log | backup-blob), a rounded-up Retry-After
    and a plain body naming the limiter, with no configuration values.
  - Public log responses send Cache-Control: public, max-age=60 and a strong
    sha256 ETag, and answer If-None-Match with 304. 404s carry neither.



### Fixed

- **vta-service**: Trust a recent self-resolution instead of re-fetching per connect attempt ([#1509](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1509))

The mediator supervisor re-confirmed that the VTA's own DID resolves over the
  network before every connect attempt, and each confirmation built a throwaway
  DIDCacheClient and fetched did.jsonl uncached. For a VTA that hosts its own log,
  those fetches land on its own unauthenticated routes from its own address and
  share the per-IP rate limiter (10 burst, one token per 5 s by default) with
  everything else from that address. A run of connects failing for reasons that
  have nothing to do with resolvability (the mediator's negative cache, a
  mediator restart) spent that budget at one fetch per attempt, and the check
  straight after a passed gate fetched the document a second time.

  SelfResolutionProbe, owned by MessagingConnect and shared by the gate and every
  reconnect, remembers when a real network resolution last succeeded and answers
  from that for SELF_RESOLUTION_FRESH_FOR (300 s). Each real check is still a
  fresh resolver built and stopped per check, so the preloaded self-DID entry
  cannot mask anything and no long-lived socket needs stopping on shutdown. Only
  successes are remembered: a failure clears the confirmation and the next
  attempt resolves again on the existing backoff.

  300 s is the default mutable-method TTL of affinidi-did-resolver-cache-sdk, the
  resolver the mediator authenticates us through, so the mediator already acts on
  a copy of our document that old. If the document has become unresolvable
  inside the window, the connect's authcrypt check fails and the backoff governs
  the retry as before.

  run_gate and self_did_network_resolvable keep their signatures and behaviour;
  run_gate_with_probe and SelfResolutionProbe are additive.



## [0.4.9](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.4.8...vta-config-v0.4.9) — 2026-09-16


## [0.4.8](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.4.7...vta-config-v0.4.8) — 2026-09-12


## [0.4.7](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.4.6...vta-config-v0.4.7) — 2026-09-10


## [0.4.5](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.4.4...vta-config-v0.4.5) — 2026-09-09


## [0.4.4](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.4.3...vta-config-v0.4.4) — 2026-09-07


## [0.4.3](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.4.2...vta-config-v0.4.3) — 2026-09-07


## [0.4.2](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.4.1...vta-config-v0.4.2) — 2026-09-06


### Fixed

- **tee**: Make allow_kms_reinit explicit authorization for reinit regardless of KMS failure type ([#1249](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1249))

* fix(tee): make allow_kms_reinit explicit authorization for reinit regardless of KMS failure type



## [0.4.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.4.0...vta-config-v0.4.1) — 2026-08-29


## [0.4.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.3.13...vta-config-v0.4.0) — 2026-08-28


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



## [0.3.13](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.3.12...vta-config-v0.3.13) — 2026-08-26


### Added

- **app-state**: A third store for versioned, namespaced application state ([#1051](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1051))

Applications built on a VTA have had nowhere to keep versioned metadata.
  Adds `vta/app-state/{get,put,list,delete,get-many,put-many}/1.0` — a store
  beside the secrets vault and the credential vault, for JSON an application
  owns and the VTA does not interpret.

  Records are addressed `(contextId, namespace, key)`. The namespace scopes one
  application so several tools can share a context without colliding, and is the
  seam a per-namespace grant would later use — which is why it is part of the
  address rather than a prefix convention on the key. In 1.0 a namespace is
  collision avoidance and NOT a trust boundary: an application with write access
  to a context reaches every namespace in it, and the `put` and `delete` specs
  say so normatively. Isolation means separate contexts.

  Deliberately not built on `vta/memory/*`. `MemoryItem` is `{key, value}` with
  nothing to hang a precondition on, and its `list` returns the whole context —
  but the argument that settles it is that "forget everything" has to stay a safe
  thing to ask an agent, which it cannot be if account state lives there.

  Three properties are why this is a store rather than a field on an existing one.

  **One counter per `(contextId, namespace)`, not per record.** A record's
  `version` is the counter value its most recent write took, so one number is
  simultaneously the optimistic-concurrency token `expectedVersion` compares
  against and the watermark `sinceVersion` compares against. A per-record counter
  serves the first but cannot serve the second — two records' counters are not
  comparable, so no single number means "everything after this point" — and would
  have forced a second sequence kept consistent by hand. The cost is that a
  record's version jumps by whatever its neighbours consumed, which the wire
  contract states: versions are opaque and monotonic, never an edit count.

  **A failed precondition returns the current version AND value.** A bare
  rejection obliges a re-read, and the re-read races the next write; the pattern
  has no fixed point under contention. Returning the winner's view removes the
  race rather than narrowing it, and the spec makes it normative.

  **Delete leaves a versioned tombstone, and the tombstones are reaped.** Without
  one, a consumer pulling from a watermark learns of every create and update and
  never of a deletion, so deleted records resurrect on its next rebuild.
  Retention is `app_state.tombstone_retention_days` (default 30, matching the
  vault's `grace_days`) — a destructive window is an operator's choice, not a
  constant — and `list` advertises the configured value, since a consumer
  schedules against that number. The sweeper runs from the storage thread beside
  the ACL/consent/vault sweepers.

  The sweeper reaps a *prefix*, not a set: each namespace walks its tombstones in
  version order and stops at the first still inside the window. Reaping a later
  tombstone while leaving an earlier one would make the reap watermark
  unstateable — no single number would describe what survives, which is precisely
  what `watermarkTooOld` has to be able to say. `0` days disables reaping, and
  that is enforced at the call site rather than as a zero cutoff, which would mean
  the opposite.

  Version reservation is fsynced and re-seals the TEE integrity manifest, for the
  reason `vti_common::store::counter` gives for BIP-32 counters: a counter
  surviving only in the journal buffer can be re-derived after a crash and reissue
  a used value. Here a reused version means two records collide on one `appv:`
  index key, so one disappears from the change feed and every incremental consumer
  misses that change permanently, silently. A batch reserves a block and pays one
  fsync rather than N; writes that then fail leave gaps, which are safe and
  tested.

  Retry safety: reads are `ReadOnly`, `delete` is `RetrySafe` (a second delete
  finds a tombstone and deliberately takes no new version, so a watcher sees
  nothing), and `put`/`put-many` are `Keyed` — a `put` without `expectedVersion`
  does not converge, and the class is per URI, not per payload.

  Blobs are deliberately out of scope in 1.0; adding a `blobRef` is additive.

  Concurrency is a process-local lock per namespace, not a store-layer
  compare-and-swap. fjall takes an exclusive database lock so two processes cannot
  share a store, and the vsock protocol has no atomic opcode — its
  `insert_if_absent`/`swap` are already non-atomic fallbacks. A CAS today would be
  atomic exactly where the lock suffices and a warn-and-fallback exactly where it
  would need to be real. Recorded in the design note with what would change that.

  Schemas published upstream as trustoverip/dtgwg-trust-tasks-tf#252 and #253;
  this depends on the released trust-tasks-rs 0.11.2, pinned to a minimum patch so
  an older resolve fails as a stale dependency rather than as unspecced URIs.
  Conformance witnesses cover all six URIs, so nothing enters
  `UNSPECCED_DISPATCHED_URIS`.



## [0.3.12](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.3.11...vta-config-v0.3.12) — 2026-08-22


## [0.3.11](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.3.10...vta-config-v0.3.11) — 2026-08-21


## [0.3.10](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.3.9...vta-config-v0.3.10) — 2026-08-20


## [0.3.9](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.3.8...vta-config-v0.3.9) — 2026-08-18


## [0.3.8](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.3.7...vta-config-v0.3.8) — 2026-08-17


## [0.3.7](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.3.6...vta-config-v0.3.7) — 2026-08-16


## [0.3.6](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.3.5...vta-config-v0.3.6) — 2026-08-16


## [0.3.5](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.3.4...vta-config-v0.3.5) — 2026-08-14


### Added

- **nitro**: Un-bake tenant config, deliver to the enclave over vsock ([#939](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/939))

* feat(nitro): un-bake tenant config, deliver to the enclave over vsock

  The Nitro enclave image no longer bakes tenant config.toml into the EIF, so one image (one PCR0) serves every tenant. The entrypoint fetches a versioned config envelope from the parent over vsock:5800 (bounded connect/read timeouts, 1 MB size cap, version check), fails closed unless VTA_ALLOW_DEFAULT_CONFIG=true, and writes /etc/vta/config.toml before start. Adds jq to the runtime; documents the KMS-policy isolation requirement and the tee-mode enforcement floor.



## [0.3.4](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-config-v0.3.3...vta-config-v0.3.4) — 2026-08-13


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


