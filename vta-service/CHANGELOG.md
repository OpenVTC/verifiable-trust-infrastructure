# Changelog

Notable changes to the published crates. Generated from conventional commits by
[git-cliff](https://git-cliff.org) when a release is cut — do not edit by hand.
## [0.100.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.99.0...vta-service-v0.100.0) — 2026-12-08


### Added

- **hcp**: Tell the person's Management Client keys of each removal event ([#3138](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3138))

The VTA tells the person's Management Client keys and the target of each removal event (requested, held, resumed, cancelled, applied, lapsed) with hcp/management-client/removal-notice/0.1 (trustoverip/dtgwg-trust-tasks-tf#1512): best effort, a stable noticeId, TSP then DIDComm with the reconnect resend, re-queued by the sweep for 24 hours, settled only by the recipient's acknowledgement.

- **acl**: Per-room end times and a leaf lifetime cap on an entry's room scope ([#3135](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3135))

* feat(acl)!: per-room end times and a leaf lifetime cap on an entry's room scope

  Layer 2 of the data-rooms agent read limits design note ([#3130](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3130)).

  An item of an entry's room list (`ext["org.openvtc.rooms"]` on
  `acl/grant/0.3` and `acl/update/0.3`) may now be an object
  `{ "roomId", "until" }`. From `until` on the room is out of scope, as if
  unlisted (`AclEntry::may_present_in`), which ends `rooms/keys/present`,
  `rooms/keys/act`, `seal` with `signAsPrincipal` and every member task for
  that room with `permissionDenied`. Before it, the leaf `present` mints
  expires no later than `until`.

  An entry may also carry `ext["org.openvtc.presentation-lifetime-secs"]`, a
  cap of 60 s to 4 h on each presentation leaf, so a withdrawal binds an
  issued leaf sooner. The leaf's `validUntil` is the earliest of
  `PRESENTATION_LIFETIME`, the cap and the room's end time, read from the
  stored entry; the `rooms.keys.present` audit detail records them.

  VTI-ACL-053 extends to both: a granter whose own entry ends a room at T
  cannot write a later or absent end for it, and a capped granter cannot
  write a longer or absent cap.

  `acl/show` and `acl/list` render a room as a plain string unless it has
  an end time, and the cap only when set, so entries without them read as
  before. `rooms_from_ext` reads both forms and refuses unknown object
  members; `pnm acl rooms` gains `--until`, `--leaf-lifetime` and
  `--leaf-lifetime-none`, and `pnm acl get` shows rooms and the cap.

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

- **hcp**: The one store holds VC Evidence (credential-backed) entries ([#3104](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3104))

The one store now holds VC Evidence (credential-backed) HCP entries: a verified credential is stored as the memory item's value exactly as verified (within the 64 KiB memory cap), the sidecar head marks its form, and a read restores it byte-for-byte so the proof still verifies and the status re-check still applies. A vta/memory put over such an item is refused for everyone (only the issuer may revise an issuer-attested entry, HCP 4.2.6); a delete withdraws it. Migration, hard delete and narrowing cover credential entries. Decision 12 of hcp-memory-one-store.md is amended.

- Retire a cryptosuite by configuration (VTI-KEY-013) ([#3099](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3099))


### Changed

- **vta-service**: One SigningContext constructor; the PCS trustee reaches only its own state ([#3163](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3163))

The gated signing oracle's context (keys, imported, internal, contexts,
  acl, key engine, audit sink, caller) was built by hand from AppState in
  six places. SigningStores::of reads those stores once, and
  SigningContext::of(state, auth) is built from it, so the keyspace-reach
  census now finds the oracle's stores in room_issuance.rs alone: 23
  reaches by room, PCS and witness code are gone.

  PersonaTicketSigner keeps a SigningContext instead of the whole
  AppState, and for_member_in builds one from the persona stores and the
  oracle's stores. The PCS trustee engine takes TrusteeDeps: the PCS
  engine's share (PcsDeps), the persona stores, the oracle's stores and
  the verification-method resolver (post-quantum design note, 5.8.3).

- **vta-service**: The passkey requirement check reaches only its own state; the reach census sees broken lines ([#3162](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3162))

passkey_vm_meets_requirement, approver_passkey_meets_requirement and
  has_qualifying_passkey_vm took the whole AppState. They now take
  PasskeyRequirementDeps: the ACL a subject's role is read from, the
  enrolled passkey methods and their attestation records, the attestation
  trust store and the [webauthn.require] settings, read once. The check
  no longer sees the rest of the configuration, which holds the session
  key (post-quantum design note, 5.8.3).

  The keyspace-reach census searched for state.x_ks on one line, so a
  field access rustfmt breaks across lines (state, then .x_ks on the next)
  went uncounted. It now joins those before it searches, and lists the
  eight reaches it had missed: routes/attestation.rs and
  trust_tasks/room_list_delivery.rs reading keys_ks (the published DID log
  and a key record's context; no key material), four calendar-side files
  reading notifications_ks, passkey_requirement.rs reading passkey_vms_ks
  and pcs_member.rs reading pcs_engine_ks. A self-test holds the fix.

- **vta-service**: Audit checkpointing reaches only its own state (CheckpointDeps) ([#3161](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3161))

The checkpoint loop held a whole AppState for the life of the service,
  and the audit/verify report read the configuration. Both now take
  CheckpointDeps: the audit log, its checkpoints, the resident key's
  resolver and verification method, and the cadence read once. The loop
  no longer keeps the configuration (which holds the session key) or any
  other subsystem's records (post-quantum design note, 5.8.3).

- **vta-service**: Presenting a vault credential reaches only its own state (PresentDeps) ([#3159](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3159))

present_to_audience, presentable_as and present_least took the whole
  AppState. They now take PresentDeps: the vault, the holder's key
  records, the persona logs a did:webvh or did:webs holder's key is found
  in, the contexts custody checks, the key engine, the audit sink and the
  status list resolver. Nothing else of the service's state (post-quantum
  design note, 5.8.3: each subsystem gets only its keyspaces).

- **vta-service**: The witness engine reaches only its own state (WitnessDeps) ([#3156](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3156))

The witness engine's operations took the whole AppState. They now take
  WitnessDeps: the keys and the stores the signing oracle gates on, the
  persona logs a party's key is found in, the vault, the witnessed-session
  records, the key engine, the audit sink and the DID resolver. open is
  handed the witness settings alone, so the engine never sees the
  configuration, which holds the session key (post-quantum design note,
  5.8.3: each subsystem gets only its keyspaces).

  PersonaStores gains reborrow, so a deps struct can keep one and hand it
  on without naming the persona keyspaces itself.

- **vta-service**: The PCS engine reaches only its own state (PcsDeps) ([#3154](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3154))

The PCS engine's operations took the whole AppState. They now take
  PcsDeps: the PCS engine keyspace, the key records member keys are
  allocated in, the contexts they derive under, the key engine and the
  audit sink. Nothing else of the service's state, so a defect in the
  engine cannot read sessions, the ACL or another subsystem's records
  (post-quantum design note, 5.8.3: each subsystem gets only its
  keyspaces).

  Callers build PcsDeps::of(state) at the boundary. The member, voter and
  trustee engines still hold AppState (they also sign through persona
  tickets and read the ACL) and are a later slice.

- **did-webs**: Sign key events through a custody-held signer ([#3146](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3146))

An update, rotation or deletion of a did:webs re-derived its key through
  key custody and then took the private bytes out of the `RecordKey` into
  an `affinidi_keri_crypto::Signer`, so the derived key lived on in a
  second holder for the length of the event.

  `CustodyKeySigner` implements KERI's `KeySigner` over the `RecordKey`
  itself: `RecordKey::sign_message` makes each signature and only the
  signature leaves. The qb64 public key it declares is computed from the
  derived key, not read from the record, as `Signer::verfer` did before.

- **vta-vault**: Holder keys sign through custody, not as raw secrets ([#3145](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3145))

Presenting a credential signed with the holder key extracted out of key
  custody: an ed25519-dalek or p256 SigningKey for the SD-JWT kb-jwt, an
  affinidi Secret for the Data Integrity consent receipt and presentation
  proof, and raw SEC1 bytes for an mdoc DeviceAuth. The derived key lived
  on, three times over, wherever those values went.

  `HolderSigner` now holds the custody door's `RecordKey` and implements
  the three libraries' signer traits (`JwtSigner`, the Data Integrity
  `Signer`, mdoc's `CoseSigner`) over `RecordKey::sign_message`, so only a
  signature leaves. `HolderKeys` and `MdocHolderKeys` carry that one
  signer in place of `consent_secret` and `device_private`.

  Breaking (vta-vault): `consent::create`, `consent::withdraw`,
  `consent::holder_suite` and `present::present_di_vc` take
  `&dyn affinidi_data_integrity::signer::Signer` instead of `&Secret`. A
  `&Secret` still coerces at the call site.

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



### Documentation

- **hcp**: Bring the HCP plan, task list and design note up to date ([#3108](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3108))

Brings hcp-plan.md, hcp-tasks.md, hcp.md and feature-flags.md up to date with what is on main (C9, the Management Client and its keys, one-scan, context sources, the one store and its migration, VC Evidence and the status re-check, vta-hcp-client, the TSP and stack fixes), with every undecided item still marked open; and corrects the served count and import's evidence rule.



### Fixed

- **acl**: Create paths write an ACL entry only while the DID has none ([#3160](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3160))

* fix(acl): create paths write an ACL entry only while the DID has none

  The online `acl/create` and `acl/grant` paths already create through
  `create_acl_entry_if_absent`, but the offline and setup create paths
  checked for an existing entry (or did not check) and then wrote with the
  unconditional `store_acl_entry`. A writer landing between the check and
  the write had its entry silently replaced, losing its role, contexts and
  room list.

  Every create path now writes through `create_acl_entry_if_absent`, one
  conditional store batch, and refuses with nothing written when an entry
  exists at write time:

  - `vta acl create`, `vta create-did-key/-peer/-webvh --admin`,
    `vta bootstrap-admin`, `vta context create --admin-did`, setup's
    initial admin and staff seeds: refused with an "already exists" error.
  - `vta context reprovision`: an entry that appeared meanwhile is kept, as
    one that existed before the check is.
  - `vta import-did`: an operator-confirmed overwrite replaces only the
    entry that was shown (`replace_acl_entry_if_unchanged`); a create only
    while still absent.
  - provision-integration treats a create `Conflict` as a reuse only when
    the admin row actually exists.

  Adds concurrent create-vs-create and create-vs-update tests for one DID.

- **vta-external**: A restored account reports its secret unset ([#3152](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3152))

* fix(vta-external): a restored account reports its secret unset

  External-account secrets are excluded from backups, but the account
  record kept the secret's fingerprint and setAt, so `external get`
  showed a secret the VTA no longer held while `probe` reported it unset.

  The restore boot now forgets the secret on each restored account whose
  secret is not stored and sets providerSetupRequired, as
  docs/02-vta/external-accounts.md describes.

- **rooms**: The room list also bounds room-owner issuance ([#3157](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3157))

An ACL entry's room list (ext["org.openvtc.rooms"], with per-room end
  times) gated present, act, seal with signAsPrincipal, the member tasks,
  the keys list and watches, but not the rooms/owner/* tasks. A
  room-scoped entry holding CredentialWrite and a nameable room key could
  invite to, admit to, grant authority in or register a room outside its
  list, or past its end time.

  Every rooms/owner/* task now checks the room it names through
  room_owner::require_owner_room_scope (room_member::require_room_in_scope,
  read from the stored entry, time-aware) right after parsing and before a
  key is named or used, a host is contacted or anything is stored:
  invite, issue-membership, issue-authority 0.2/0.3, register 0.2/0.3,
  anchor, group/create, group/add, group/remove, group/renew and revoke.
  The refusal is permissionDenied, as for the other gated tasks; a store
  error refuses. An entry with no list is unchanged. No owner task mints a
  room's identity, so register is gated by the room it names.

- **rooms**: Name why a host did not answer; a tier the VTA could not read is unavailable ([#3139](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3139))

A community's VTA that could not reach its own VTC refused every member
  removal as `vtc/rooms/community/members/remove:keyHolderRefused`, saying
  only "error sending request for url (...)". Two defects:

  - `vta-service` `outbound::send_rest_to` built its error from
    `reqwest::Error`'s `Display`, which drops the cause in the source chain
    (DNS failure, refused or reset connection, timeout, the guarded resolver
    refusing a non-public address). Nothing logged it, so neither the
    operator nor the VTA's log could say why. The refusal now names the class
    (`vta_sdk::http::describe_send_failure`, read from types the SDK can
    inspect, never peer text) with a correlation id, and the full chain is
    logged under that id.
  - `vtc-service` mapped `rooms/owner/revoke:tierUnknown`, which the
    specification declares retryable and which means the VTA could not read
    the room's tier from its host (this community), to `keyHolderRefused`, so
    the console's hint sent an administrator to the VTC's ACL entry for a
    transport fault. It is now `keyHolderUnavailable`, as `hostUnreachable`
    already is.

- **did-webvh**: Ask the host its head before excusing a stale caller (VTI-B078) ([#3151](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3151))

An update pinned to an older versionId is excused when the local
  confirmed-published marker still names that version: the later publish
  never landed, and refusing would wedge the DID. But the marker is written
  after the publish, so a publish that landed with its marker write lost
  looks the same locally, and a caller the host has moved past was let
  through, losing an update.

  Only the host can tell the two apart. On that excused path, and only
  there, the update now reads the head the host serves (`did/info/0.1`'s
  `logSummary.latestVersionId`, from its stored log, no resolver cache):

  - at or before the caller's version, or no log: proceed, as before;
  - a later version of our chain: the caller is stale; refuse, and heal
    the marker to the host's head (Execute only);
  - a version our chain does not hold: refuse as a divergence.

  A host that cannot answer refuses the update (a retryable publish
  error) rather than excusing it. The stub hosting service answers
  `did/info` with the version last published to each slot.

- **acl**: Read-modify-write of an ACL entry is conditional ([#3144](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3144))

* fix(acl): read-modify-write of an ACL entry is conditional

  Every writer that read an ACL entry, changed it and stored it back did so
  with an unconditional store. A device heartbeat (or register, disable,
  wipe, set-wake) that read the entry just before an administrator narrowed
  it - a room end time, a leaf-lifetime cap, a scope change, an expiry -
  wrote the older entry back, and the narrowing was silently lost after the
  administrator had been told it succeeded.

  vti-common gains a compare-and-set on the bytes read:
  replace_acl_entry_if_unchanged, delete_acl_entry_if_unchanged and
  modify_acl_entry, which re-reads and re-applies the caller's change up to
  ACL_ENTRY_WRITE_ATTEMPTS times and returns Conflict, with nothing written,
  when every attempt loses. The existing update_acl_entry_versioned was not
  enough: it compares the version, and most writers do not move it.

- **audit**: No signature leaves without its audit row ([#3120](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3120))
- **audit**: Log what each retention sweep removes ([#3113](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3113))

The VTA's audit retention sweep ran every session_cleanup_interval and
  threw away the count it returned: success was silent and a failure was a
  bare "audit cleanup error". An operator asking whether pruning works had
  to run pnm audit verify and read the watermark line. On the VTA Farm a
  storage incident raised exactly that question.

- **hcp**: Only the Management Client deletes a context holding HCP entries ([#3127](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3127))

With the hcp feature, a context holding HCP entries is deleted only by a key on the Management Client list in effect; anyone else is refused permissionDenied before anything is removed.

- **hcp**: Gate vta/memory withdrawals; admit the agent's entries/create under a write grant ([#3125](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3125))

A vta/memory delete withdraws an HCP entry only for a key on the Management Client list in effect or the entry's creator (a Context Client or vta/memory writer); hcp/entries/create is admitted for an agent under a write grant.

- **hcp**: Hold Management Client removals under config; notListed under none ([#3119](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3119))

Hold Management Client removals while [hcp] management_client names it, with a fresh delay once it no longer does; answer notListed for remove, primary and cancelRemoval where no list is in effect (trustoverip/dtgwg-trust-tasks-tf#1511).

- **rooms**: A delegate may write a room's profile as its own member identity ([#3112](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3112))

* fix(rooms): a delegate may write a room's profile as its own member identity

  The delegate gate on the rooms custody tasks is now decided for the member
  the request acts as, once resolved. A caller whose authenticated DID is that
  member is nobody's delegate and is admitted whatever its ACL role or declared
  kind; acting as any other member stays refused. This unblocks a VTC, which
  writes community room profiles at its VTA as its own DID on an initiator
  entry and was refused on every attempt.

  Applied to rooms/keys/profile/write, act (a delegate must name itself as
  issuer), seal signAsPrincipal (author), chain and watch (including the
  standing re-check for armed watches). Specs: profile/write 0.1 Authorization,
  act 0.12 item 3, seal 0.3 items 2, watch 0.2 item 1, chain 0.3.

- **health**: Fail /livez once the store is poisoned ([#3101](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3101))

fjall poisons a database when a flush, a journal write or a background
  worker fails, and from then on refuses every write until the database is
  reopened. Its own guidance (fjall::Error::Poisoned) is to let the
  application crash and recover. /livez checked nothing but the HTTP
  server, on the reasoning that a restart cures no storage trouble, so a
  poisoned VTA stayed up, unready and refusing every write, until someone
  restarted it: on the VTA Farm on 6 Dec 2026 that was 100 minutes, with
  the readiness probe failing every 2 seconds and every sweeper, the audit
  checkpoint and shutdown's persist failing alongside it. The restart
  cleared it.

  ReadinessProbe now records when its store check fails with Poisoned, and
  ReadinessProbe::liveness answers 503 {"status":"storePoisoned"} from then
  on. It runs the same cached check as readiness, so a deployment probing
  only liveness still learns of it. Every other failure (a missing data
  directory, a slow disk, a timed-out check, the mediator) leaves the
  process live, as before: a restart cures none of them. The VTA and VTC
  route /livez to it; vti_common::health::livez stays for a service with
  no store.

  The local store probe now flushes the journal before checking the data
  directory, so a store that is both poisoned and missing its directory is
  recognised as poisoned rather than masked by the directory check.

  A test poisons a real fjall database (a flush into a removed tables
  directory) and checks liveness fails.



### Security

- **vta-service**: Vault entries sign in custody ([#3169](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3169))

vault/proxy-login's SIOP id_token decoded the entry's key into an
  ed25519-dalek SigningKey, and vault/sign-trust-task's envelope proof
  loaded it as a Secret. Both now sign through one loader,
  load_entry_signer: the key-custody rule-7 scope check first (an entry
  cannot name another tenant's key or the VTA's own), then
  get_key_signer_internal, whose signer signs and never reads the key
  out. The audit rows are unchanged (internal:vault-proxy-login,
  internal:vault-sign-trust-task and key.internal_use).

  build_siop_id_token takes a Data Integrity Signer and is async; it
  refuses a key that is not Ed25519, since its header says EdDSA.

- **vta-service**: The sealed-transfer producer assertion is signed in custody ([#3168](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3168))

The DidSigned producer assertion on a provisioning bundle loaded the
  VTA's sealed-transfer key as a Secret, decoded its seed into an
  ed25519-dalek SigningKey and signed with a literal domain tag. It now
  signs through InternalKeySigner (get_key_signer_internal: the same
  record checks and key.internal_use row, the key never read out) over
  the SDK's DID_SIGNED_DOMAIN_TAG. The signed bytes and the
  verificationMethod (the key's record id) are unchanged, so the assertion
  is identical on the wire.

  A new test verifies the custody-signed assertion end to end against the
  key's public half and holds that it binds the bundle id; nothing
  verified the signature before. load_vta_key_as_secret had no callers
  left and is removed.

- **vta-service**: The VTA issues credentials with its key held in custody ([#3166](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3166))

Credential issuance (credentials/issue) and the VtaAuthorization
  credential provision-integration issues loaded the VTA's signing key as
  a Secret through get_key_secret_internal, so the private key sat in a
  Secret for the length of the signature. They now sign through
  InternalKeySigner, a Data Integrity Signer from get_key_signer_internal:
  the same record checks (active, never an internal key), the same custody
  door for a derived key and the same key.internal_use row, but the
  private key stays in custody (RecordKey::sign_message, or the key engine
  for an imported key) and only the signature leaves.

  vta-sdk gains issue_vta_authorization_credential_with_signer, taking any
  Data Integrity Signer; issue_vta_authorization_credential delegates to
  it, unchanged for callers.

  The reply and checkpoint signing keys still come from the messaging
  secrets resolver, and the sealed-transfer producer assertion still loads
  a Secret; those are separate changes (post-quantum design note, 5.8.1).

- **vta-service**: Offline key commands derive through the key engine and custody ([#3134](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3134))

Slice 6 of the key engine (post-quantum design note, section 5.8.1).
  Several offline operator commands still loaded the seed and derived keys
  themselves. They now go through the engine and key custody's record door,
  the same as the service:

  - `vta create-did-key` and `vta did-webvh create`
  - `vta keys secrets`
  - `vta auth sign-challenge` and `vta export-admin`

- **vta-service**: The VTA's own identity keys load through key custody ([#3133](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3133))

Slice 5 of the key engine (post-quantum design note, section 5.8.1). Two
  places derived the VTA's own signing and key-agreement keys from the raw
  seed: boot (init_auth) and the offline `vta status` trust-ping. Both now
  go through key custody's record door: authorize_record_derivation, then
  load through the engine.

  - Boot uses key_custody::derive_record_key. A record whose path is outside
    its context's base, is not a derived key, or lies in the instance-secret
    root is refused. The refusal is audited as key.custody_violation and
    logged with security_alert, and auth stays down, instead of the VTA
    serving that key as its own. Before this, boot derived whatever path the
    record named.
  - Each key is derived under the seed generation its own record names.
    Before this, boot derived the key-agreement key under the signing
    record's generation. `vta status` used the active seed for both, which
    is wrong after a seed rotation.
  - The audit sink and the key engine are now built before init_auth.
    AppState takes the same engine.

  The key custody census loses its entries for server.rs and status.rs.
  New test: boot_refuses_an_own_identity_key_outside_its_context_base.

- **hcp**: Cap the live entries one Context Client creates per context ([#3132](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3132))

A Context Client may hold at most [hcp] max_entries_per_client live HCP entries it created in one context (default 10000); a create past it is refused unavailable with retryAfter, counted under the one namespace lock.

- Close open low findings, slice 2 (SEC-4254) ([#3122](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3122))
- Close open low findings, slice 1 (SEC-4254) ([#3126](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3126))
- Close open low findings, slice 4 (SEC-4254) ([#3123](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3123))

Fixed with tests:
  - VTI-B166: authz-context guard strips cfg(test) items by brace matching
    instead of truncating at the first marker; fixture tests run in CI.
  - VTI-B168: a live memory record without key/value/version is a decode
    error, not silently dropped (wipe could report a context empty).
  - VTI-B170/B172: pushes to several profiles share one binding scan.
  - VTI-B180: step-up approve-response authorizes the signer against a
    peeked pending step-up before consuming it.
  - VTI-B196: did:peer invitation keys must be assertionMethod Ed25519.

  Rejected with reasons in the PR: B167, B175, B181, B185, B188, B189,
  B190, B192, B194, B200.

  Also removes a committed .pyc and ignores __pycache__/.

- Close open low findings, slice 3 (SEC-4254) ([#3121](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3121))

* security: close open low findings, slice 3 (SEC-4254)

  Fix VTI-B093 (caught-host gate is now a read allowlist), B096 (durable
  audit row for passkey login), B101 (per-approver NoRoute warn throttle),
  B121 (retry invite revoke, report a live old invite), B122 (npm installs
  with --ignore-scripts), B135 (amortised limiter sweep), B153 (length bound
  before multibase decode), B165 (shell-quote pasteable command values).

  B107, B109, B115, B123, B133, B137, B138, B148, B150, B161 and B162 are
  rejected with reasons in the PR description.



## [0.99.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.98.0...vta-service-v0.99.0) — 2026-12-06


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

- **cli**: Bootstrap requests ask for sealed transfer v2 ([#3092](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3092))

`pnm`/`cnm`/`vta bootstrap request` now write version 2 requests: the
  consumer's X-Wing key, derived from its stored seed and bound to its
  did:key, so producers seal under the post-quantum suite (design note §5.3).

  - The seed of a v2 request is stored as `<bundle_id>.v2.key`; that name is
    the record that this host asked for v2, and `bootstrap open` refuses a v1
    bundle for it (a relay could have stripped the key), naming the fix: send
    the producer the request file, not its did:key and nonce.
  - Producers (`SealedRecipient`, `vta bootstrap seal`) seal to what
    `BootstrapRequest::recipient()` names, after it checks the key binding.
    `--recipient-did` / `--recipient-nonce` stays v1.
  - `OpenedArmored::verify_producer` verifies a producer assertion under the
    bundle's version (v2 binds the KEM key).
  - `pnm bootstrap request --classical` makes a v1 request for the TEE
    mnemonic export, whose task carries only clientDid and nonce.

- **vta-sdk**: Sealed transfer v2 over X-Wing (MLKEM768-X25519) ([#3090](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3090))

A second sealed-transfer suite, its own protocol: X-Wing (HPKE KEM 0x647a),
  HKDF-SHA256, ChaCha20-Poly1305 under the info string
  `vta-sealed-transfer/v2`, so a bundle recorded today stays confidential
  against a later quantum computer while X25519 still holds if ML-KEM falls
  (post-quantum design note §5.3).

  - The consumer's request names the suite. A version 2 `BootstrapRequest`
    carries `kem_key`, the X-Wing key derived from the consumer's Ed25519 seed
    (1216 bytes, too large for a did:key), and `kem_key_proof`, the client_did
    key's signature over the key and the request nonce.
    `BootstrapRequest::recipient()` checks the binding; producers seal with
    `seal_payload_to(&Recipient, ...)`.
  - The armor's `Version` header (1 or 2) is in every chunk's AAD.
  - `open_bundle_v2` refuses a v1 bundle (`SealedTransferError::Downgrade`), so a
    relay cannot strip the key and have the bundle sealed under X25519 alone.
  - A v2 `DidSigned` assertion signs under `vta-sealed-transfer/v2\0` and binds
    SHA-256 of the consumer's KEM key (`verify_producer_assertion_v2_with_pubkey`).
  - v1 is unchanged and stays openable.



### Changed

- **vta**: The session-token key never passes through config ([#3098](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3098))

The VTA's session-token key lives in the encrypted KEYS row
  (`hardened:jwt_key`). Boot used to copy it, base64-encoded, into
  `config.auth.jwt_signing_key`, a struct that is cloned, reloaded across
  restarts and serialised for views, and the server rebuilt it from there.

  - `vti_common::auth::jwt::SessionTokenKey`: the one object holding the
    secret, with no Clone, Debug or Serialize, zeroized on drop.
    `JwtKeys::from_session_key` builds from it; `from_base64_seed` goes
    through it.
  - `server::init_auth` reads the key from the sealed KEYS row into a
    `SessionTokenKey`. Config is the fallback only where no row exists (the
    TEE enclave, whose KMS-sealed key is injected at boot, deferred with
    the TEE work).
  - The hardened boot (daemon and embedded) no longer writes the key into
    config, and `HardenedBootSecrets` no longer carries it.
  - `tests/it/session_key_census.rs` pins every remaining
    `jwt_signing_key = Some(` write with its reason.

  Post-quantum design note §5.8.4. Breaking: `HardenedBootSecrets` loses
  `jwt_key`.



### Fixed

- **hcp**: Box the spine's large futures so the hcp tests keep stack headroom ([#3097](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3097))

Boxes the largest futures on the Trust Task spine and the HCP request path so their state lives on the heap: the document once before dispatch_typed's match, accept_from_proven_sender's body, dispatch_claimed's call sites and policy gate, the hcp refusal recorder and consent push, and vta-hcp's request_grant steps. hcp_a_compromised_keys_writes_are_withheld_until_confirmed now needs about 616 KiB of stack, down from about 2003 KiB. Behaviour is unchanged.

- **hcp**: Refuse control characters in key-forming ids and name ids in row values ([#3077](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3077))

Refuse NUL and ASCII control characters where HCP ids form store keys (threadId, requestThreadId, imported and governed entry ids), name each entry in the erased:, consent: and hcp-transfer: row values with a key fallback for older rows, and run vta-hcp's tests under the key-layout census.



### Security

- **vtc**: Encrypt the delivery outbox at rest and warn when the storage key is cleartext (SEC-4254) ([#3096](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3096))
- **room-host**: Bind host DID before serving (SEC-4254) ([#3095](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3095))

room-host bound its DID (set_host_did) only inside the spawned mediator
  task. An HTTP-only host, or one with --vta-did but no --mediator-did,
  never bound it, and a host with a mediator served HTTP for a window
  before the task did. Either way the spine skipped the recipient binding
  (framework SPEC 7.2 item 5), so a hostile host could forward a signed
  room task it had been sent and have it executed here within the
  freshness window.

  - main binds the identity from every source (--vta-did, mediator
    identity) before the mediator task is spawned and before the HTTP
    listener is opened.
  - New serving_router binds the DID as part of building the HTTP router,
    so the surface cannot exist unbound.
  - didcomm::bind_identity binds DID and answer signer together; serve()
    calls it again idempotently.
  - A host with no identity from any source keeps the documented plain
    HTTP mode (nothing to compare recipient against) and now logs a
    startup warning saying so.
  - Tests: an HTTP-only host with an identity refuses a document
    addressed to another DID; the DID is bound before the first request.

  Also reword vta-service room_group/room_read comments: the presentation
  is an unsigned credential bundle, and the host is bound through the
  signed document's recipient plus issuer-equals-leaf-subject in
  vti-rooms authz (VTI-B110/B112).



## [0.98.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.97.0...vta-service-v0.98.0) — 2026-12-06


### Added

- **vta**: Move a cleartext master seed to a protected backend at boot (D7) ([#3085](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3085))

A VTA's store is always encrypted under a key derived from the master
  seed, so a seed in the plaintext file or inlined in config.toml is refused
  (VTI-OPR-011). An install set up on one of them before encryption became
  mandatory now has its seed moved on its first boot, unattended, to the
  first of: an encrypted_file sealed to the TPM, an encrypted_file keyed by
  the systemd credential vta-seed-kek, or the platform keyring. Never a
  passphrase: a server has nobody to type it. Where none is available the
  VTA refuses to start and names the backends to configure.

  Crash-safe in this order (R2.1): write the seed to the new backend, read it
  back and compare in constant time; rewrite [secrets] in config.toml
  atomically (temp file, sync, rename; the old file kept as .bak unless it
  held the seed); only then overwrite and delete the plaintext file. A
  backend already holding the same seed is accepted as an interrupted move; a
  different seed is never overwritten. A plaintext file left by a move
  killed before deletion is removed on the next boot once the configured
  backend is shown to hold the same seed. Only the selecting keys of the
  file's own [secrets] table change, so environment overrides are not baked
  into it. VTA_HARDENED_ALLOW_INSECURE_SEED_BACKEND=1 keeps a development VTA
  where it is.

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

- **vta-keyspaces**: Declare every VTA keyspace's key layout and attach it at store open ([#3068](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3068))

* feat(vti-common): attach declared key layouts by keyspace name

- **hcp**: Migrate hcp_entries into the person's context source ([#3054](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3054))

Phase 3 of the one-store design note. OneStore::migrate_legacy runs at boot (before anything is served) and after each changed hcp/context-sources/set, before source items are materialized. Each entry in hcp_entries moves in one batch: the memory item under its created key with the author as writer, the sidecar head, every prior version, the id index and an hcpmig marker, so a crash re-runs harmlessly. Erased markers are copied first. A withdrawn entry moves as a sidecar only. An entry with no memory form, or whose key a live item holds, stays in hcp_entries and is served from there. hcp_entries is never written, so the previous release still reads it until phase 4. An id with a migration or erasure marker is never served from hcp_entries again.

  Each entry is re-read and moved under a lock for hcp_entries and then the source's namespace lock, always in that order; a revision, withdrawal or hard delete of an hcp_entries copy takes the first lock and re-checks that the entry was neither moved nor erased, so it is moved with the entry or refused as a stale read. A run that leaves nothing to move records it and later runs stop there; the run before a set changes the setting does not migrate. Decision recorded in the note, section 10 item 18.

- **hcp**: HCP reads and writes the person's context through the one store ([#3051](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3051))

* feat(hcp)!: HCP reads and writes the person's context through the one store

  Phase 2 of docs/05-design-notes/hcp-memory-one-store.md. An HCP entry is a
  memory item of the source context with HCP's metadata in a sidecar in the
  memory keyspace, written in one batch under the namespace lock vta/memory
  takes. vta-hcp gains the EntryBackend seam behind the same HcpStores methods;
  vta-service's OneStore implements it, and vta/memory writes into a source go
  through the same path (an overwrite is a new HCP version, a delete a
  withdrawal). Categories freeze when an item becomes an entry; a vta/memory
  write by anyone but a Management Client key in effect is model-inferred and
  withheld from every Context Client and from export, marked for the
  Management Client in record.metadata.hiddenFromContextClients. A create with
  no source is permissionDenied. Entries in hcp_entries are still served until
  phase 3 migrates them.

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

- **hcp**: Verify VC Evidence credentials on entry create and revise (H3) ([#3040](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3040))

* feat(hcp): verify VC Evidence credentials on entry create and revise (H3)

  The VC Evidence Profile's ingest (HCP 14.5-14.8). hcp/entries/create and
  hcp/entries/revise accept `evidence`. A content credential makes the entry
  issuer-attested and is accepted only from a Context Client authenticated as
  its issuer (HCP 3.7, 14.6), only once verified: an embedded
  eddsa-rdfc-2022 Data Integrity proof by the issuer DID's assertionMethod key
  (VTI-KEY-022), JSON-LD contexts pinned to the bundled VCDM 2.0 and Data
  Integrity 2.0 contexts (never fetched), its validity period, and a Bitstring
  Status List entry through the vault's hardened status-list resolver.
  Otherwise hcp:credentialInvalid naming the check, and nothing is stored.
  Supporting credentials are verified and kept as verified or failed. The
  provider sets each item's verification, a verified content credential records
  the entry cryptographically-verified with assertedBy the issuer, and evidence
  is disclosed under the grant. A revision replaces evidence whole.

  Uses existing workspace dependencies only (affinidi-data-integrity,
  affinidi-secrets-resolver, affinidi-status-list). Tested against the W3C
  vc-di-eddsa B.1 vector; adds fuzz_hcp_vc_evidence. Disclosure-time status,
  resting states, import re-verification and attestation authorizations
  remain, so the profile is not claimed.

- **vta-service**: Vta/dids/resolve trust task (SEC-4254) ([#3060](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3060))

Serves vta/dids/resolve/0.1 (trustoverip/dtgwg-trust-tasks-tf #1508): an
  authenticated holder resolves any DID through its VTA, under the VTA's
  public-hosts-only egress policy, so a browser wallet that cannot vet DNS
  answers never fetches a DID host itself (SSRF through DNS rebinding).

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



### Changed

- **vta**: The offline CLI, setup and the hardened boot seal the store ([#3088](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3088))

Third step of "only the store holds the storage key" (post-quantum-vta
  design note §5.8.2): every non-TEE path that held the key to wrap keyspace
  handles now gives it to the store once and opens handles from it.

  - `vta_support::store_format::seal(store, key)`: read the store in its
    on-disk form, then seal it — what an offline command does before it
    opens a keyspace. `vta_keyspaces::UNENCRYPTED` names the keyspaces a
    sealed store leaves bare (`bootstrap`).
  - `CliStore` seals its store and keeps no copy of the key: `from_store`
    seals (and returns a `Result`), `enc_key()` and the wrapping `keyspace()`
    are gone (`Deref` gives the store's own), and the zeroize-on-drop moves
    with the key into the store.
  - `server::build_app_state` loses its key parameter: the store comes in
    sealed (`run_with`, `CliStore`) or plain (tests).
  - `hardened_bootstrap::load_boot_secrets` seals after the boot migration;
    `vta hardened rotate-jwt`, the seal check and `vta auth sign-challenge`,
    `vta setup` (and its admin and staff seeding), and seal/unseal all seal
    through `store_format::seal`.

  Setup's admin and staff seeding opened a fresh store without reading its
  format, so on a hidden store they wrote their ACL and context rows under
  clear keys, left for the next boot's migration to move. Sealing through
  `store_format::seal` reads the format first, so they are written hidden.

- **vta**: Backup, restore and AppState stop carrying the storage key ([#3087](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3087))

Second step of "only the store holds the storage key" (post-quantum-vta
  design note §5.8.2).

  - `vta_backup::BackupTarget` loses `storage_key`: a target's store is
    sealed under the deployment's key, so its handles come out encrypted and
    the key never passes through the crate. A restore applied at boot seals
    the store first (`restore::apply_pending_restore`); the embedded VTA
    seals right after its boot preparation, so an export cannot race the
    server thread.
  - `AppState.storage_encryption_key` and `VtaState.storage_encryption_key`
    are removed; `BackupAccess` reads the environment off the store.
  - Keys derived from the storage key come from the store for one named
    purpose (`Store::derived_key(KeyPurpose::…)`): the persona correlation
    key and the TEE integrity-manifest MAC key, each derived exactly as
    before, so existing indexes and manifests verify unchanged.
  - `Store::unsealed_keyspace` is the one way to reach rows whatever key wrote
    them, for store maintenance only: a restore's wipe, and its reconcile of
    `internal_keys` rows a previous key sealed.

- **vta**: The store holds the storage key and opens encrypted keyspaces ([#3086](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3086))

* refactor(vta): the store holds the storage key and opens encrypted keyspaces

  First step of "only the store holds the storage key" (post-quantum-vta
  design note §5.8.2). `Store::seal(key, bare)` gives a store its storage
  key once; from then on `Store::keyspace` hands out handles already
  encrypted under it, except the keyspaces declared bare (`bootstrap`), and
  every clone of the store shares it. Sealing again with the same key is a
  no-op; with a different one it is refused.

  The VTA seals its store at the top of `server::run_with`, so the runtime's
  keyspace handles — 64 sites in server.rs and the TSP relationship store in
  the messaging collector — no longer receive the key at all.

  Giving a hiding handle the key a second time used to clear its pending
  hiding flag and fall back to keys in clear; the codec now keeps hiding on
  across a re-key, deriving the index key from the new key. Reachable only
  once a sealed store's handle is given the key again, as a backup does.

  Backup/restore, the offline CLI store, setup and the TEE paths still pass
  the key and move in later steps, with the census that pins the result.

- **vta-service**: Page listings by storage order, scan key records by family ([#3043](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3043))

Prerequisites for hiding store keys (post-quantum-vta design note,
  section 5.1.1). A store that tokenises its keys segment by segment can
  scan only on a declared segment boundary, and it orders rows by token.

  - The did:key engine scanned the "key:did:key:" prefix, which ends
    inside a key id. It now scans the "key:" family and filters on the
    logical key before parsing.
  - keys/list and vault paging compared key ids against the cursor, which
    assumed storage order is id order. Both now resume after the cursor's
    row in whatever order the store keeps. keys/list/0.2 promises only
    "the custodian's own order". A row whose record names another id is
    skipped, since resuming after it would land somewhere else. The #2627
    range read is unchanged.

  Issued-credential listing already sorts in memory, and the HCP audit
  index orders by its time and event id, so neither changes.



### Fixed

- **vta-service**: Refuse setup over an initialized VTA before storing a new seed ([#3078](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3078))

In hardened mode setup generated a seed and stored it in the secrets
  backend before checking the data directory, so re-running it over an
  existing VTA replaced that VTA's seed and only then refused (with an
  AES-GCM error, not the refusal). Any row in the keys keyspace now
  refuses first, read raw so the check holds for plain and encrypted
  stores alike.



### Security

- Refuse unknown members and unsigned documents on unspecced destructive tasks, reserve VTA service ids in webvh create (SEC-4254) ([#3082](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3082))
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

- **vta**: Close consent, issuance-list and role-default authorization gaps (SEC-4254) ([#3072](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3072))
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

- Refuse unsigned refusals and fail closed in authorization gates (SEC-4254) ([#3070](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3070))

A refusal the counterparty is expected to sign is held to the same rule as a
  result, and a store error inside an authorization gate denies.

  - VTI-B053 (vta-sdk): trust-task-error replies are verified like results,
    including the REST non-2xx path; an absent proof is the new typed
    VtaError::UnsignedReply unless trusting_unsigned_replies is set.
  - VTI-B060 (Medium): provision/integration replies are load-bearing - an
    unsigned one is refused even under trusting_unsigned_replies. The in-band
    digestMultibase cannot anchor the bundle; the reply proof is the anchor.
  - VTI-B058: the provision authorization probe verifies first and labels any
    finding read from an unsigned answer as unverified.
  - VTI-B086 (vta-service): outbound verify_reply refuses unsigned refusals
    under SignedByRecipient, so a forged hostRefused cannot discard a pending
    epoch advance.
  - VTI-B160 (vti-trust-task-server): a success the configured signer cannot
    sign is withheld as 500 internalError (not retryable), as the VTA does.
  - VTI-B092: refuse_if_caught refuses the write when the root history cannot
    be read.
  - VTI-B187 (vtc-service): member and role lookup failures in room creation
    governance are faults, not a stranger with no role.

- Opaque internal errors with correlation ids, uniform not-found answers, capped listings (SEC-4254) ([#3069](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3069))

Fixes a batch of Low findings from the SEC-4254 review. Each falls under one of
  two themes.

  Errors and existence oracles
  - Every routed `internalError` passes through one funnel
    (vti-trust-task-server `reject_with`). The cause a handler wrote is logged
    under the error document's id. The wire carries the opaque sentence plus
    "(correlation id urn:uuid:...)" (B113 and every hand-built reason like it).
  - REST: `AppError`'s internal-fault variants (Internal, Config, Io, Store,
    Serialization, SecretStore, Secrets, Vsock) answer 500 with
    `{"error": "internal error (correlation id ...)", "correlationId": ...}`.
    The cause is logged under the same id.
  - The rooms signing and oracle paths keep source chains, serde errors and
    host-chosen reply types in the log, not the message (B094, B095, B176).
  - A body-parse refusal keeps the parser's verdict, which keyring VTI-09
    requires. It drops the line and column, is capped at 160 chars, escapes
    control characters and carries a correlation id (B103).
  - webvh: "absent" and "in a context you cannot reach" now give the same 404
    message, and that message names no context (B114, plus the agent-name
    lookup).
  - keys show, rename, revoke and set-exportable use
    `load_record_in_caller_scope`, so absent and out-of-scope keys get the same
    answer. The internal-key refusal comes after the scope check (B085).
  - persona/claim-types/list sends its operator report (rejected rows, file
    error) to super-admins only. The file error no longer names a path (B106).
  - Reflected peer text is bounded and control-escaped with the new
    `vti_common::error::quote_untrusted`. This covers webvh library rejections
    (B081) and vault format tags (B116).

  Caps
  - `vti_common::pagination::clamp_limit` (default and max, saturating).
    keys/list clamps to 200 instead of accepting a `u64::MAX` limit (B082).
  - rooms/epoch/chain applies `fromEpoch` and `limit` in a descending store
    scan. An absent limit means 500, the schema maximum (B149, B193).
  - vtc/rooms/list pages by keyset in the store
    (`vti_rooms::storage::list_rooms_page`) instead of loading and sorting
    every room per call. The cursor is now `k<base64url room id>`, and an old
    offset cursor is refused as foreign (B157, B199).
  - A presentation may carry at most 16 witness statements, because each one
    scans every relationship (B128, which also bounds B129).

- Sanitize untrusted text before printing or logging (SEC-4254) ([#3064](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3064))

Add one shared helper, vta_sdk::untrusted_text::sanitize_display (and
  sanitize_display_bounded / is_unsafe_display_char): escapes control
  characters (C0, DEL, C1, so ANSI CSI/OSC and CR/LF) and Unicode format
  characters (bidi overrides and isolates, zero-width) visibly, and bounds
  the length with a marker naming what was dropped. It lives in vta-sdk so
  the SDK, vti-common, the CLIs, vta-service and vta-mobile-core all reach it.

  Applied at every print and tracing field the report flagged:
  - VTI-B012 cnm backup import/export: envelope fields, VTC message and
    keyspace counts (counts list capped at 64 lines).
  - VTI-B030 pnm memory recall/plant output.
  - VTI-B032 consent approval prompt (approver set, fallback digest).
  - VTI-B054 trust-task error message bounded and escaped on parse.
  - VTI-B043 consent display_hint escaped and bounded in the mobile core.
  - VTI-B074 device rename log; a heartbeat display name carrying control or
    format characters is now ignored like any other malformed name.
  - VTI-B100 consent.revoke / consent.approver-set audit detail recorded as a
    JSON object instead of key=value text a value could extend.
  - VTI-B144 unauthenticated DID in the auth-challenge warning (128 chars).
  - VTI-B178 approver VIDs with whitespace or control characters are refused
    at approver-set; consent and step-up push logs escape approver/mediator.
  - VTI-B017 enclave-proxy escapes and bounds enclave log lines before
    printing them on the parent (local mirror: the crate is standalone).
  cnm's terminal_safe now uses the shared character predicate.

  Plaintext hops to DID- or operator-named hosts:
  - VTI-B018 pnm refuses a ws:// resolver URL to a non-loopback host, at
    `pnm config resolver-url` and when loading a hand-edited config.
  - VTI-B163 enclave-proxy refuses a ws:// or http:// mediator endpoint from
    a DID document unless the host is loopback.

- **vta-sdk**: Accept only the cryptosuites VTI verifies policy for ([#3065](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3065))

Data Integrity verification across the workspace now restricts the proof cryptosuite to the JCS suites (eddsa-jcs-2022, ecdsa-jcs-2019, mldsa44-jcs-2024), listed once in vta_sdk::data_integrity_suites. Proofs in other suites, including RDFC-canonicalized ones, no longer verify. The vault records a received DI credential's format from its verified proof suites.

- **vta-service**: Replacing a UV key needs the current key's approval (SEC-4254) ([#3059](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3059))

The UV key is the second factor for signing a grant. The transport key that
  authenticates `device/heartbeat` is the first. Until now a heartbeat could
  replace a `hardwareKey`, `prfSealedKey`, `webauthn` or `remoteApprover` UV
  key with the transport key alone. Whoever held a copied browser profile
  could swap the second factor for one they controlled and then have grants
  signed for the member. Only `vtaPin` required the current factor.

  A heartbeat that replaces a UV key of any kind, with a key of any kind, must
  now carry the current key's approval under
  `ext["org.openvtc.uv-key-change"]`. Enrolling where there is no UV key needs
  nothing extra.

  - `vtaPin`: `{ pinProof }`, as before.
  - `hardwareKey`, `prfSealedKey`: `{ decision }`, a `task-consent/decision/0.2`
    signed by the current key.
  - `webauthn`: `{ decision }` signed by the transport key, with a
    user-verified assertion from the enrolled passkey as evidence.
  - `remoteApprover`: `{ decision }` signed by the enrolled approver's
    `did:key`, or `{ "remote": true }` to have the VTA ask the phone.

  The decision is addressed to this VTA, has `issuedAt` within five minutes,
  and approves `payloadDigest == challenge ==` SHA-256 over
  `org.openvtc.uv-key-change/v1|` followed by the JCS form of the new
  enrolment exactly as sent. The domain prefix means no grant decision can
  authorise a key change. A decision's `id` is spent when it authorises a
  change, so it is single use. Refusals ride `details.code`:
  `device:uvKeyChangeProofRequired` / `device:uvKeyChangeProofInvalid`. Every
  replacement and every refused replacement writes a `device.uv-key.replace`
  audit row and logs at `warn` with `security_alert = true`.

  Remote flow (`operations::uv_key_change`): a browser cannot sign as its
  phone, so it sends `{ "remote": true }`. The VTA raises a task-consent
  request bound to the enrolled approver, with one `uvKeyChange` effect
  showing `before` and `after`. It answers `device:uvKeyChangePending` with
  the match code and `expiresAt` (180 s). The browser polls with the same
  heartbeat. When the phone's ordinary decision arrives, the next poll takes
  it, verifies it exactly as an inline decision is verified, and applies the
  change. Further refusal codes: `uvKeyChangeDeclined`, `uvKeyChangeExpired`,
  `uvKeyChangeTooMany` (two in flight per device) and `uvKeyChangeBusy`.

- **vta-service**: Cap pre-rotation keys and rate-limit credentialed login steps (SEC-4254) ([#3058](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3058))

Two findings from the SEC-4254 review, both letting a caller make the VTA do
  a lot of work on cheap input.

  Pre-rotation cap (VTI-B003 / VTI-B174). `preRotationCount` on
  `did-webvh/create` and on an update, its plan included, was caller-chosen and
  had no upper bound. Every key it counts is derived (BIP-32 plus Ed25519) and
  hashed before anything else can refuse the request, and a plan does this
  before any approval. One request could therefore size an unbounded
  derivation loop. The count is now capped at `MAX_PRE_ROTATION_COUNT` (32,
  the bound setup's TOML already enforced and the one `delete` sweeps). The
  cap is checked on create, plan and execute before any key is derived. A
  higher count is refused as a validation error (400, the new
  `UpdateDidWebvhError::InvalidParameter`). The derivation total is also
  computed with a checked add, so a stored record's count cannot wrap it.

  Per-IP limiter on `/trust-tasks` (VTI-B004). The limiter skipped any request
  that *presented* a credential, whether or not the credential was valid. So
  any `Authorization` header, or any one session, removed the throttle on the
  pre-session steps (`auth/challenge`, `auth/authenticate`, `auth/refresh`).
  The handler dispatches those before it looks at the caller, and they resolve
  attacker-chosen DIDs and check signatures. Now:

  - a pre-session document is always charged to its step's bucket, with or
    without a credential;
  - any other document with a credential is served uncharged and charged to
    the `auth` bucket only if the credential is refused (401). Once that bucket
    is spent, the refusal becomes a 429.

  Authenticated callers stay off the per-IP limiter. The operation budgets
  still bound their work.

- **vti-common**: HS384 session tokens, with an EdDSA upgrade window ([#3041](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3041))

Access tokens move from EdDSA (Ed25519) to HS384: an HMAC-SHA-384 under
  a 48-byte key derived by HKDF-SHA-384 (info "vti-session-token/hs384/v1")
  from the existing 32-byte session secret. Only the issuing service ever
  verifies its own tokens, so a MAC is enough. Unlike the Ed25519 signature
  it does not fall to a quantum-capable forger, and it is cheaper to verify
  (post-quantum-vta design note, section 5.2).

  The stored secret, its backups and the TEE JWT key fingerprint are
  unchanged, because the MAC key is derived rather than stored.

  Decode selects a fixed (key, algorithm) pair from the untrusted header,
  and each pair validates only its own algorithm. HS256/HS512 under the
  same key, alg=none and anything else are refused.

  Tokens from the previous version stay valid during the upgrade. An EdDSA
  token is accepted for 24 hours after process start, and only if it was
  issued before start and expires inside that window.



## [0.97.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.96.0...vta-service-v0.97.0) — 2026-12-05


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

- **webvh**: Commit one next update key by default (VTI-KEY-224) ([#3038](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3038))

A did:webvh created without an explicit pre_rotation_count now commits
  one next update key (nextKeyHashes) instead of none. Pre-rotation is the
  log's defence against a future forger of its Ed25519 update keys: an
  attacker who recovers the active update key still cannot authorise an
  entry, because the next one must be signed by a key whose hash was
  committed earlier. VTI-KEY-224 makes committing one the default.

  A caller that wants none says 0 explicitly, as vta/webvh/dids/create/1.2
  allows. Provision-integration mints with the same default.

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

- **push**: Resend an unsettled TSP attempt when its recipient comes back on TSP ([#3032](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3032))

A TSP attempt at a push that waits for an answer, handed off with no
  evidence, is sent again at once when its recipient sends a TSP frame at
  least RESEND_AFTER_RECONNECT after the attempt was queued: once per
  attempt, as a fresh re-signed document on the same thread, inside the
  attempt's window. A TSP frame from such a recipient wakes the VTA's push
  sweep (VTI-TRN-042).

- **hcp**: Context sources set/get 0.1; memory list 0.4 and get 0.3 name the writer ([#3031](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3031))

* feat(hcp): context sources set/get 0.1; memory list 0.4 and get 0.3 name the writer

  Serves dtgwg-trust-tasks-tf #1503 and #1504.

  - vta/memory/list 0.4 and get 0.3 return each item's read-only writer:
    the stored writer DID of that version, or null when none was recorded.
    A put carrying writer fails the closed schema; a writer in ext is
    ignored. Older versions are unchanged.
  - hcp/context-sources/set 0.1: only the Management Client in effect sets
    the person's HCP context over agent memory (one source). The checks run
    in the spec's order: tooManySources, unknownContext, invalidMap
    (duplicatePrefix, prefixExcluded, fallbackExcluded, with excludedPrefix
    and excludedBy), categoryNotAccepted. A changed setting is audited
    first, failing closed, then stored in one backed-up row with the signed
    request. Switching contexts deletes nothing.
  - hcp/context-sources/get 0.1: the Management Client or any proven admin
    reads the setting, maxSources and providerExcludedPrefixes.
  - Provider exclusions: credential/ is always kept out of HCP. Classification
    applies it first and fails closed, and a set mapping a prefix under it is
    refused prefixExcluded, excludedBy provider.
  - vta_hcp::context_sources holds the checks, longest-prefix classification,
    created-entry keys and provenance; operations::hcp::context_items is the
    classified, writer-attributed view HCP reads will build on.
  - SDK methods, census lists, retry classes, conformance witnesses, design
    note and CLAUDE.md updates.

- **hcp**: One-scan grant request (fetch-request 0.1, issued 0.1) ([#3030](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3030))

* feat(hcp)!: one-scan grant request (fetch-request 0.1, issued 0.1)

  The Management Client asks the VTA to fetch a site's signed
  hcp/grants/request (leg A); the VTA fetches it over the outbound path
  (leg B), verifies it over the document as received, holds it for the
  person's consent, and on approval pushes the grant to the site as
  hcp/grants/issued through the push engine (questions 77 and 78).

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

- **memory**: Record who wrote each memory item ([#3028](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3028))

Phase 1 of docs/05-design-notes/hcp-memory-one-store.md (§9): every
  vta/memory put, in every served version, and every tombstone a delete
  writes, now stores the writer's DID beside the item. The writer is the
  caller's authenticated identity (AuthClaims::did, the proven sender),
  never anything the document carries: payload members, issuer and ext
  are ignored.

  - The writer is a private field of the stored app-state record
    (StoredRecord.writer, serde default, skipped when absent), so it is
    recorded per version and adds nothing to a public type. to_wire drops
    it: no wire change.
  - Records written before this change, and 0.1 rows the migration moves,
    read as an unknown writer, never as the current caller.
  - operations::memory gains put_by and delete_by; put and delete keep
    their signatures and record an unknown writer. Generic app-state
    writes record none.
  - Backup export and restore copy MEMORY rows verbatim, so the field
    round-trips; a restore test proves it for a live item and a tombstone.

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

- **push**: Plan answered pushes by the transport a peer last spoke, in bounded rounds ([#3025](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3025))

An HCP revocation notice to a did:key agent went over DIDComm only
  unless the agent had sent a TSP frame in the last five minutes, and its
  one attempt was given the whole 24-hour deadline, so an agent listening
  on TSP alone never received it and the 1, 3, 7, 15-minute retries never
  ran.

  - Transport sightings (vti_common::tsp_reach) now record DIDComm
    senders (proven by authcrypt) as well as TSP senders (proven by
    unpack), keep the last-seen transport for 30 days, and survive a
    restart: the push sweep persists them in the push-records keyspace
    under a digest of the DID, and startup restores them. Freshness is
    never restored. The map is bounded.
  - A push that repeats until answered plans by the transport the
    recipient last spoke: TSP first when that was TSP, TSP behind DIDComm
    when it spoke TSP before but DIDComm since. A plain push still plans
    by freshness alone, so a phone that switched back to DIDComm is not
    held on a silent TSP attempt.
  - Such a push now runs in rounds of answer_backoff: every attempt of a
    round, escalations included, fits inside it, and the next round
    starts when it ends (HCP 9.9).
  - An attempt over DIDComm moves to TSP when its recipient is seen on
    TSP after the attempt was queued, at most once a minute
    (VTI-TRN-042).

- **hcp**: Persistent grants by election, and renewal (C9) ([#3022](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3022))

* feat(hcp)!: persistent grants by election, and renewal (C9)

  Implements the hcp/grants/request 0.2, hcp/grants/elect 0.1 and
  hcp/grants/renew 0.1 pins (HCP 6.1.4, 13.4, 13.6).

  - A request asking for a persistent grant tells the person when the
    election closes: task-consent/request carries
    ext["vnd.trusttasks.hcp-carriage"].electBy (the hold's expiry plus the
    policy election window, 5 minutes by default).
  - Approving such a request issues nothing: the hold awaits the election.
    hcp/grants/elect, from the Management Client, issues the grant once,
    persistent or temporary; a second election is alreadyElected and one
    after electBy electionClosed, both naming the grant in details. Past
    electBy the grant is issued temporary with election none.
  - hcp/grants/request/0.2 answers with election (persistent, declined or
    none); 0.1 is still served, answering as before.
  - hcp/grants/renew issues a new 24 h token under a persistent grant to the
    client it was issued to, proven by its signature and presenting no token.
    Any other client is permissionDenied, recorded as a denied issuance;
    then grantRevoked, grantExpired and renewalLapsed (policy
    renewal_horizon, 30 days by default, at most a year), none retryable.
    The renewal is recorded before the token is minted.
  - Audit: hcp.grant.issued gains election and electionModality.
  - vta-sdk: hcp_grants_request sends request 0.2 and hcp_entries_create
    sends create 0.2 (a required purpose); new hcp_grants_elect and
    hcp_grants_renew; the three tasks are catalogued and classified for
    retry (request and renew retry-safe, elect keyed).
  - vta-mcp: requests are 0.2, and a persistent grant's token is renewed
    before a query once it has under a minute left; a refused renewal ends
    the handle.
  - The MCP guard classifies elect as sensitive and renew as mutating.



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



### Security

- **vta**: Keep secret material out of core dumps and same-user debuggers ([#3037](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3037))


## [0.96.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.95.0...vta-service-v0.96.0) — 2026-12-04


### Build & CI

- **deps**: Re-enable the mediator-backed harnesses on mediator 0.60 ([#3014](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3014))

* build(deps): re-enable the mediator-backed harnesses on mediator 0.60

  affinidi-messaging-mediator 0.60.0 is the first release on the TDK 0.53
  generation (on vta-sdk 0.102), which closes the mediator <-> VTI cycle
  #3005 had to break. Everything it switched off under TEMP(tdk-0.53 cycle)
  comes back:

  - affinidi-messaging-test-mediator 0.60 as a workspace dependency, and the
    `transport-harness` features of vta-service, vta-test-support and
    vtc-service, and vta-mcp's `hcp-e2e`;
  - the full tests/e2e suite, room-host's carrier test, and the vtc-service
    join_didcomm, election and vetting tests gated on the harness;
  - `pnm messaging`, on mediator-admin and mediator-tui 0.60;
  - the mediator-backed CI steps and the join_didcomm soak workflow;
  - the `unexpected_cfgs` declarations that only existed for the gates.

  No TEMP(tdk-0.53 cycle) marker is left.



### Fixed

- **hcp**: The client team's A4/A6 review against HCP 324c4ee ([#2897](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2897)) ([#3012](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3012))

Every item of the client team's review of A4 and A6, checked against
  HCP 2.0-draft-3 at 324c4ee:

  - usableUntil is worked out per grant (HCP 6.2.4, 7.6, 8.6): a delivered
    notice ends only the copies disclosed under its own grant, and an
    abandoned notice no longer revives copies a delivered one ended.
  - A Context Client's person-declared write is recorded `unverified`
    (HCP 3.7), in `standing` and `assertedBy`; the person's own stays
    `authenticated`, an import keeps the exporting provider's assurance.
  - A row whose actor a redaction erased keeps its initiator's role and is
    named `redacted`, never shown as the provider's own act (HCP 3.9, 8.2);
    a client's relinquishment is marked so it is told apart from a revoke.
  - Every event concerning a grant names `authorizingPrincipal` and
    `requestingParty` from the grant (HCP 3.9, 3.4).
  - `data` carries HCP 8.2's members: context.created `version`,
    context.read `maxEntries` and `directives` (directive ids),
    grant.issued `access` (purposes by code only, VTI-AUD-005), `grantType`
    and `expiresAt`, context.shared `entries` (by id) and `purpose`,
    context.imported `outcomes` (`entries` kept as an alias).
  - An entry's `assertion.validUntil` applies first to its `useUntil`
    (HCP 7.6 item 1), per entry, on query, get, create and revise.
  - A retrieval that disclosed nothing counts toward no summary member.
  - The query and get responses are built before `context.read` is
    recorded, so the log holds no disclosure that could not be sent.
  - A client's create records its copy's `useUntil` on context.created, so
    `lastUseUntil` and the summary count it (found while fixing item 1).
  - The VTA warns at startup when `[hcp.client_operator]` is unset
    (HCP 3.2.8).
  - `audit/verify` is run over a chain holding the hcp.* and audit.read
    rows (VTI-AUD-005, VTI-AUD-006).

  Item 9 was fixed by #2905. Item 11 is kept as designed and documented:
  the provider's relevance criteria are the grant's categories, the purpose
  and validity; a zero lexical score means no shared word, not irrelevance.



### Security

- **vta-service**: Hold a console-key authorization to the member's UV decision ([#3020](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3020))

* security(vta-service)!: hold a console-key authorization to the member's UV decision

  A persona's `auth/signing-key/authorize/0.1` enrols a console key of the
  identity at a community for up to 30 days, but `vault/sign-trust-task` signed
  it with no user verification, and `keys/sign-document` signed it, and a wallet
  sign-in's grant, with none of the sign-in checks.

  - `vault/sign-trust-task` gates `auth/signing-key/authorize/0.1` as it gates
    `auth/oob/grant/0.3`: the device's UV decision over the digest of exactly the
    unsigned document (every UV kind, the phone shown the key's fingerprint), one
    signature per document id, and a payload that is exactly the schema's, with
    `identityDid` the persona. Other versions are refused.
  - `keys/sign-document` and `keys/derive-and-sign-document` refuse
    `auth/oob/identify`, `auth/oob/grant` and `auth/signing-key/authorize` in
    every version and registry spelling (`permissionDenied`).
  - The stale "step-up floor" comment on `vault/sign-trust-task` is corrected:
    no step-up applies there unless a policy rule asks for one.

- **vta-service**: A vtaPin verifier that cannot make a proof ([#3018](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3018))

* security(vta-service)!: a vtaPin verifier that cannot make a proof

  A vtaPin UV key enrolled K (the browser's PBKDF2 output) as its verifier and
  proved a PIN with HMAC-SHA256(K, message). Checking an HMAC needs its key, so
  the VTA stored K: anyone who could read that ACL-keyspace row (a backup, a
  replica, a log) could make a valid pinProof for any grant without the PIN and
  without meeting the guess limit.

- **vta-service**: Stop passkey login disclosing enrolment (VTI-SES-007) ([#3016](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3016))

* security(vta-service): stop passkey login disclosing enrolment (VTI-SES-007)

  `POST /auth/passkey-login/start` answered 403 "DID not in ACL" for a subject
  with no ACL entry and 200 for one with an entry, so an unauthenticated caller
  could test whether a DID is enrolled. #1405 closed this on the challenge
  operation; the passkey route kept the old gate.

  Start now answers every DID with a challenge and stores a session only for an
  enrolled subject, through the same `validate_did` and `has_effective_entry`
  hooks the challenge operation uses. A challenge issued to anyone else cannot be
  redeemed.

  Finish gave a distinct 401 message per cause ("session not found", "challenge
  expired", "assertion verification failed: ..."), which told the two apart one
  request later. Every failure reachable before the assertion verifies now
  answers "authentication failed"; the cause goes to the log. Its configuration
  is read before the session lookup, so a VTA without `public_url` answers every
  caller alike.

  What a caller sees differently:
  - an unenrolled DID gets 200 at start and 401 at finish, not 403 at start;
  - finish gives one message for every refusal;
  - start refuses a DID method outside `allowed_did_methods` on TEE builds, and
    fails when no JWT keys are configured.

  Not changed here: this route has no per-DID cap on outstanding challenges
  (VTI-SES-005). The branch is a copy of `handle_challenge`'s, not a call to it,
  because that handler also attests the challenge and marks the session
  `tee_attested`, which this route has never done.

  Refs FTL-30737.



## [0.95.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.94.0...vta-service-v0.95.0) — 2026-12-03


### Added

- **hcp**: Serve HCP 324c4ee's create 0.2, revise and withdraw 0.3, import 0.2 ([#3008](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3008))

The VTA side of dtgwg-trust-tasks-tf #1492. A required write purpose,
  checked against a client's grant (HCP 6.1.5.2) and recorded for the
  Management Client (question 70); the completion-only result (HCP 5.6),
  including a redelivered create or revise at or after its useUntil, at
  create's own redelivery path and the spine's duplicate-execution record
  (question 71). Import 0.2 is 0.1 read both ways; chunked finalize stages a
  valid 0.2 result. The superseded versions are served unchanged.

- Hidden vetting, voting and events on PCS 0.2 (pcreds) ([#3007](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3007))

* feat!: port hidden vetting and voting to the pcreds API of PCS

  Upstreams the VTI port from OpenVTC/openvti-pcs-mono-repo commit 13998c5
  ("vti: port vetting, voting, VTA and VTC to the pcreds API of pcs/"),
  code changes only (the snapshot's CHANGELOG/CLAUDE.md deletions are not
  carried over). It targets the pcreds API as it stood before PCS 0.2's
  curve swap; the next commit moves it to PCS 0.2.



## [0.94.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.93.0...vta-service-v0.94.0) — 2026-12-03


### Added

- **hcp**: Chunked HCP export and import ([#3004](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3004))

* feat(hcp)!: chunked HCP export and import

  Serves the six tasks of trust-tasks-tf #1486, all 0.1, behind the `hcp`
  feature: `hcp/export/initiate`, `hcp/import/initiate`,
  `hcp/transfer/put-chunk`, `hcp/transfer/get-chunk`, `hcp/import/finalize`
  and `hcp/transfer/end`. An export or import too large for one Trust Task
  document moves in the backup family's `chunkedTrustTask` chunks, reusing
  `vti_common::backup_transfer::chunked` unchanged (staging, the manifest,
  digest checks, sliding expiry, the sweeper).

  - export/initiate is authorized as `hcp/export` and stages exactly the
    document `hcp/export/0.1` answers (`vta_hcp::export::export_document`),
    recording one `context.exported` before anything is staged; an export
    over the transfer's 64 MiB bound is `tooLarge` and records nothing.
  - import/initiate is authorized as `hcp/import` and commits the digest,
    size and per-chunk digests, `dryRun` and `categoryMap`; finalize
    assembles and verifies the upload, runs exactly `hcp/import`'s import
    (all or nothing, its outcomes and events, an erased entry never
    reinstated), discards the upload and stages the result; never twice.
  - A transfer belongs to the VID that opened it: anyone else gets the
    task's `notFound`. The opener's authority (still the enrolled
    Management Client, proven each request; the opening management token's
    expiry) is held for its life, and when it ends the transfer is ended
    (`terminalState`). The binding keeps the token's expiry, never the
    token or its hash.
  - Staged bytes live in the new `hcp_transfers` keyspace (excluded from
    backup) and `<data_dir>/hcp-transfers`; a hard delete ends every
    transfer whose bytes name the erased entry; `get-chunk` is classified
    `Secret`, so no chunk is kept in the duplicate-execution record.
  - `vti_common::backup_transfer::chunked::get_chunk_for` serves a chunk to
    an owner whose authority the caller established (additive).

  Breaking (vta-service): `HcpState` gains `transfers` and `transfer_dir`,
  and `HcpState::build` takes the transfer directory.

  The six pins come from a registry built from the #1486 branch, with the
  lock's registry reset to https://trusttasks.org; they must be refreshed
  from trusttasks.org once #1486 merges and publishes.

- **hcp**: A listed grant names the request it was approved from ([#3003](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3003))


### Build & CI

- **deps**: Move to the affinidi TDK 0.53 generation ([#3005](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3005))

* build(deps)!: move to the affinidi TDK 0.53 generation

  The workspace moves to the coordinated breaking TDK release that removed
  deprecated and dead API (affinidi-tdk-rs #1204): affinidi-tdk 0.53,
  affinidi-tdk-common 0.9, affinidi-messaging-sdk 0.54,
  affinidi-messaging-didcomm 0.17, affinidi-crypto 0.5, affinidi-did-common 0.6,
  affinidi-secrets-resolver 0.7, affinidi-data-integrity 0.10,
  affinidi-did-resolver-cache-sdk 0.10, affinidi-did-resolver-traits 0.3,
  affinidi-did-webs 0.15, agent-names 0.3, affinidi-oid4vc-core 0.2,
  affinidi-openid4vci 0.3, affinidi-openid4vp 0.2, affinidi-status-list 0.3,
  affinidi-messaging-delivery 0.3.5, affinidi-vc 0.3.4, affinidi-sd-jwt 0.2.3,
  affinidi-mdoc 0.6.4, with trust-tasks-didcomm 0.46, trust-tasks-https 0.45,
  trust-tasks-tsp 0.45, didwebvh-rs 0.8.5 and dtg-credentials 0.17.



## [0.93.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.92.0...vta-service-v0.93.0) — 2026-12-02


### Added

- **vta**: Sign checkpoints over the audit log's hash chain ([#3001](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3001))

The VTA's audit log is a hash chain, and an unkeyed one: anyone who can
  write the store can restamp it after an edit, or cut its tail and leave a
  shorter chain that still verifies. The VTC already signs checkpoints over its
  log ([#708](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/708)); the VTA did not. Every HCP event is a row of this log, so the HCP
  audit log stood at HCP 8.7's `hash-chained` level.

- **hcp**: Grant.issued names the request it was approved from ([#2998](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2998))

A Management Client could not tell which grant an approval produced: neither
  the consent request nor grant.issued named the other, so Keyring matched by
  client and a time window and refused when two approvals overlapped.

  grant.issued now records the held request's threadId (requestThreadId in
  hcp/audit/read's data; HCP 8.2 lets a provider add members). That thread is
  the consent request's parentThreadId, so each approval matches its grant
  exactly. The generated Grant type keeps no added members, so hcp/grants/list
  cannot carry it until the suite adds it.

- **hcp**: Serve hcp/import for the Management Client ([#2997](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2997))

* feat(hcp)!: serve hcp/import for the Management Client

  The Management Client loads an HCP export into the person's instance
  (HCP 5.4.3), the counterpart of hcp/export ([#2979](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2979)), pulled forward from V2.

  - Management Client only: DID-proven with no token, or a Management Client
    token; a Context Client's token and a caller without the admin role are
    permissionDenied.
  - The whole export is read first, from the payload as received: a standing
    rule with neither operators nor requires refuses the import with
    malformedRequest and nothing written.
  - One outcome per entry: a deleted entry (never reinstated) and an exact
    duplicate are skipped; an id held with other content (never overwritten),
    or an entry this VTA does not accept (entry 2.0, person-declared, no
    evidence or relationships, and a record that renders as a complete Entry),
    is rejected; the rest are imported with their version, assertion and
    exported provenance (EntryAuthorRecord::Imported).
  - categoryMap replacements record context.recategorized; standing rules and
    directives are applied as the person's own under their own ids (rule.set,
    directive.set), and a rule may end a grant as hcp/rules/set does.
  - context.imported lists each entry's id and outcome; every event is recorded
    before anything is written, failing closed. A dry run records and writes
    nothing.

  Breaking for vta-hcp: HcpEventKind::ContextImported changes the type of
  HcpEventKind::ALL. HcpProvider::import has a default; EntryAuthorRecord and
  HcpEvent are #[non_exhaustive].

- **hcp**: Serve hcp/rules/{set,list,remove} and enforce standing rules ([#2992](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2992))

The Management Client sets, lists and removes standing rules (HCP 6.3), by
  its proof alone or with a Management Client token; a Context Client's token
  is permissionDenied. ruleId, effect, setBy and createdAt are the provider's;
  rule.set and rule.removed are recorded before the change, failing closed; an
  unknown or removed ruleId is permissionDenied (question 27).

  A rule binds from the moment it is set: the per-request check refuses a named
  category it denies the grant's Client Operator and drops denied ones from a
  query naming none; an entry any category of which is denied is withheld from
  query, get, revise and withdraw; a live grant every category of which is
  denied is revoked, grant.revoked recorded and its notice pushed. A new grant
  never reaches a denied category, the consent checklist marks each excluded
  one (HCP 6.1.6), and a request every category of which is denied is never
  issued. The export now carries the rules.

  The VTA records no client conformance claim (HCP 18.1), so a rule with
  requires applies to every client of its operators; it issues no detail
  carrying onwardSharing, so no notTo to extend. Rules live in hcp_directives
  under rule:.

  Breaking for vta-hcp: HcpEventKind::{RuleSet,RuleRemoved} change the type of
  HcpEventKind::ALL.

- **hcp**: Serve hcp/grants/list and hcp/directives/{list,remove} ([#2991](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2991))

Pulled forward from V2 for Keyring, the Management Client.

  hcp/grants/list/0.1 (HCP 9.4.6): the Management Client, DID-proven with no
  token or with a Management Client token, is listed the person's grants with
  the status asked for (active when none is), each with its status now
  (revoked once tombstoned, expired past expiresAt), paged by an opaque cursor
  bound to the status. A Context Client presenting its own token is listed its
  own grant alone, delegation withheld (the suite's question 19), so the agent
  is admitted to this task beside its others. Reading a list records no event.

  hcp/directives/list/0.1 and hcp/directives/remove/0.1 (HCP 6.4, 9.4.15):
  governance, the Management Client's. The list is every directive held,
  oldest first. A removal records directive.removed (id, action, effect,
  categories, operators, setBy; never the text) before the directive is
  forgotten, failing closed; an unknown or already-removed directiveId is
  permissionDenied (question 27).

  Breaking for vta-hcp: HcpEventKind::DirectiveRemoved changes the type of
  HcpEventKind::ALL. The new HcpProvider methods have defaults and
  NotPermittedCause (non_exhaustive) gains UnknownDirective.

- **hcp**: Serve hcp/entries/{hard-delete,confirm,set-categories,restrict-purposes} for the Management Client ([#2990](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2990))

* feat(hcp)!: serve hcp/entries/{hard-delete,confirm,set-categories,restrict-purposes} for the Management Client

  Pulled forward from V2 so Keyring can govern an entry it names by entryId:

  - hard-delete (HCP 5.4.2): erases the entry and every version in one
    compare-and-set batch; nothing returns it again (get, query, export); a
    second hard delete is the same permissionDenied as an unknown entry.
  - confirm (HCP 3.8, 4.7.3): appends a confirmation record (the person's own
    subject.id as confirmedBy) to the current version; rejected sets the entry
    deleted, confirmed sets it active; a Context Client's disclosure carries the
    standing; a revision starts with none.
  - set-categories (HCP 4.2.1, 4.5): replaces the categories whole; the grants
    that reach the entry follow at once.
  - restrict-purposes (HCP 4.2.6, 9.4.10): sets or removes the person's
    narrowing (an empty list permits nothing, null removes it), honoured with
    the asserter's list by query and get, and kept by a revision.

  None of the three makes a new version; a stale expectedVersion is
  hcp:versionConflict after the authorization checks. Each records
  context.hardDeleted, context.confirmed, context.recategorized or
  context.restricted before the change, failing closed. Governance: Keyring,
  DID-proven with no token or with a management token; a Context Client's
  token, a caller without the admin role and the agent are permissionDenied.

  Breaking for vta-hcp: four HcpEventKind variants change the type of
  HcpEventKind::ALL, and EntryRecord gains confirmations and
  restricted_purposes (both default when absent, so stored rows read
  unchanged). The provider methods have defaults.

- **vta-sdk**: Keep the granter a key swap answers with, as SessionStore::granted_by ([#2985](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2985))

A client handed a throwaway key is rotated onto its own key by
  ensure_authenticated / connect (acl/swap-key/0.1). The swap answers with the
  entry it moved, createdBy included and preserved exactly (VTI-CLT-029), but
  rotate_key_over_client discarded it. The rotated DID cannot read its entry
  back: it holds no admin or initiator role, so acl/show is refused, and whoami
  does not carry createdBy. An agent that must check who granted its pairing
  therefore had no way to learn it.

  The session now records the answer's createdBy, and
  SessionStore::granted_by(key) returns it. Session is private and the field is
  serde-defaulted, so stored sessions read unchanged; nothing public changes
  shape. A client that swaps its key itself already gets the whole entry from
  VtaClient::swap_acl / swap_acl_for.



### Fixed

- **hcp**: A hard delete survives a restore and a redelivery ([#2996](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2996))

* fix(hcp): a hard delete survives a restore and a redelivery

  HCP 5.4.2: a hard delete is permanent and the entry is never returned again,
  by any operation. Two ways it came back, both recorded as divergences in
  hcp.md §12 by #2990:

  - A restore of a backup taken before the delete brought the entry back. The
    delete now writes an `erased:<entryId>` marker (id only) in the same batch as
    the erasure. A restore carries every marker id across its wipe in
    `bootstrap` (the one keyspace it never wipes, so a crash after the wipe
    re-runs with the ids in hand) and erases each restored copy again before the
    store is read; the carry is dropped once the restore finishes.
  - The duplicate-execution record kept, for the acceptance window, responses
    that carried the entry. The delete now strips every stored hcp/* response
    that names the entry, and every stored hcp/entries/query response (which
    names entries only by a grant-scoped ref), keeping the record so nothing runs
    twice: a redelivery is absorbed with no body. hcp/export is included;
    erasure wins over its answer-the-original rule, recorded in §12.

  vti-trust-task-server gains StoreAcceptedIds::forget_responses.



### Security

- **vta**: An ACL entry can limit which rooms it presents in ([#2993](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2993))

* security(vta)!: an ACL entry can limit which rooms it presents in

  An entry may name the rooms its subject presents or acts in as the person,
  AclEntry::presentation_rooms, carried on the wire as
  ext["org.openvtc.rooms"] on acl/grant/0.3 and acl/update/0.3. Absent is
  every room, an array is only those rooms, and an empty array is no room,
  never a wildcard; null on an update clears it.

  The gate, room_member::require_room_in_scope, reads the stored entry on
  every request and sits at each chokepoint that acts as a persona:
  room_oracle::principals (rooms/keys/present, act) and room_member's
  acting, acting_as and member_as (seal with signAsPrincipal and the member
  tasks). rooms/keys/list leaves out-of-scope rooms out. A granter limited
  to rooms can grant only a subset (VTI-ACL-053). pnm acl rooms sets it.

- **rooms**: Never raise an epoch floor past the epoch held ([#2995](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2995))

A room admin's signed rooms/epoch/prune request is the authority for an epoch
  floor (trust-tasks-tf #1477), but a prune a host refused with notAhead is still
  admin-signed. Relayed to a key holder, its beforeEpoch could reach the room
  epoch the key holder holds and discard the keys it reads at now.

  verified_floor now also requires beforeEpoch below the room epoch this key
  holder holds - the rule rooms/epoch/prune/0.2 gives hosts - for chain, backfill
  and catch-up alike. A key holder behind the room refuses a floor it cannot yet
  reach and learns it again once catch-up brings it current. The embedded
  prune's recipient (the host) and its age stay unchecked: a floor only rises,
  so an older authority re-applies the room's decision.

- **rooms**: Raise an epoch floor only on the room admin's prune ([#2994](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2994))

A floor makes a member's key holder discard keys for good, and until now it
  was raised on a bare number: relayed by the member's client on
  rooms/keys/chain/0.2, or served by whichever host the caller named on backfill
  and catch-up. Nothing maps a room to its host, so a host's number is not the
  room's decision (trust-tasks-tf #1477, EpochFloorAuthority).

  Hosts keep each prune request exactly as received and serve it as
  epochFloorAuthority on rooms/epoch/chain/0.3 (vti_rooms_host::dispatch_received).
  The VTA raises its floor only on a verified authority: a prune of this room,
  its proof made by its issuer, a chain from the room conferring admin at its
  issuedAt, not withdrawn (vti_rooms_dtg::floor, room_group::verified_floor).
  rooms/keys/chain/0.3 and rooms/keys/backfill/0.3 are served; 0.2 keeps rungs
  and raises no floor; #2947's cap is removed; backfill and catch-up fetch with
  epoch/chain 0.3, falling back to 0.2.

- **vta**: Refuse a disabled or wiped device over DIDComm and TSP ([#2989](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2989))

A bearer request already takes its authority from the stored entry and
  refuses a disabled or wiped device (current_authority). The intrinsic-sender
  path, auth_from_did, still checked expiry only, so a device cut off by
  device/disable or device/wipe kept its role over DIDComm and TSP.

  auth_from_did and room_key_watch::standing_of now read the same rule
  (VTI-ACL-001, VTI-ACL-004). There is no per-task exception: no answer tells a
  device its own state, and the tasks that check device state themselves only
  refuse it. Such a sender falls to the zero-authority paths like any DID the ACL
  does not know.

- **vta**: Provision agents without persona signing ([#2988](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2988))

A template of kind ai-agent (ai-agent, ai-agent-peer) is a delegate acting
  for the person: it signs with the keys minted into its own bundle. Its
  administrator entry is now written with an explicit capability list, the
  admin role less every persona-signing capability (sign, sign-sshsig,
  sign-jws, sign-csr, sign-document, sign-trust-task), so the VTA's signing
  oracle refuses it. Every other template kind keeps what its role implies,
  and the application role's default is unchanged.



### Chore

- **vta-sdk,vti-common**: Remove dead legacy DIDComm protocol API ([#2987](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2987))

Management moved to Trust Tasks, but vta-sdk still exported the
  `firstperson.network/protocols/*/1.0` message-type constants and request
  and result bodies of the old raw-DIDComm management protocols. Nothing
  sends or routes them. A search of every local consumer (cierge, the
  mediator, webvh service, trust registry, ENM, VGI, VTN, push gateway, the
  browser plugin and the other Rust and JS/TS repos) found no references.

  Removed from vta-sdk:
  - the `protocols::protocol_management` module (40 services-management and
    mediator-management constants)
  - the 110 `firstperson.network` constants in `acl_management`,
    `audit_management`, `context_management`, `did_management`,
    `did_template_management`, `key_management`, `seed_management` and
    `vta_management` (including `PROTOCOL_BASE` in each)
  - the modules `acl_management::{get,list,delete}` and
    `context_management::update_did`, which held only unused bodies
  - `SwapAclBody`, `SwapAclResultBody`, `SwapKeyResponseBody`,
    `UpdateAclResultBody`, `ChangeRoleResultBody`, `GetKeyResultBody`,
    `GetContextResultBody`, `UpdateContextResultBody`, `ListDidsWebvhBody`,
    `credential_exchange::PendingListBody` and
    `protocol::EnableDidcommConflictBody`



## [0.92.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.91.0...vta-service-v0.92.0) — 2026-12-02


### Added

- **hcp**: Serve hcp/entries/get/0.3, purpose optional for the Management Client ([#2982](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2982))

Pins hcp/entries/get 0.3 (dtgwg-trust-tasks-tf #1473) beside 0.1 and 0.2,
  which the re-pin marks superseded, and serves it behind `hcp`.

  - With no accessToken (the enrolled Management Client, DID-proven, by
    entryId, through `tokenless_management`), `purpose` may be left out: it is
    recorded on the context.read event when stated and never checked; absent,
    the event carries no purpose (the suite's question 60).
  - With a token, `purpose` is still required: a token request without one is
    malformedRequest (`entry_ops::PURPOSE_WITH_TOKEN`); with one, 0.3 is 0.1.
  - `HcpProvider::get_entry_managed` and `entry_ops::get_managed` take the 0.3
    payload (purpose optional); 0.1 (by a management token) and 0.2 payloads
    read as 0.3 and are answered in their own version's shape. These methods are
    unreleased since #2969, so no `!`.
  - Wiring: TASK_HCP_ENTRIES_GET_0_3, dispatch, KNOWN_FEATURE_GATED_URIS,
    agent admission, event mapping, RETRY_SAFETY (ReadOnly), a conformance
    witness, HCP_URIS and the guard's pinned count (19).
  - Docs: hcp.md (the question-60 departure from HCP 5.2.2), hcp-plan.md,
    hcp-tasks.md, the three CLAUDE.md files.

- **vta**: One calendar connector for several contexts, a calendar per context, and why a way in is not offered (VTI-CAL-127 – 132) ([#2981](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2981))

* feat(vta)!: one calendar connector for several contexts, a calendar per context, and why a way in is not offered (VTI-CAL-127 – 132)

  Pins and serves vta/calendar/connectors/{create,list,show,update,remove}/0.3 and
  connectors/providers/list/0.2 (trustoverip/dtgwg-trust-tasks-tf#1471), keeping 0.2 and 0.1
  served for older clients.

  VTI-CAL-127 – 130: every context a connector writes gets a calendar of its own at the
  provider (Google, Microsoft Graph, CalDAV), named by coverage[].calendarName or
  "VTI — <context>", found again by a per-context marker (Google description, a Graph
  extended property, a CalDAV address fixed by connector and context). Each context's entries
  are written only into its own calendar. The sweeper alone makes, renames and deletes them;
  update reconciles under the lock, so its answer shows a context added `creating` and one
  dropped `removing`. Dropping a context, or the configuring party losing standing there,
  stops writing it at once, deletes its calendar with what was written, and stops its busy
  time counting there (busy_counted now checks standing). remove deletes every context's
  calendar unless keepCalendar. calendars[] (name, state; never the provider's id) is in every
  0.3 answer. list 0.3 answers each connector once across contexts. A context without standing
  is permissionDenied at 0.3, coverageInvalid before it. A connector made before has its single
  calendar adopted by its home context (renamed, its rows moved) and the others made on the
  next pass.



## [0.91.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.90.0...vta-service-v0.91.0) — 2026-12-01


### Added

- **hcp**: Serve entries/{get,revise,withdraw} 0.2 for the Management Client ([#2977](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2977))

* feat(hcp): serve entries/{get,revise,withdraw} 0.2 for the Management Client

  Pins hcp/entries/{get,revise,withdraw}/0.2 beside 0.1 (dtgwg-trust-tasks-tf
  `accessToken` being optional: with none, the request is the Management
  Client's, proven by its request as the enrolled admin DID with the admin role,
  the same gate as the governance tasks (question 56). It must name the entry by
  `entryId` (a `ref` is permissionDenied), and reaches the Management Client's
  entry operations from #2969: any state, the whole Entry, `directives` null,
  the person's write under no grant, events with no client. A tokenless request
  from anyone else is permissionDenied. With a token, 0.2 is handled as 0.1.

  Keyring can now edit and delete entries without a management token, which no
  HCP operation issues. The `*_managed` provider methods take the 0.2 payloads
  (a 0.1 payload always fits them); they are unreleased since #2969, so this is
  not a break. The hcp.md §12 divergence about Keyring having no `entryId` path
  is removed.

- **hcp**: Serve hcp/export for the Management Client ([#2979](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2979))

Pulls hcp/export/0.1 (HCP 5.4.1) forward from V2 so a Management Client
  (Keyring) can find the id of every entry it reads, revises or withdraws by
  entryId. HCP keeps entries/query a Context Client operation (HCP 5.1); the
  suite's path for the Management Client to list entries is export.

  - Governance: the enrolled Management Client, DID-proven with no token or
    with a Management Client token; a Context Client's token is
    permissionDenied, and the agent is refused at the ACL (export is not on
    its zero-authority hook).
  - Content: every entry the VTA holds, in every state, with its id;
    excludeDeleted, superseded versions and the audit log only where asked,
    options always naming includeVersions and includeAudit (question 42);
    the directives; rules and delegations [] (the VTA holds neither yet).
  - Size: one document under the task's 14 MiB response bound; beyond it
    hcp/export:tooLarge, never truncated, recording nothing.
  - Audit: context.exported with the options used, recorded before the answer,
    failing closed (HCP 8.1, 8.4).
  - Repeated requests: Keyed, so a re-delivered document is answered with the
    original response and no second event.

  Breaking for vta-hcp: HcpEventKind::ContextExported changes the type of
  HcpEventKind::ALL ([Self; 10]). HcpProvider::export has a default.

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

- **hcp**: Management Client tokens and the Management Client's entries by entryId ([#2969](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2969))

HCP makes the capacity a property of the credentials presented (HCP 3.2.3),
  and hcp/entries/{get,revise,withdraw} require accessToken: a Management
  Client names an entry there by its id (HCP 5.2.2, 9.4.2) only by presenting
  a Management Client's credential. The VTA now keeps one (H0, hcp.md §4.4):

  - vta_hcp::management: opaque 256-bit tokens, only the SHA-256 kept in
    hcp_tokens under mgmt: (never restored), minted only for a
    ManagementAuthority, for one hour, swept with the grant tokens. Checked
    like a grant token: proof, token, binding before expiry (another VID is
    permissionDenied and a security alert, question 49), expiry
    (hcp:invalidToken), then the holder must still be the enrolled Management
    Client. A grant token is never found as one, and the reverse (HCP 6.1.9).
  - entry_ops::{get,revise,withdraw}_managed: by entryId only (a ref is
    permissionDenied), any state, the whole Entry, directives null, writes
    authored by the person under no grant, same compare-and-set and audit; a
    get is a context.read for no client, so the disclosure summary never
    counts it.
  - The spine (trust_tasks::hcp::management_by_token): the three entry tasks,
    every governance task and entries/create accept a Management Client token
    beside the proof-only path (question 56), with the admin role through
    act_scope(); a Context Client's token on governance is still refused.
    ManagementAuthority::by_management_token lets revoke and directives/set
    accept the verified token.

  No suite task issues a Management Client token (question 56: "no HCP
  operation issues a Management Client token"), so issuance is not reachable
  over the wire yet and no wire member is invented; hcp.md §12 records the gap
  and the two specification routes that close it. Provider methods have
  defaults; the new cause and record are additions.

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

- **vta-sdk**: Follow an HCP hold, and never read a next step as a result ([#2960](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2960))

* feat(vta-sdk): follow an HCP hold, and never read a next step as a result

  H0 "held replies in vta-sdk" (hcp-plan.md §3.4):

  - Every `hcp/*` request carries a `threadId`: a request starts its own
    (`threadId` = its `id`), and a resubmission continues the caller's thread as
    a new document with a fresh `id` (SPEC §8.4, §8.6). The provider keys a held
    grant request by (`threadId`, `issuer`) and refuses one without a thread.
    Other families are unchanged; several read a present `threadId` as a
    continuation. A `#response` (a notice acknowledgement) starts no thread.
  - A `trust-task-next-step` is never returned as a result. Every dispatch that
    receives one answers the new `VtaError::NextStep` (`vta_sdk::next_step`),
    instead of handing back `{continuation, expects}` to deserialise as the
    response. `VtaError` is `#[non_exhaustive]`, so the variant is additive.
  - `VtaClient::dispatch_trust_task_held` and `hcp_grants_request` follow a hold:
    while the next step asks for the same request again (`continuation:
    resubmit`, `expects` naming it), wait its `hint.retryAfter` — read only as
    `hcp/grants/request/0.1#next-step-hint` defines it, else ignored — and
    resubmit on the same thread, under a `HoldPolicy` (15 minutes by default).
    `proceed`, a next step expecting another task, or a hold past `max_wait` is
    returned as `NextStep`. The loop owns resubmission only: a fault inside it is
    returned at once, retrying stays `idempotent`'s.
  - Typed client methods for every served task on the generated types:
    `hcp_entries_{query,create}`, `hcp_grants_revoke`, `hcp_audit_read`,
    `hcp_disclosures_summary`, `hcp_directives_set`.

- **hcp**: Serve the H1 context plane: entries get/revise/withdraw, grants read-own/relinquish, shares/report ([#2963](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2963))

The VTA now serves six more hcp/* 0.1 tasks behind the `hcp` feature, all
  sent by the agent client under its grant token over TSP or DIDComm, admitted
  like hcp/entries/query on the zero-authority hook (hcp-plan.md §3.4, H1).

  - Pins hcp/entries/{get,revise,withdraw}, hcp/grants/{read-own,relinquish}
    and hcp/shares/report 0.1 in vti-specs-hcp.
  - hcp/entries/get (HCP 5.2.2): one entry the client was disclosed under the
    same grant, by its `ref`, any version it has; `minimization.method` `none`;
    the directives as a list; `context.read` recorded first. A ref never given
    under the grant, a withdrawn entry, a version it lacks, or a purpose the
    entry's `permittedPurposes` exclude answer the one permissionDenied.
  - hcp/entries/revise (HCP 5.1, 5.2.4): needs `write` on every category of the
    entry; a compare-and-set writes `expectedVersion + 1` and keeps the
    replaced version whole (entry version history in hcp_entries,
    `version:<id>\0<n>`); a stale `expectedVersion` is hcp:versionConflict
    after the authorization checks and changes nothing; schema, subject and
    classification never change; the create write rules hold
    (person-declared only); `context.revised` carries the version and reason.
  - hcp/entries/withdraw (HCP 5.2.5, question 10): the entry becomes
    `deleted`, never hard-deleted; a repeat succeeds and is audited again; a
    withdrawn entry is never queried, got or revised again.
  - hcp/grants/read-own (HCP 5.2.6, question 18): the client's own grant and
    the directives that apply to it.
  - hcp/grants/relinquish (HCP 5.2.7): tombstones only the token's own grant
    (another grantId is permissionDenied), records one grant.revoked best
    effort, sends no notice; on UNCONDITIONED_URIS beside grants/revoke.
  - hcp/shares/report (HCP 5.2.8): `context.shared` recorded with `permitted`
    either way; a share no `onwardSharing` detail allowed (purpose, domains,
    notTo, every entry disclosed and active) is then permissionDenied.
  - Every caller holds a Context Client's token (the VTA issues no Management
    Client token yet), so `entryId` is permissionDenied (question 6).

  BREAKING CHANGE (vta-hcp): `HcpEventKind` gains `ContextRevised` and
  `ContextWithdrawn`, so `HcpEventKind::ALL` is now `[Self; 9]`, and
  `EntryRecord` gains `status` and `version_recorded_at` (serde defaults, so
  stored rows read unchanged). The new `HcpProvider` methods have defaults.

  Divergences recorded in hcp.md §12: a relinquishment from the agent, which
  has no standing, stays bounded by the budget for senders without standing
  (VTI-TRN-029), so it can be refused `unavailable` when throttled, against
  hcp/grants/relinquish's MUST NOT; the Management Client's `entryId` path
  waits on management tokens (H0). The HTTP carriage waits on A10.

- **hcp**: The agent client can ask discovery which hcp/* tasks are served ([#2962](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2962))

hcp.md §9.4, decision 26: the hcp/* tasks are advertised through
  trust-task-discovery/0.4 (there is no HCP discovery document before V2).
  But the agent client holds no ACL entry, and discovery admitted only ACL
  holders, so the client the advertisement is for was refused
  permissionDenied.

  Discovery 0.4 is now admitted for a sender the ACL does not know beside the
  context-client tasks, over DIDComm and TSP, under the hcp feature
  (hcp::is_context_client_discovery), on the same zero-authority claim. Such a
  caller is told only what it may invoke: the hcp/* tasks, discovery and the
  public tasks (hcp::stranger_may_invoke); a store error tells it the same.
  An ACL holder is told every served task, as before.

- **hcp**: Serve hcp/directives/set (A7) ([#2956](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2956))

The VTA now serves hcp/directives/set/0.1 behind the `hcp` feature, pulled
  forward from V1 so Keyring can set "Answers on" against a real VTA.

  - Pins hcp/directives/set 0.1 in vti-specs-hcp.
  - vta-hcp: `directives::set` stores the directive the Management Client
    sets for the person (HCP 6.4). The provider sets `directiveId`, `setBy`
    (`context-subject`) and `createdAt`. Absent `categories` and `operators`
    stay absent. `directive.set` is recorded before the directive is stored,
    failing closed (VTI-AUD-003, HCP 8.4), with `directiveId`, `action`,
    `effect`, `categories`, `operators` and `setBy`, never the `text`
    (VTI-AUD-005); hcp/audit/read shows it.
  - Every hcp/entries/query result carries, as a list, each directive whose
    operators match the client's Client Operator (a DNS domain by host or
    subdomain, anything else exactly, as for standing rules, HCP 6.3) and
    whose categories include a disclosed entry's category, either absent
    meaning every (HCP 6.4, 5.2.1).
  - `HcpProvider::set_directive` has a default implementation, so adding it
    breaks no other implementation; `HcpStores::directives()` keeps its
    signature and `all_directives()` lists them.
  - Spine: governance like hcp/grants/revoke (the enrolled admin DID, no
    `accessToken`, HCP 6.1.9); a dispatch entry under the feature, the
    token-carrying list, the `directive.set` refusal event, a `Keyed`
    retry-safety row, a conformance witness, HCP_URIS, and the MCP guard
    census count.
  - Docs: hcp-plan.md, hcp-tasks.md (A7 done), hcp.md, the CLAUDE.md files.



### Build & CI

- Trust-tasks 0.44, trust-tasks-build 0.3.1, affinidi-messaging-sdk 0.53, mediator 0.59 ([#2975](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2975))

Moves the workspace to trust-tasks-rs / -https / -didcomm / -tsp /
  -capability-client 0.44, trust-tasks-build 0.3.1, affinidi-tdk 0.52,
  affinidi-messaging-sdk 0.53 (affinidi-tdk-rs #1197) and the mediator 0.59
  crates (affinidi-messaging-mediator #339: test-mediator, and the admin and
  TUI crates pnm-cli takes). One trust-tasks-rs across the graph again.

  trust-tasks-build 0.3.1 reads each branch of an anyOf of objects from its own
  copy of the value and refuses a value no branch reads (trust-tasks-tf #1421).
  The managed hcp/entries/get and revise answers were read from a placeholder
  `"entry": {}` and filled in afterwards; that placeholder is now refused, so
  each answer is read once with its Entry in place. The SDK now reads a whole
  Entry from hcp/entries/{create,get,revise,query}.

  The library's replay exclusion (#1423, Delivery::withhold_response) acts only
  inside its own consume pipelines. The VTA's spine keeps its own
  duplicate-execution record, and A8's wiring (response_carries_token,
  reissued_on_redelivery) already gives it the same semantics, so that stays the
  mechanism; hcp.rs and hcp-plan.md say so.

  0.44 drops the prebuilt vtc/vta spec modules; the workspace enables only
  trust-tasks-rs's validate feature and generates its own.



### Fixed

- **vta**: Connectors remove answers at 0.2 ([#2978](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2978))

`vta/calendar/connectors/remove` had only a 0.1, whose connector cannot
  name the `icsBusy` provider, so #2972 removed such a connector and
  answered it in the 0.2 shape, a recorded divergence (VTI-CAL-116, 123).
  tt-tf #1469 published remove/0.2 on the 0.2 shapes.

  - Pin and serve remove/0.2, answered in the 0.2 connector shape; it also
    closes an open device authorization at once (VTI-CAL-122).
  - remove/0.1 stays served (the browser extension sends it) and answers an
    `icsBusy` connector notFound, as show/0.1 does, instead of a shape its
    schema cannot describe.
  - pnm sends remove/0.2, and no longer tells the user an `icsBusy`
    connector's calendar is deleted or its grant revoked.
  - Retry class, dispatch, conformance witness, tests and docs.

- **vault**: A held credential past its validUntil no longer reports valid ([#2971](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2971))

Nothing wrote `CredentialStatus::Expired` to a stored credential: receive
  stores `Valid` or `Unknown`, and the status task reads status lists, which
  do not decide time expiry. So a credential that lapsed on its own
  `validUntil` read `valid` forever, and query's §14 invariant 5 exclusion of
  expired credentials never fired ([#2970](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2970)).

- **hcp**: A restore that ends a grant records grant.revoked ([#2968](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2968))

#2959 made a restore tombstone every grant it brought back live, so a
  revocation made after the backup survives it, but recorded no hcp.* event:
  hcp/audit/read and hcp/disclosures/summary did not show the client as
  disconnected.

  The restore runs before the VTA has an audit sink (the trail is part of
  what it replaced), so the event is recorded by the first boot that has one:
  vta_hcp::revoke::record_restore_revocations records one grant.revoked, as
  the VTA, for each grant whose tombstone names urn:openvtc:hcp:restore and
  has none in the index yet. It goes through events::record rather than the
  best-effort door: the revocation already took effect, so there is no act
  for a failed row to refuse, and record indexes a row only once the chain
  has it - a failed write stops the pass and the next boot records what is
  missing, never twice. Still no revocation notice.

- **hcp**: A restore ends every restored grant, so a later revocation survives it ([#2959](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2959))

A backup is a snapshot: a grant the person revoked after it was taken came
  back with no tombstone. No restored grant could be used (token hashes and
  holds are never restored), but its state read active, and a revocation was
  only as durable as the newest backup.

  The restore now tombstones every grant it brings back that is neither
  tombstoned nor expired (vta_hcp::revoke::end_restored_grants, run by
  operations::hcp::end_grants_after_restore before the stage is dropped, so a
  crash re-runs it; idempotent). The revoker is urn:openvtc:hcp:restore; no
  notice and no hcp.* event, since it is not the person's act and the restore
  writes its own backup.restore.applied row. The client asks again.

- **vta-service**: Count unreadable frames from before the mediator socket opens ([#2952](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2952))

* fix(vta-service): count unreadable frames from before the mediator socket opens

  The SDK reports a frame it could not unpack on a broadcast channel, which
  reaches only the receivers that exist when it is sent. The VTA subscribed in
  run_inbound_loop, after build_messaging had opened the mediator socket, and
  the mediator flushes whatever waited for the listener as soon as the socket
  goes live: those frames were deleted by the SDK and never counted in the
  inbox health's unprocessable_seen. The VTC had the same ordering ([#2936](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2936)).

  build_messaging now creates the session's InboxWatch and starts the reporter
  right after ATM::new, before the socket opens. VtaMessaging keeps its shape.
  The reporter ends when the channel closes with the last handle on the ATM.

  vta-test-support (transport-harness) gains listener_identity, build_listener,
  send_unreadable_frames and inbox_health. tests/inbox_unprocessable.rs queues
  frames for a listener before it connects and asserts the listener
  build_messaging returns counts them; it fails on the old ordering (0 counted
  in 20 s).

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



## [0.90.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.89.0...vta-service-v0.90.0) — 2026-12-01


### Added

- **vta**: Microsoft calendar connectors, and a CalDAV connector created remote-first (VTI-CAL-105) ([#2951](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2951))

Microsoft Graph adapter (VTI-CAL-101, 105, 108 - 110, 112, 116):
  - OAuth code + PKCE S256 at login.microsoftonline.com, the tenant the
    operator names (`common` by default); scopes `offline_access
    Calendars.ReadWrite`, the narrowest Graph offers. Replaces the
    `providerUnavailable` answer for a configured Microsoft client.
  - Microsoft rotates refresh tokens: each new one replaces the kept one
    at every refresh (VTI-CAL-106).
  - The VTA's own calendar `VTI <tag>`; events created with the entry's
    UID as `transactionId` (Graph refuses a duplicate) and changed in
    place under the id Graph answered, kept on the written row.
  - Busy time from each calendar's `calendarView` asking only start,
    end, showAs and isCancelled, every calendar but the VTA's own:
    `getSchedule` answers for the whole mailbox, the VTA's calendar
    included (VTI-CAL-112).
  - No per-grant revocation at Microsoft: removal deletes the calendar
    and erases the token.

  Remote first (R2.1, VTI-CAL-108): a CalDAV `create` now records the
  connector, its sealed credential and the calendar's fixed address,
  hidden as `provisioning`, before MKCALENDAR; a creation that is refused
  or interrupted is undone by the sweeper (calendar deleted, record
  forgotten). A Google calendar is found again by a marker in its
  description and a Microsoft one by a tag in its name, so a creation
  whose answer was lost is never made twice.

  Two test races fixed: a creation's background pass could write the
  record back over a test's direct edit.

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

- **vta**: Find a time with contacts across communities (VTI-PEV-050 – 063) ([#2934](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2934))

A scheduling poll a person holds, served at the host's VTA and the
  invitee's (dtgwg-vti-spec #172, trust-tasks #1448).

  Host (`vta/findtime/{create,show,list,close,delete}/0.1`): a request
  is held in the host persona's context with 2 - 30 times, at most 64
  invitees (contacts of the host only, each once, never the host) and a
  voters setting fixed when made. Each invitee's `findTime` notification
  (VTI-NTF-078) is recorded before it is sent; `findtime::settle` is the
  only sender, signed and sent as the host, run on every change and by
  the calendar sweeper each minute. Closing takes no further answer and
  withdraws every notification; a chosen time makes a draft event that
  invites nobody (VTI-PEV-056). A request past `closesAt` is closed, and
  answers are deleted 30 days after closing, keeping the counts
  (VTI-PEV-057). The host sees answers under `visible` and `hostsOnly`,
  counts only under `hidden`, never who gave one (VTI-PEV-055).

  Invitees' `invitee/{show,answer}` reach the host's VTA only through
  its collection for the host persona: VTI-NTF-087's exception, extended
  to this family (VTI-PEV-052), answered only for an invitee the request
  names and charged to the budget for senders without standing. An
  invitee sees others' answers only under `visible`, by display name;
  who answered is told to that invitee alone, and an agent's answer after
  the invitee's own is `inviteeAnswered` (VTI-PEV-053, 054).

  Invitee (`invited/{list,show,answer}`, `settings/{set,show}`): the VTA
  learns of a request only from a held `findTime` notification, reads and
  answers it as the invited identifier, and - where the principal chose
  so for that host - answers each time from the calendar as a community's
  poll is answered (VTI-CAL-064), one word per time, stopping for good
  once the principal answers or the request closes (VTI-PEV-060 - 063).

- **vta**: Move a VTA — in-process export from an embedded VTA, and a move import ([#2901](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2901))

* feat(vta): move a VTA — in-process export from an embedded VTA, and a move import

  - EmbeddedVta::export_backup: the host application exports the running
    embedded VTA in-process (no transport, so the hop-by-hop refusal does not
    apply; the host is its operator, as the vta binary's offline commands).
  - A move import: finalize-import ext["org.openvtc"].move (implies
    replaceIdentity). The source is retired and this VTA holds the same keys,
    so hosted-DID registrations stay attached instead of being detached as a
    disaster-recovery copy's are. StageMeta and RestoreProvenance record
    moved. vta-sdk IdentityChange {Keep, Replace, Move} with
    backup_import_with_identity / backup_finalize_import_with_identity (the
    bool methods delegate). pnm backup import --move.

- **vtc**: An anonymous feedback form shows its verification key (VTI-EVT-313) ([#2919](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2919))

* feat(vtc): an anonymous feedback form shows its verification key (VTI-EVT-313)

  feedback/show/0.2 (tt-tf #1447) shows, in an anonymous form's anonymity
  and to every reader, the community's verification key for class
  credentials and its deployment label - read from the same issuer
  vtc/events/classes/show answers from - beside the form's identity, class
  and floor. A respondent's agent then enrols for the form's class and
  attests under it with nothing else, so a guest or a persona needs no
  credential of the period to learn the key.

  - Pin and serve feedback/show 0.2 beside 0.1; 0.1 is still answered,
    without the key, for the console and portal that send it.
  - The eventFeedback notification opens a form with show/0.2
    (vta_sdk::notifications::EVENT_FEEDBACK_OPEN_WITH).
  - Conformance witness for show 0.2; test
    vti_evt_313_an_anonymous_form_shows_its_verification_key enrols for the
    form's class from what 0.2 shows alone.

- **vta**: The calendar reads persona registrations (VTI-CAL-011, 015, VTI-EVT-233) ([#2918](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2918))

A member's registration under a persona (VTI-EVT-230) was readable by
  nobody: the community's mine/list answered only a member, and the VTA's
  calendar read only as the membership identifier, so a persona's event
  never reached the calendar and its sessions could never go on the
  agenda (VTI-CAL-081, 083 answered notGoing).

  Community (VTI-EVT-233): vtc/events/mine/list/0.3 signed as a persona
  identifier holding a persona registration (no ACL entry, never the
  portal's key) answers that persona's persona registrations alone and
  nothing of the member; any other non-member is refused as before.

  VTA (VTI-CAL-011, 015): vta/pcs/member/attest notes a personaRegister's
  persona for its community (calendar keyspace, pread:, purged with the
  context). The sweeper reads each noted persona as that persona alone in
  a pass of its own (pass 7 of 15, never the membership's pass), one
  persona per community per pass, and forgets one the community refuses.
  What it answers is a mine entry attributed to the persona; hold_read is
  now the one writer of read entries and never lets a read take over an
  entry another identity holds. agenda/add reads the session and reserves
  a seat as the identity the event is held under.

- Anonymous feedback answers and anonymous seats through the member's VTA (VTI-EVT-295, 309, VTI-CAL-083) ([#2917](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2917))

* feat: anonymous seats through the member's VTA (VTI-EVT-309)

  On an event whose roster is anonymous a registrant reserves and releases
  a seat in a session by a fresh attestation whose tag the registration
  holds, in a document signed by a key made for it alone.

  - vtc-service serves vtc/events/sessions/seats/anonymous/{reserve,release}
    0.1 (vetting-pcs, [events] anonymous): the attestation checked before
    any registration is read, a key the community knows refused
    signerKnown, then the same seat rules the identified task uses, now
    one shared hold_seat. The hosts see a count, never which registration
    holds a seat; the tag is never shown or audited (VTI-EVT-310, 311).
  - vta-service's vta/pcs/member/attest/0.2 makes seatReserve and
    seatRelease: the payload names the session, never the event, bound
    to the seat operation, the document id and a one-time key.
  - vtc-mcp names the attest 0.2 -> vtc_send_signed path for both.
  - Census: 20 error-code witnesses and 2 conformance witnesses.

- **vta**: The personal agenda (VTI-CAL-080 – 084) ([#2914](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2914))

The principal's personal agenda: sessions (VTI-EVT-300) of events they
  are going to, held by this VTA alone and never sent anywhere
  (vta/calendar/agenda/{add,remove,list}/0.1, operations::agenda).

  - add reads the session from its community with
    vtc/events/sessions/show/0.1 as the membership identifier the calendar
    reads it as (VTI-CAL-081), only for an event the principal is going to
    (notGoing); a repeat answers the item unchanged.
  - A seat only where the principal asks and the session has seats
    (noSeats): reserved and released with vtc/events/sessions/seats/*,
    signed as the same identifier (VTI-CAL-083). A community's refusal is
    communityRefused with its code in details.code and keeps nothing.
    Seats are audited by the session's reference; the agenda never is
    (VTI-CAL-084).
  - vta/calendar/list/0.4: each item a mine session entry for the
    session's own time, carrying its event, reminded of as the event is
    before the session's start, adding no busy time and never overlapping
    its own event (VTI-CAL-082). 0.1 and 0.3 leave it out; pnm moves to
    0.4 and VtaClient gains calendar_list_v0_4. Each sync pass reads the
    agenda's sessions again, showing cancellations and lost seats.

  Not yet: an anonymous event's seats (the attested seatReserve /
  seatRelease of vta/pcs/member/attest 0.2), and sessions of a persona's
  registration, which the calendar does not read.

- **vta**: Anonymous board attestations and answering a person's invitation (VTI-EVT-253, VTI-PEV-032 – 036) ([#2909](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2909))

Closes two end-to-end gaps: a member could not post anonymously to an
  anonymous event's board, and nobody could answer an invitation to an
  event a person hosts.

  Anonymous board posts (VTI-EVT-253). vta/pcs/member/attest/0.2 is
  pinned and served beside 0.1: boardPropose, boardNote and boardWithdraw
  build vtc/boards/anonymous/{propose,note,withdraw}, the payload naming
  the board and never the event, the attestation bound to the board
  operation, the document id and a key made for that one document, under
  the tag the member's registration holds. A board whose event's roster
  is not anonymous is refused notAnonymous. 0.2's feedbackAnswer is
  refused operationInvalid until it is built; 0.1 declares no board
  operation and is still served.

  Answering an invitation (VTI-PEV-032 – 036). vta/events/invited/
  {list,show,respond}/0.1: list reads the held event notifications that
  open with vta/events/invitee/show and sends nothing; show and respond
  send vta/events/invitee/{show,register,withdraw} to the host as the
  invited identifier (send_as, VTI-TRN-023), with the caller's standing
  in the context. respond keeps the signed document under the request's
  idempotencyKey (else its id) before sending and the host's reply beside
  it, so a retry resends the same document or answers from the reply.
  The reply is kept as a receipt (calendar::deposit_host_receipt, which
  vta/calendar deposit does not reach); a host refusal is hostRefused
  with the host's code in details. pnm calendar invited {list,show,respond}.

  MCP. vta-mcp gates a call by its payload too (guard::classify_call):
  invited/respond with answer withdraw is destructive, invited/show is
  mutating since the host learns it was opened, invited/list is
  read-only. vtc-mcp's refusal for vtc/boards/anonymous/* now names the
  path: vta_call vta/pcs/member/attest/0.2, then vtc_send_signed.

  The 0.2 pin waited on dtgwg-trust-tasks-tf #1443, which removed an
  if/then/else the Rust generator cannot express. enrol-request and
  enrol-accept 0.1 keep their previous lock entries; their 0.2 belongs to
  the feedback-forms work.

- Find-a-time — the member's VTA answers scheduling polls (VTI-EVT-274 – 276, VTI-CAL-062 – 066) ([#2907](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2907))

Phase 9's first item (design note decision 19), against dtgwg-vti-spec
  #156 and trust-tasks-tf #1437.

  Community (vtc-service):
  - polls/answer and polls/show move to 0.2 (0.1 no longer served; the
    console and portal were the only senders and now send 0.2).
  - An answer carries `answeredBy` (`member` when absent), held on
    PollAnswers::answered_by and told only to that member: `answeredBy` in
    the answer's response, `myAnswersBy` in polls/show. Counts and the
    `voters` setting treat both alike (VTI-EVT-275).
  - An agent's answer replaces only the agent's earlier answers, and once
    the member has answered themselves it is refused with `memberAnswered`
    for good (VTI-EVT-276, polls::may_replace).
  - community_events::poll_notices is the one sender of the new
    `schedulingPoll` notification (VTI-EVT-274, VTI-NTF-075): a row per
    member the audience admits while the poll takes answers, recorded
    before it is pushed on the durable member push, withdrawn when the poll
    closes or the member leaves its audience; a never-queued withdrawal is
    dropped. It carries only the community, the poll's identifier and
    polls/show/0.2 — no period, never relayed. Run by the events sweeper
    and kicked on poll create and close.

  VTA (vta-service):
  - vta/calendar/polls/settings/set and show 0.1: the principal's choice,
    per community, to let the VTA answer that community's polls — off until
    made, `syncOff` without sync, `contextUnknown` for an `alsoCount`
    context the VTA does not hold or the caller has no standing in, audited
    (VTI-CAL-062, VTI-CAL-071).
  - operations::poll_answering::settle, after each sync pass (the one retry
    owner) and when the choice is turned on: learns of a poll only from a
    held `schedulingPoll` notification addressed to the membership
    identifier (VTI-CAL-063), reads it with polls/show/0.2 and answers with
    polls/answer/0.2, `answeredBy: agent`, both signed as that identifier.
    answers_for is VTI-CAL-064 (going / hosted -> no; maybe / pending /
    waitlisted -> ifNeedBe; else yes; notified-only, cancelled and action
    items never count); only one answer per time leaves the VTA
    (VTI-CAL-066). A poll is given up for good on `myAnswersBy: member`,
    `memberAnswered`, a closed poll or notFound.
  - The context purge takes the choices and per-poll records with it.

  SDK and CLI:
  - vta_sdk::notifications::KIND_SCHEDULING_POLL (recognised, never
    relayed), the two settings task constants, retry_safety rows,
    VtaClient::calendar_polls_settings_{set,show}, OpenAPI wrappers moved
    to polls 0.2.
  - pnm calendar polls show|set.

- **vta**: Hosted events, hosts' events and action items in the calendar (VTI-CAL-024, 025, VTI-PEV-030) ([#2892](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2892))

`vta/calendar/list/0.3` is served beside 0.1. It carries what 0.1 cannot
  state, and a 0.1 answer leaves those entries out rather than misname them
  (0.3 spec, "Changes from 0.1 to 0.2"):

  - Events the principal hosts (VTI-CAL-025): each published one is a
    `mine` entry of the host's context, as the VTA holds it, named by
    `host` and marked `hosting`, never with access details, with reminders
    computed from its suggested reminders — and fired by the reminder pass,
    which keeps what has fired per hosted event (`hfired:`).
  - Events a person invited the principal to (VTI-PEV-030): for each held
    `event` notification that opens with vta/events/invitee/show, the sync
    pass reads the host with vta/events/invitee/mine/list, signed as the
    invited identifier and sent as it. New `send_as_and_wait`: over HTTPS
    the reply comes back on the request; over TSP/DIDComm it comes back to
    the identifier, so it is received only where this VTA collects for it —
    the collector hands a reply to its waiter (`pending_replies`) before it
    could be dispatched as a request; otherwise nothing is sent. Answers
    are held as entries named by `host`. A notified entry from a host is
    named by `host` too.
  - Action items (VTI-CAL-024): the sync pass reads each community with
    vtc/events/meeting/actions/list (`assignedToMe`) as the membership
    identifier, only where the context's reading is on, and holds the items
    with a due date (`act:`), replacing what was held for that community.
    Each is a `mine` entry at its due date, held by its community, naming
    its meeting, never reminded.

- **vta**: Hosted-event invitations and invitee operations (VTI-PEV-010 – 031) ([#2891](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2891))

Phase 8, part 2. The VTA invites contacts of an event's host and serves
  the invitees' own operations, as the Events Hosted by a Person chapter
  and its tasks require.

  Invitations (vta/events/invitations/{send,revoke}/0.1):
  - Only to contacts of the host in its context — a contact filed as known
    by the host, or a relationship credential in that context — or nobody
    is invited (`notContact` names the rest) (VTI-PEV-010).
  - Recorded before anything is sent (VTI-PEV-011), with the `event`
    notification each carries. `hosted_invitations::settle` is the only
    sender: every change that may move one settles the event at once, and
    the calendar sweeper settles all of them each minute. A new revision on
    every `sequence` change, a withdrawal on cancellation or revocation
    (VTI-PEV-012); a revision is marked sent only once the first hop
    accepted it (R1.1).
  - The notification is notifications/notify/0.1, kind `event`, naming the
    host as holder, the invitee as audience, vta/events/invitee/show as the
    task that opens it and the period — nothing else (VTI-NTF-003, 064,
    068) — signed as the host with a key its document lists for
    `authentication` (VTI-NTF-006, 021), under an authority confined to the
    event's context, and sent as the host (operations::send_as).

  Registrations (vta/events/registrations/{list,decide}/0.1) for the
  principal's client, and the invitees' own operations
  (vta/events/invitee/{show,register,withdraw,access/show,mine/list}/0.1):
  - An invitee operation reaches the VTA only through its collection for
    the host — VTI-NTF-087's exception (dtgwg-vti-spec #151). The collector
    binds the document's proof to the proven sender, charges it to the
    budget for senders without standing whatever the invitee's standing
    (VTI-PEV-021), and signs the answer as the host (VTI-PEV-022).
  - Accepted only from the identifier an active invitation names, for an
    event held under that host and published or cancelled; everything else
    is the task's `notFound` (VTI-PEV-020, 040). A withdrawal is accepted
    from the registrant after revocation or cancellation (VTI-PEV-023).
  - Capacity, the waitlist (moved in order), approval, guests, answers and
    the code of conduct as the community events chapter has them; a
    declined or removed registration is not re-opened (`hostDecided`).
  - Access details only to a registrant who is going, from `revealAt`; the
    roster only under `visible`, to a registrant going or maybe, by display
    name, never an identifier (VTI-PEV-024, 041).
  - vta/events/show now answers the invitations and the counts.

  Records live in the calendar keyspace (`pevinv:` / `pevreg:` under the
  event's context), purged with the context. Audit by reference only
  (VTI-PEV-043); an invitee's operations are audited by registration, never
  by the invitee's identifier.

- **vta**: Send as an identifier (VTI-TRN-023, 024) ([#2887](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2887))

A VTA acts for its principal under identifiers other than its own, and
  must now send as one: a hosted event's invitations are signed as its host
  (VTI-PEV-011, VTI-NTF-021). `operations::outbound` cannot carry such a
  document over a messaging transport — its TSP and DIDComm senders
  authenticate the VTA's own DID — so it rode HTTPS alone.

- **vta**: Events hosted by a person — the event lifecycle (VTI-PEV-001 – 003, 043) ([#2885](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2885))

The member's VTA holds an event for its principal outside any community, under one of
  the principal's persona identifiers (the host), in that persona's trust context:
  `vta/events/{create,update,publish,cancel,delete,list,show}/0.1`, pinned in
  vti-specs-vta and served on the Trust Task spine.

  - The host must be an identifier this VTA holds in `contextId` (`hostUnknown`).
  - Every task needs standing in the host's context; an event held where the caller has
    none is answered as one that does not exist (VTI-PEV-001), and a listing never
    carries access details or says another context holds events.
  - The community events rules, read for a person: a draft at sequence 0; time zone and
    duration checked (VTI-EVT-005, at most 31 days); the roster is visible or hidden and
    fixed at publication (VTI-PEV-002, VTI-EVT-051); a published event's sequence rises
    when its time, access or kind changes and on cancellation (VTI-EVT-006, 063).
  - Creation, publication, cancellation and deletion are audited by reference only
    (VTI-PEV-043).
  - Records live in the `calendar` keyspace (`pev:` / `pevid:`), backed up and purged
    with their context.

  Invitations (VTI-PEV-010 – 013) and the invitees' operations (VTI-PEV-020 – 031) are not
  served: the VTA does not yet send as a persona, and VTI-NTF-087 refuses every operation
  collected for a persona identifier but a notification, which leaves no lawful path for
  an invitee's operation to reach the host. Both are recorded in the specification's
  divergence register (Appendix F.5f).

- **vtc**: A booking's audience is its parties (VTI-BKG-050) ([#2884](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2884))

A booking admits only its page's host and its booker, but an event's
  audience could name only members, groups and roles, so a booking was
  answered with audience `members` — untrue to anyone reading the event.

  - Pin vtc/events/show and vtc/events/list 0.5 (trustoverip/dtgwg-trust-tasks-tf#1430)
    and serve them in place of 0.4; the console and portal send 0.5.
  - A booking's audience is stored and answered as `parties` (event_wire
    overrides any older record), and it is listed and shown to its parties
    alone; to anyone else show answers its declared `notFound`.
  - An `Event` older than _shared/0.5 cannot carry `parties`, so
    vtc/events/update, publish and cancel refuse a booking; it is
    rescheduled and cancelled with vtc/booking/bookings/* (VTI-BKG-052).
  - The console shows a booking as such instead of the event editor.

- **vtc**: Booking pages (VTI-BKG-001 – 053, VTI-CAL-060, 061) ([#2879](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2879))

* feat(vtc)!: booking pages (VTI-BKG-001 – 053)

  Phase 7 of the events plan, at the community: a member's page where others
  book time with them ("book a meeting with me"), on the eleven vtc/booking/*
  0.1 tasks, now pinned in vti-specs-vtc.

  - Pages (pages/create, update, delete, show, list): meeting types, weekly
    availability in the host's IANA zone with dated exceptions, and per meeting
    type a rule for each tier that may book it (VTI-BKG-001 – 004, 010, 011,
    020, 021, 030). The events policy is asked last, with input.operation
    bookingPageCreate / bookingPageUpdate (VTI-BKG-002, VTI-EVT-080). The page's
    link is a trigger link whose handle is the page's link code, shown to the
    host only (VTI-BKG-004).
  - Tiers are proven, never asserted (VTI-BKG-031): membership; else a partner's
    membership credential, verified before the page is read, or a relationship
    in force; else the page's link code. Guests need approval unless the host
    turned it off (VTI-BKG-032).
  - Slots (slots/list): within the tier's availability and the page's, the
    notice, horizon, daily cap and booker limit, clear of the buffers around
    every booking on the host's pages, the host's events and the busy time
    their agent supplied; nobody is told why a slot is not offered
    (VTI-BKG-021, 022, 041).
  - Bookings (bookings/book, reschedule, cancel, list): a booking is an
    unlisted meeting in the community calendar with a hidden roster, run by the
    page's host alone and admitted by nobody's audience; the booker is
    registered going (or pending), and the host too, so vtc/events/mine/list
    carries it to both agents. Booking holds the events write lock across the
    check and the write; a second booking of a slot is slotTaken with the next
    free slots. A reschedule moves the event and raises its sequence; a
    cancellation cancels it (VTI-BKG-050 – 053).
  - Busy time (busy/put): only from the host's membership identifier, merged,
    on quarter hours, at most ninety days ahead; it replaces the last, an empty
    supply withdraws it, and it is read only as an absence of slots
    (VTI-BKG-040, 041, VTI-CAL-061).
  - Deleting a page, or its host leaving the community, cancels every booking on
    it that has not started (VTI-BKG-003).

  Every declared refusal is witnessed in tests/it/booking.rs; each task has a
  conformance witness. vti-mcp-common classifies `book` and `reschedule` as
  mutating.

- **hcp**: Audit read and the disclosure summary (A6) ([#2882](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2882))

`VtaHcp` now answers `hcp/audit/read` and `hcp/disclosures/summary`
  from `vta-hcp`'s own `audit`, `disclosures` and `cursor` modules, and no
  longer delegates any method to `StubHcp` (task A6 of
  docs/05-design-notes/hcp-tasks.md). `StubHcp` stays, unchanged, as the
  clients' fakes and for tests; `VtaHcp` is now a unit struct.

  Both reads answer only the Management Client (HCP 8.3, 8.6, 6.1.9): the
  spine's governance gate builds the ManagementAuthority only for the
  enrolled admin DID with no token, so a Context Client is refused both,
  at the ACL with no entry, and with `task.refused` holding one and its
  token. Both read hcp_audit_index (the chain's projection) and append no
  HCP event (HCP 8.1); the spine records a successful read as an
  `audit.read` VTA operation (VTI-AUD-006), and records the provider's
  refusals of these two tasks (a cursor it cannot honour) as
  `task.refused`, since they have no HCP event.

- **hcp**: Entries query and create (A4) ([#2880](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2880))

* feat(hcp): entries query and create (A4)

  `VtaHcp` now answers `hcp/entries/query` and `hcp/entries/create` from
  `vta-hcp`'s own `query`, `entries` and `refs` modules instead of
  `StubHcp`'s fixtures (task A4 of docs/05-design-notes/hcp-tasks.md).

  Query (HCP 5.2.1, 7.2-7.6; the demo contract, items 2 and 5): at most
  min(maxEntries (default 5), 20) entries, never padded, only from the
  categories the per-request check allowed for the purpose (an entry whose
  permittedPurposes excludes it, or whose validUntil has passed, is not a
  candidate); ordered by a lexical match on the query text with recency
  breaking ties, ordering and never filtering; minimization.method
  `lexical` (question 58). Each entry is a Disclosure under a grant-scoped
  ref (HcpKeys::disclosure_ref), with useUntil = min(retrieval + 1 h, the
  grant's expiresAt), classified only under the categories the grant reads.
  directives is an empty list for a Context Client. context.read is
  recorded before anything is disclosed, failing closed (VTI-AUD-003), with
  each entry's id, version and useUntil, the refs and the retrievalId,
  never the query text (HCP 8.2).

  Create (HCP 5.2.3, 9.6, 15.1): person-declared only. model-inferred is
  refused malformedRequest with a message naming HCP 15.1; issuer-attested,
  a non-null confidence, evidence items and relationships are refused too,
  and classification.permittedPurposes is refused by the spine on the
  document as received (question 7). A tokenless create stays the enrolled
  Management Client's (the spine); under a token every category needs
  write access and the subject must be the grant's. Entries are version 1
  (linear, no revise in V0); the stored record keeps no accessToken;
  context.created is recorded first, failing closed. The Management Client
  gets the whole Entry, a Context Client a Disclosure. An entry's id is
  derived from its author and the writing document's id, so a re-delivered
  document gets the original ref/id and version and no second event, and
  the same id with other content is idConflict (new HcpError::IdConflict).

  HcpEvent gains entry_id, disclosed and retrieval_id (non_exhaustive,
  serde defaults, so a rebuild from older chain rows still reads them);
  OutsideGrantCause gains Subject.

  The demo's section 5 now has Keyring write the entry the agent queries
  (the transcript is re-blessed: that section, directives [] for the
  Context Client, and the ids renumbered after it). Test fixtures build the
  HCP policy with the VTA's DID, as the server does.

- **hcp**: Revoke a grant and notify the client (A5) ([#2871](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2871))

HCP V0 task A5 (docs/05-design-notes/hcp-tasks.md; hcp.md §8; decisions 8
  and 21; the suite's hcp/grants/revoke 0.1 "Repeated requests" and
  hcp/grants/revoked 0.1 "Delivery rules carried from HCP").

- **hcp**: Hold hcp/grants/request for the person's consent (A3) ([#2867](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2867))

HCP V0 task A3 (docs/05-design-notes/hcp-tasks.md; hcp.md §4.1, §5;
  decisions 3, 4, 10, 18, 19, 22; the suite's hcp/grants/request 0.1,
  "Holding while the person decides" and "After approval").

- **vtc**: Anonymous and persona event registration on the PCS (VTI-EVT-212 – 218, 230 – 232) ([#2865](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2865))

* feat(vtc): anonymous and persona event registration on the PCS (VTI-EVT-212 – 218, 230 – 232)

  Serves the rest of phase 5: class credentials, anonymous registration and persona
  registration at the community, and the member's events engine at the VTA. Experimental:
  the community builds it only with `vetting-pcs` and serves it only under
  `[events] anonymous` (off by default).

- **hcp**: Wire the hcp/* tasks into the VTA spine behind the hcp feature (A8) ([#2864](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2864))

With the `hcp` feature the spine serves the six `hcp/*` 0.1 tasks through
  `AppState.hcp` (StubHcp until A3-A6) and discovery lists them; without it
  nothing changes. `hcp/grants/revoked` gets a TASK_* constant and is not
  served; its acknowledgement is dispatched to `notice_answered`.

  - The agent client (no ACL entry) is admitted only through
    `hcp::is_context_client_task` (grants/request, entries/query, the notice
    acknowledgement), after an ACL refusal, on a zero-authority claim.
  - Governance tasks and a tokenless entries/create need an unrestricted admin
    (act_scope) and ManagementAuthority::from_enrolled_admin; a governance task
    carrying a token is permissionDenied. hcp/* over REST is permissionDenied
    (new NotPermittedCause::UnboundTransport). Token-carrying requests run
    verify_grant first.
  - HcpError reaches the wire only through HcpError::refusal: declared codes
    with their declared retryable (reject_declared_as_declared), standard
    codes through the standard path. The spine's own refusals leave rows
    through vta_hcp::events (the governance reads as task.refused).
  - No token is retained: grants/request's response is never in the
    duplicate-execution record, a re-delivered copy reaches the handler and
    gets a new token for the same grant, retry_safety never keys it, and no
    schema-error log quotes a token-carrying payload. New hcp_token_census.
  - vta_call refuses hcp/* whatever its flags (guard::never_bridged), and the
    catalog omits them (hcp.md §9.4).

- **vtc**: Recurring event series and anonymous drafting (VTI-EVT-190 – 198, 210 – 217) ([#2863](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2863))

Phase 5 of community events. vtc/events create/update/publish/cancel/show/list
  move to 0.4, registrations/* and mine/list to 0.3, checkin/* and access/show to
  0.2; occurrences/update and series/split are new at 0.1. The superseded
  versions are no longer served.

  Series (VTI-EVT-190 – 198): one JSCalendar rule of the subset plus overrides
  keyed by original start, expanded on read only (at most 400 days) in the
  series' zone; one occurrence changed or cancelled without the others;
  registration for the whole series or per occurrence, fixed at publish, with
  capacity, waitlist, access details, door challenges, check-in and attendance
  per occurrence; a cancelled occurrence keeps its registrations and releases,
  admits and counts nothing; "this and following" ends the series with `until`
  and continues it as a linked series carrying registrations and hosts; a
  series' notification states only its next occurrence.

  Anonymous (VTI-EVT-210, 211, 216, 217): experimental, behind
  `[events] anonymous` (config file only, off by default). An audience that
  cannot be proven anonymously is refused first (audienceNotProvable), then the
  setting (anonymityUnavailable). Class credentials, anonymous and persona
  registration and the VTA member engine (VTI-EVT-212 – 215, 218, 230 – 232)
  are pinned but not served, so no member holds a class credential and
  publishing an anonymous event is refused anonymitySetTooSmall.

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

- **vtc**: Operation budgets on the shared Trust Task spine (VTI-TRN-029, VTI-EVT-154) ([#2860](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2860))

* feat(vtc)!: operation budgets on the shared Trust Task spine (VTI-TRN-029, VTI-EVT-154)

  The VTI-TRN-029 budget engine moves out of vta-service into
  vti-trust-task-server (`budget`): three token buckets (node, per client
  DID, signers without standing), weights in signs, a manually advanceable
  clock for tests. Each service supplies its weights, configuration and
  clock. The spine gains step 3a'' (`Spine::with_budget`): charged after the
  proof and the HTTPS door's admission, before the duplicate-execution
  record is claimed, on every transport, so a refused document is not
  recorded and resending it is a retry (VTI-OPS-026). A messaging refusal
  is a signed `unavailable` carrying a retry-after.

  The VTA's behaviour is unchanged: its operation_budget module is now a
  thin wrapper holding its weights and `[server]` keys, and its budget
  tests pass as before.

  The VTC now charges every proven signer: one with a live ACL entry to its
  own share and then the node's, any other (a guest, a credential-exchange
  counterparty) to the budget for signers without standing. New `[server]`
  keys `operation_rate_limit_per_sec`, `_burst`, `_per_subject_per_sec`
  (default 100) and `_unauthenticated_per_sec` (default 50) match the VTA's,
  are config-file only (never config/patch), and cannot turn a budget off.
  Group, badge and community-room creation weigh 10. The per-address HTTPS
  limits stay in front. The in-memory 30/hour guest limiter
  (`door::charge_guest`) is removed, closing the VTI-EVT-154 deviation.



### Documentation

- **hcp**: V0 docs with the code and the merge gate (X3, X4) ([#2877](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2877))


### Fixed

- **hcp**: Revocation.notified carries attempts and lastUseUntil ([#2935](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2935))

HCP 8.2 and 6.2.4 give the revocation.notified event's data outcome,
  attempts and lastUseUntil. The row carried the outcome only, so the person's
  app, which trust-tasks-tf #1408 (question 59) now points at this event for one
  grant's notice outcome, found neither count nor bound.

- **vta**: Vta/restore/status answers for a restore the offline operator staged ([#2932](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2932))

stagedBy is REQUIRED and must be a DID, but a restore committed by the
  offline operator (AuthClaims::unsafe_local_cli_super_admin) recorded its
  cli:<channel> sentinel, so restore/status failed its own schema
  (internalError) instead of answering. Staging now records the VTA's DID for
  that operator — it holds the keystore and acts as the VTA — falling back to
  the backup's DID on a VTA that had none; and restore/status reports the
  VTA's DID for a record written before this, rather than fail.

- **hcp**: The person's own subject id on a Management Client's create ([#2905](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2905))

A tokenless hcp/entries/create (the person's own write through the
  Management Client) stored whatever subject.id it was sent, asserted it as
  the person, and left the audit row naming the person only by the admin DID.

  Under HCP 3.4 each party sees the Context Subject only through its own
  pseudonym. The person's id, as the Management Client sees it, is now
  HcpKeys::pairwise_subject_id of the resolved Management Client's DID, the
  same construction every client gets (stable across restores, equal to no
  client's):

  - the entry is stored under that id, whatever subject.id was sent (ignored,
    not checked: Keyring cannot compute it and learns it from the first
    create's Entry); assertedBy and the Management Client's operator are that
    id, never the admin DID;
  - the context.created row names the person by it (HcpEvent::subject), and
    hcp/audit/read answers it as participants.authorizingPrincipal;
  - a client's create under a grant is checked exactly as before.

  The id is substituted before the re-delivery comparison, so a re-delivered
  document still gets the original answer. Verified that the answer path and
  the duplicate-execution record keep the JSON sent (trust-tasks-tf #1421):
  a re-delivered create is replayed byte for byte.

- **vta-hcp**: Re-queue unsent revocation notices, prune ended token hashes, name the leaked grant ([#2899](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2899))

* fix(vta-hcp): re-queue unsent revocation notices, prune ended token hashes, name the leaked grant

  The three findings of the HCP independent review accepted for V1
  (docs/05-design-notes/hcp-demo-contract.md §5.2).

  L5. A notice whose first attempt could not be queued (no VTA DID yet, a
  signing failure, no transport) had no push carrying it and was never
  retried. The push sweep's HCP hook (trust_tasks::hcp::requeue_notices) now
  queues again, through the same push engine, every notice still pending
  inside its 24 hours that no unsettled push carries
  (vta_hcp::notify::unsent; vti_common::trust_task_push::unsettled_threads,
  new), after a one-minute grace (policy::NOTICE_REQUEUE_AFTER) so the
  revoke's own attempt is never doubled. The engine stays the one retry
  owner; the 24 hours still run from first_attempt_at (NoticePlan gains
  gives_up_at, non_exhaustive); acknowledgement and abandonment are
  unchanged.

  I2. hcp_tokens rows were never removed. vta_hcp::check::sweep_ended_tokens,
  on operations::hcp::sweep_loop, forgets the hash of a token whose grant is
  tombstoned or not active, past expiresAt (a persistent grant's token past
  its own 24 hours), or not stored, using the check's own rules. A pruned
  token answers hcp:invalidToken, as an unknown token does.

  I1. A wrong-VID refusal's row named the presenter only. The per-request
  check's refusal row is now built by vta_hcp::check::denied_event, which
  adds the presented token's grant to a WrongClient row and its
  security_alert log line. HcpError is unchanged, so the wire answer is
  still permissionDenied with the fixed message and names no grant.

  No published type changes shape: new functions, a new const, and a field
  on the non_exhaustive NoticePlan.

- Booking, badges, networks and webvh servers answer notFound as declared ([#2889](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2889))

trustoverip/dtgwg-trust-tasks-tf#1433 declared `<task>:notFound` in place
  in 22 task versions whose prose already required it. Each now answers that
  code for a thing the caller may not see, not a generic `taskFailed` with
  reason `not_found`; the `not_found` reason stays beside the code, as
  `task_error_to_reject` keeps it, so a client that does not know the code
  still recovers the typed variant.

  - vtc/booking (bookings/cancel, bookings/reschedule, busy/put,
    pages/delete, pages/show, pages/update) and vtc/badges (show, update,
    promote, retire, awards/offer, mine/accept, mine/decline, mine/show,
    mine/hide, kudos/list, kudos/give): every not-found path goes through
    `helpers::reject_declaring_not_found`, which reads the code off the
    pinned specification (the events module from #2886 now shares it).
  - vtc/badges/kudos/list: a named `badgeId` that is no kudos badge is
    `notFound`, as its specification says, not an empty list.
  - vtc/networks/show (0.2): a network the community holds no membership
    of answers `vtc/networks/show:notFound`.
  - vta/webvh/servers/{domains,reconcile,retire-orphan}: a server this VTA
    has no registration for answers the task's declared `notFound`.
  - Re-pins those 22 bundles from trusttasks.org (payload and response
    schemas unchanged). vtc/networks/show 0.1 is not pinned here.
  - Witnessed: one table test per family in booking.rs and badges.rs, one
    in networks.rs, and one dispatch test in vta-service's webvh module. No
    baseline growth.

- **hcp**: Name the VTA's live DID as the HCP provider ([#2883](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2883))

The provider policy was built at boot, so a VTA whose DID is set up later
  (deferred setup, vta_did patched at run time) reported the boot-time value
  - None, read as the placeholder - as recordedByProvider and the audit
  provider until a restart. The spine now builds each request's policy from
  the DID the VTA has now: borrowed when it already matches, cloned with the
  live DID when not.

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



### Security

- **auth**: Authorize each request from the stored ACL entry, not token claims ([#2950](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2950))

A bearer request's role and contexts were taken from the access token's
  claims, so a change to the subject's access control entry (removal, a
  narrowing of its contexts, its expiresAt passing, or its device being
  disabled or wiped) took effect only when the token expired, up to the
  access-token lifetime later. Refresh was already refused.

  `AuthState` gains `current_authority`, called on every authenticated
  request after the token and session are verified; `AuthClaims` carries what
  it answers, never the token's `role` / `contexts`. The VTA answers from the
  subject's stored entry under the rule sign-in already uses (live, unexpired,
  device not disabled or wiped), now one function for both doors
  (`auth::backend::current_authority`). A refusal is answered `401` so the
  client signs in again and is refused there. VTI-ACL-001, VTI-ACL-004.

  The VTC keeps the token's claims, explicitly: its sessions' claims
  authorize nothing (every administrative gate reads the live entry,
  VTI-ACL-030, #2580) and some of its sessions belong to subjects with no
  community entry.

- **rooms**: Bound a relayed epoch floor and refuse delegates on rooms/keys/chain ([#2947](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2947))

rooms/keys/chain/0.2 applied any epochFloor its caller sent straight to
  apply_epoch_floor, which discards every rung and key below it for good and
  never lowers. The floor is a bare number; the key holder cannot verify it.
  Any entry with roomOpen, delegates included, could send one high enough to
  make the member's whole room history unreadable at this VTA.

  - Refuse delegates, as every other custody task in the family does: the
    specification accepts this only from the party whose keys are held.
  - Apply a relayed floor only up to one below the room epoch the held group
    is at (relayed_floor_bound). A host never serves a floor that high for a
    room the member is current in (rooms/epoch/prune refuses beforeEpoch at
    or above the current epoch), so an honest relay is applied whole; when the
    key holder lags, the rest arrives from the host through catch-up and
    backfill, which are unchanged.
  - A failure to read the group state is now refused rather than skipped.

- **vta**: Decide room delegates from the grant, not device/register ([#2948](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2948))

`rooms/keys/act`, `seal` under `signAsPrincipal`, `label`, `read-marker`,
  `watch` and `profile/write` refuse a delegate: a caller to which the member
  delegated narrower standing (rooms/keys/act item 3). The VTA told a delegate
  apart only by the consumer kind on its ACL entry, which the subject writes
  itself at `device/register`; an entry that never registered carries the
  default `Service { Daemon }`. So an agent's own declaration decided whether it
  was treated as the member.

  The decision now rests on what the grantor set: only an `admin` entry is the
  member's own client, and every narrower role (`initiator`, `application`,
  `reader`, `monitor`) is a delegate. The self-declared kind can still make an
  entry a delegate (an AI agent or mediator registration), never undo it. The
  role is read from the stored entry, so a role narrowed since sign-in counts on
  the next request; with no stored entry the authenticated role decides.



## [0.89.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.88.0...vta-service-v0.89.0) — 2026-11-28


### Added

- **vta**: Self-register the VTA's DID with a DID hosting service and keep the account alive ([#2848](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2848))

* feat(vta): self-register the VTA's DID with a third-party DID hosting service

  Pins did-management/account/{register,renew,status,expiry-notice}/0.1 and
  server/info/0.2 (vti-specs-core) and adds the VTA side of guest
  self-registration:

  - WebvhHostClient: server_info (and an anonymous, unsigned form for a VTA
    with no identity yet), register_account (invite admission + optional
    referral, over HTTPS only), renew_account, account_status, and
    for_server_offline. The account tasks' refusal codes map to statuses an
    operator can act on. The invite halves never reach a Debug string.
  - Outbound::rest_only: a reply to an issuer whose DID does not resolve yet
    can only come back as the HTTPS response.
  - register_did_with_server takes an optional admission: with one it sends
    account/register instead of did/register, keeping the record flip,
    concurrency check and audit.
  - Setup: create_webvh gains an optional [vta_did.hosting] block. Before
    minting, setup checks the host's server/info (the domain admits invites,
    the path is under one of its prefixes, matched on whole segments); after
    minting it registers the DID, so a bad invite fails setup immediately.
  - The stub webvh host serves server/info/0.2 and account/register, renew
    and status, schema-checked; a round-trip test drives the real client.

- **vta-service**: Run a VTA inside another application's process ([#2841](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2841))

* feat(vta-service): run a VTA inside another process

  - server::run_with + RunOptions: an external shutdown token replaces the
    OS signal handler (and its process::exit), and a pre-bound REST listener
    replaces binding config.server.host:port. run() keeps its signature.
  - metrics::install is idempotent, so a VTA restarted in one process does
    not panic installing the global recorder twice.
  - The setup engine (apply_inputs, WizardInputs, SetupUi) moves into the
    library as vta_service::setup, behind the setup feature, which now
    carries vti-common/cli-synthesis. The dialoguer wizard stays in the
    binary as setup_wizard.



### Build & CI

- Trust-tasks 0.43, trust-tasks-build 0.3.0, affinidi-messaging-sdk 0.52, mediator 0.57 ([#2849](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2849))

* build!: trust-tasks 0.43, trust-tasks-build 0.3.0, affinidi-messaging-sdk 0.52, mediator 0.57

  Moves the workspace to trust-tasks-rs / -capability-client / -https /
  -didcomm / -tsp 0.43 and trust-tasks-build 0.3.0, the first releases
  carrying the hcp/* Trust Task suite (HCP V0 needs them; hcp-plan.md §5),
  with affinidi-tdk 0.51 / affinidi-messaging-sdk 0.52 and the mediator 0.57
  crates in lockstep, so the graph keeps one trust-tasks-rs.

  trust-tasks-build 0.3.0 keeps member presence in generated payload types
  (trust-tasks-tf #1385): an optional array or object is now Option<_> and an
  optional nullable member Option<Option<_>>. Every reader keeps its previous
  meaning (an absent array is read as the empty one was, and null as absent).
  Three silent changes the compiler did not flag are handled:

  - A builder given an empty Vec now sends `[]` where the member used to be
    left out. The senders that can be empty leave it out again: the mobile
    engine's and the SDK's auth `scope`, WebAuthn `clientExtensionResults`,
    and the invitation `offer` of a `message` delivery.
  - `.iter()` over a member that became Option<Vec<_>> yields the whole Vec
    once when the closure is generic. rooms/owner/revoke read its withdrawals
    this way and refused every one ("a withdrawal of no known kind"); it now
    flattens.
  - A typed consume validates the payload as received (trust-tasks-tf #1398):
    a forbidden `null` on an optional member is refused malformedRequest.

  Two readers still treat `null` as absent where the specification makes it
  clear the value (vtc/members/update `label`, persona/binding/set
  `profileId`); fixing them is a behaviour change, left to its own PR.

  Cargo.lock stays on the published 0.41 graph: it is regenerated once
  affinidi-tdk-rs publishes messaging-sdk 0.52 / affinidi-tdk 0.51 and the
  mediator publishes 0.57.



## [0.88.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.87.2...vta-service-v0.88.0) — 2026-11-27


## [0.87.2](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.87.1...vta-service-v0.87.2) — 2026-11-25


### Fixed

- **vta-service**: Answer credential-exchange/query the same way whether or not anything matches ([#2813](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2813))

credential-exchange/query 0.1 (Conformance): "noMatch and \"held but not
  consented\" MUST be indistinguishable to the verifier", and a verifier the
  holder has not pre-trusted "is told consentRequired".

  - A verifier that is not trusted is now always answered
    `credential-exchange/query:consentRequired`, with one fixed message and no
    details, whether its query matched, matched nothing, or matched only
    credentials their context withholds from it. A deferral is persisted only
    when something matched, so operator approval and the later presentation
    work as before. The answer follows a small random delay (up to 50 ms) so
    the deferral write does not set the two apart by timing.
  - A trusted verifier is answered `credential-exchange/query:noMatch`, with
    one fixed message, both when nothing matched and when context policy
    withholds every match.
  - Both codes come from the generated bindings and carry their declared
    `retryable`; the census witnesses them and its ceiling drops to 371.



## [0.87.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.87.0...vta-service-v0.87.1) — 2026-11-24


## [0.87.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.86.0...vta-service-v0.87.0) — 2026-11-24


### Added

- Dtg-credentials 0.16 — a community may declare issuerScope directed ([#2802](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2802))

Moves to dtg-credentials 0.16, after DTG Core Credentials (Correlation
  Scope, VMC; trustoverip/dtgwg-cred-spec#86): a community's grant is
  `directed` at minimum, `public` where the community is open to outsiders.
  Only `pairwise` is refused. The library's `context-v3` (salting) feature is
  not enabled.

  Verifiers now accept a community credential declaring `directed` or
  `public`, and keep refusing anything narrower:

  - vta-sdk `vetting::eligibility` (a vetter's role VAC);
  - vtc-service `members::inbound_vmc` (the grant an acknowledgement binds to).



## [0.86.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.85.0...vta-service-v0.86.0) — 2026-11-24


## [0.85.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.84.0...vta-service-v0.85.0) — 2026-11-24


### Build & CI

- **deps**: Move to the affinidi-tdk 0.49 generation, mediator 0.55 and trust-tasks 0.41 ([#2796](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2796))

* build(deps)!: move to the affinidi-tdk 0.49 generation, mediator 0.55 and trust-tasks 0.41

  The whole workspace moves together, as the generations do not mix:
  affinidi-tdk 0.49 with affinidi-crypto 0.4, affinidi-encoding 0.2,
  affinidi-data-integrity 0.9, affinidi-secrets-resolver 0.6,
  affinidi-did-common 0.5, affinidi-did-resolver-cache-sdk 0.9,
  affinidi-did-resolver-traits 0.2, affinidi-did-webs 0.14, affinidi-tdk-common
  0.8, affinidi-messaging-sdk 0.50, affinidi-messaging-didcomm 0.16,
  affinidi-messaging-delivery 0.3, affinidi-status-list 0.2, affinidi-bbs 0.5;
  the mediator crates 0.55 (test-mediator, mediator-admin, mediator-tui);
  trust-tasks-rs and its bindings 0.41 with jsonwebtoken 12; dtg-credentials
  0.15; agent-names 0.2; didwebvh-rs 0.8.3; jsonschema 0.61; heapless 0.9.4;
  plus the minor/patch bumps of the dependabot group (pgp, kube, rmcp,
  google-cloud-auth, …). The enclave proxy's resolver moves to 0.9 with it.



### Fixed

- **vta-service**: Remove the unverified step-up approval token signer ([#2793](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2793))


## [0.84.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.83.0...vta-service-v0.84.0) — 2026-11-18


### Added

- **vta**: Every DID the VTA holds through one method-neutral surface (vta/dids/*) ([#2763](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2763))

* feat(vta)!: every DID the VTA holds through one method-neutral surface (vta/dids/*)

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



### Documentation

- **design-notes**: DID management, one question asked once whatever the method ([#2761](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2761))

Records the split between method-neutral DID questions (vta/dids list,
  get, methods/list; a context's DID through update-did 1.2) and the
  per-method operations that stay in their families; the DidEngine seam in
  vta-service; and the rules the webvh and webs paths had drifted on.

  Also corrects three stale statements found in the review: the did:webs
  note's section 1 table, which section 4 had overtaken (did:webs is a
  service-DID method since dtgwg-vti-spec#121/#123); pnm's 'never a node's
  own identity' help text; and the webvh handler header, which listed
  retired URIs and wrong auth for domains and agent names.



### Fixed

- **vta-service**: A key-role did:webs signs with the key of the proof's purpose ([#2766](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2766))

A key-role did:webs publishes a different key for each relationship
  (VTI-KEY-072): its operational key under authentication, its attestation
  key under assertionMethod, and the key event log's own key under neither.
  Two places assumed one signing key per identity:

  - vault/sign-trust-task signed every document with the entry's one stored
    signingKeyId. A wallet sign-in signs auth/oob/identify for authentication
    and auth/oob/grant for assertionMethod, so a community refused one of the
    two whichever key the entry named (VTI-KEY-022). Where the principal is a
    key-role did:webs this agent holds, the purpose now decides the key; every
    other principal still signs with the entry's key. The key is still held to
    the entry's context (custody rule 7).
  - vta/dids/list reported the key event log's key as signingKeyId, which a
    client then stored in the entry: a method the document lists nowhere. It
    now reports the operational key for a key-role identity.

  persona_key_for also answers for a key-role did:webs, with the role key of
  the relationship, checked against the identity's own document and held to
  the same record checks as a level-1 identity.

- **vta-service**: Refuse to sign a document as the did:key of a did:w… ([#2765](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2765))

* fix(vta-service): refuse to sign a document as the did:key of a did:webvh update key

  A VTA-built did:webvh uses one key as its signing key and its log's update
  key. keys/sign-document signed a caller's document as the did:key of any key in
  the caller's scope, so a holder of sign-document in the context could have the
  update key sign a forged log entry (a proof by did:key:<update key> is exactly a
  log entry's) that adds its own key to the DID, and keep that key after its grant
  is revoked.

  sign-document now refuses to sign as a did:key whose key is an active update or
  pre-rotation key of a did:webvh this VTA holds. The key still signs as the
  did:webvh it serves, whose proofs name that DID's own method.

- **vta-service**: Check a did:webs publication against the host's didId, not didUrl ([#2752](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2752))

`did-management/did/register/0.1` defines a `DidRecord`'s `didUrl` as the URL
  of the slot's log document and `didId` as the identifier the host derived from
  it. Publishing a did:webs compared `didUrl` with the DID, so every real host's
  answer was refused: a did:webs VTA's first boot published its identity, then
  refused to record it ("the hosting server published https://…/did.jsonl for
  slot …, not did:webs:…"), and `pnm webs create` would refuse the same way.
  The test hosts put the DID in `didUrl`, so no test caught it.

  `RequestUriResponse` carries the record's `didId` as `did_id`, and both the
  own-identity publish and create check it. The test hosts answer as a host
  does: `didUrl` the log's URL, `didId` the identifier.

- **vta-service**: A TSP-only VTA boots (#937 follow-up) ([#2743](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2743))

#937 let a VTA speak TSP without DIDComm: setup accepts TSP alone, and the
  mediator connect supervisor opens for `services.didcomm || services.tsp`.
  Two places in `server::run` were missed, so a TSP-only VTA set up that way
  refused to start with "no services enabled — enable at least one of REST or
  DIDComm":

  - The pre-loop guard, and the restart loop's warning, counted only REST and
    DIDComm. Both now ask `any_transport_enabled`, which counts REST, DIDComm
    or TSP, each built and enabled. WebAuthn alone is still not a transport.
  - `services.tsp` was migrated into the runtime state on first boot but never
    mirrored back at boot or on a soft restart, unlike REST and DIDComm, so
    `pnm services tsp {enable,disable}` did not survive a restart. It is now
    mirrored in both places, before the unbuilt-TSP check reads it.



### Performance

- Use jemalloc in every service binary so freed memory returns to the OS ([#2758](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2758))

The service binaries ran on the system allocator. glibc malloc keeps freed
  pages in its arenas instead of returning them, so a service's RSS ratchets
  up to its high-water mark and stays there; on a memory graph that is
  indistinguishable from a leak (the VTC in particular has been climbing).

  vtc, vta, vta-enclave, vti-witness, room-host and vti-voting-service now
  set tikv-jemallocator as the global allocator behind a default-on
  `jemalloc` feature (non-MSVC only), matching the mediator. jemalloc is
  tuned through the exported `_rjem_malloc_conf` symbol:
  background_thread:true (purge while idle) and 5s dirty/muzzy decay.
  The symbol must carry the `_rjem_` prefix tikv-jemalloc-sys builds with;
  an unprefixed `malloc_conf` is silently ignored.

  Both Dockerfiles build with --no-default-features, so they append
  `jemalloc` to FEATURES for every profile. Each crate now carries the
  deny-not-forbid unsafe_code lint table for the one exported static, and
  is listed in scripts/check-workspace-lints.py.



## [0.83.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.82.0...vta-service-v0.83.0) — 2026-11-15


### Build & CI

- **deps**: Affinidi-messaging-sdk 0.47, TDK 0.45, trust-tasks 0.39 and mediator 0.52, with delivery receipts and mediator wake ([#2741](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2741))

* build(deps)!: move to affinidi-messaging-sdk 0.47, affinidi-tdk 0.45 and trust-tasks 0.39

  affinidi-messaging-sdk 0.47.2 (-core 0.1.12, -delivery 0.2.0), affinidi-tdk
  0.45 with what it carries (affinidi-crypto 0.3, data-integrity 0.8.7,
  did-common 0.4.7, vc 0.3, sd-jwt 0.2, sd-jwt-vc 0.3, mdoc 0.6,
  oid4vc-core 0.1.11), trust-tasks-* 0.39 (the SDK's own copy, so one
  trust-tasks-rs across the boundary) and mediator 0.52 (test-mediator,
  -admin, -tui).

  affinidi-sd-jwt 0.2 builds the kb-jwt verifier from the credential's own
  cnf.jwk and requires aud, nonce and a fresh iat: the VTC's OpenID4VP
  verifier now checks the kb-jwt iat (600 s, RFC 9901 §7.3), which it did
  not before.

  SchemaValidator, so the private jsonschema 0.46 copy
  (jsonschema-trust-tasks) is gone. CompiledSchema is removed and
  SchemaError is trust_tasks_rs::validate::ValidationError.

  cargo deny: the fancy-regex skip goes; jsonschema and jsonwebtoken stay
  duplicated upstream (trust-tasks-rs 0.39 on jsonschema 0.49,
  trust-tasks-https 0.39 on jsonwebtoken 10).



## [0.82.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.81.1...vta-service-v0.82.0) — 2026-11-14


### Added

- **rooms**: Load older by version (records/list 0.8, keys/browse 0.6) and host limits in rooms/info 0.5 ([#2727](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2727))

* build(vti-specs-rooms): pin rooms/records/list 0.8, rooms/keys/browse 0.6, rooms/info 0.5

  trustoverip/dtgwg-trust-tasks-tf#1289, for #2294 points 3 and 4. Older versions
  stay pinned beside them while they are still served or sent. The registry's
  in-place refresh of rooms/records/put 0.1-0.5 and rooms/keys/list 0.2 (marking
  them superseded) is left out: adopting put/0.6 is separate work.



### Build & CI

- Harden CI and the build: pinned toolchain, image digests, release-token checks, advisories, fuzzing, tooling lint ([#2709](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2709))

* build: pin the Rust toolchain to 1.95.0 and pass clippy 1.95 ([#2658](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2658))

  rust-toolchain.toml pins 1.95.0, the workspace rust-version and the Dockerfiles' Rust image. CI jobs install it with scripts/install-rust-toolchain.sh instead of a floating stable, so a new Rust release's lints can no longer turn main red with no code change; Dependabot proposes the next one as a PR. scripts/check-toolchain-pins.sh keeps the pin at or above the MSRV and the Dockerfiles in line.

  Clippy 1.95 is stricter than the stable CI ran in nonminimal_bool and collapsible_match: De Morgan rewrites at eleven call sites (behaviour unchanged), Option::take().map in vta-persona, and one allow on vti_voting::audit::check_order, where a match guard would fall through to later arms.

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

- **rooms**: Share the rooms/* handlers between hosts and run every host receive path on Spine ([#2731](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2731))

* refactor(room-host): receive every document through vti_trust_task_server::Spine

  room-host re-implemented the receive pipeline inline: size, freshness,
  validate_basic and the accepted-id claim/settle, with no spec-policy step
  and the proof verified lazily inside each handler. It now runs the shared
  Spine the VTC runs ([#2576](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2576)): the size gate holds each task to its declared
  maxDocumentBytes, the spec policy comes from
  vti_specs::schema_index::spec_policy_for, the proof is verified once over
  the document as received and bound to its issuer, DIDComm and TSP frames
  carry their authenticated sender so the spine binds it (VTI-OPS-021/093),
  and the duplicate-id record is StoreAcceptedIds (VTI-OPS-025..029).

  A host without a DID still refuses an expired document: the spine skips
  the recipient binding then, so before_proof applies the expiry check.
  A proof made by someone other than the issuer is now proofInvalid, as at
  the VTC, rather than permissionDenied.

- **vtc**: Vtc-audit leaf crate, one regorus engine, typed error codes, trust_tasks split, AdminActor ([#2728](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2728))

* refactor(vti-common)!: move the VTC's audit-event vocabulary to a new vtc-audit leaf crate



### Documentation

- Operator guides, CLI remediation strings and the crate map match the tree, checked in CI ([#2706](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2706))

* fix(cli): operator-facing remediation strings name commands that parse

  Every error, hint and --help string that tells an operator what to run now
  names a command the current pnm / vta / cnm accepts ([#2631](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2631)): the retired
  `pnm webvh …` / `vta webvh …` surface becomes `did-mgmt servers|dids …`,
  `pnm auth login` (pnm has none) becomes `pnm setup`, `pnm acl delete`
  takes the DID positionally, `list-domains` sits under `dids`, the backup
  descriptor hints no longer name `pnm backup save|restore`, and stale doc
  comments (`pnm passkey-enroll-token`, `vta export-mnemonic`, `cnm community
  info`) are corrected. A pnm and a vta test parse each remediation command
  through Cli::try_parse_from.

  The --template help is derived from vta_sdk::did_templates::BUILTIN_NAMES
  and no longer lists the retired did-hosting-* template names ([#2635](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2635)). The
  `rooms keys key-package` help gives the 14-day KeyPackage lifetime the code
  holds ([#2632](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2632)), and `rooms prune` no longer says a prune reaches the host
  only: members' VTAs discard rungs at or below the epoch floor ([#2633](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2633)).



### Fixed

- **cli**: CLI and MCP operator UX sweep (confirmations, secrets off argv, JSON everywhere, room defaults, tool-level MCP errors) ([#2726](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2726))

* fix(cli): a corrupt profile is fatal, saves are atomic, one start-up for pnm and cnm, --version and completions



### Performance

- **vta**: Cache compiled schemas and policies, verify once, bound sweeps and list pages ([#2713](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2713))

* perf(vta-sdk,vta-service): compile each Trust Task payload schema once ([#2622](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2622))

  trust-tasks-rs 0.37's against_schema / validate_value parse and compile the
  schema on every call. vta_sdk::schema_cache keeps the compiled validator by
  the &'static schema text's address (the same technique as trust-tasks-rs
  0.38's SchemaValidator), with the jsonschema release trust-tasks-rs 0.37 uses
  so the check and its error text are unchanged. The dispatch spine, the SDK's
  send-side check, room act, notifications, rooms, task consent, vetting and
  the VTA's per-handler payload checks use it.

  trust-tasks-rs 0.38 moves in lockstep with affinidi-tdk and the messaging
  SDK, so the bump is left to that train; this module then wraps
  SchemaValidator.



### Security

- Invite grants, CSRF/HSTS/cookies, x5c path checks, guarded status-list fetch, vault zeroize, consent payload types ([#2710](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2710))

* security(vtc): a wallet admin invitation's entry expires with it until claimed, and goes with a revoke ([#2660](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2660))

  vtc/admin/invites/create/0.2 item 3 writes a wallet invitation's administrator
  entry when the invitation is issued, and the code wrote it permanent: revoking
  the invitation (which create 0.2 says withdraws the authority it confers) or
  letting it lapse left an unexpiring community administrator nobody claimed.

  The entry is now written to expire with the invitation and recorded beside it
  (install::InviteGrant, keyed by jti). vtc/install/claim/finish/0.3 makes it
  permanent once the DID has proved itself with the token and claim code;
  vtc/admin/invites/revoke/0.1, and the void after five wrong claim codes,
  remove it (with its sessions and delegations) if it is still exactly what the
  invitation wrote. A lapsed or still-provisional entry no longer blocks a new
  invitation for the same DID. The offline `vtc admin invite --did` writes the
  same provisional entry.

  Deferring the write to the claim, as passkey invitations do, would contradict
  create 0.2 item 3 and claim/finish 0.3 item 7, so the entry is still written
  at mint.



## [0.81.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.81.0...vta-service-v0.81.1) — 2026-11-13


### Fixed

- **vta/vtc/voting-service**: Follow-ups to #2676, #2677 and #2678 ([#2684](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2684))

* fix(vta,vtc): keep no copy of further bearer-bearing responses for redelivery

  Follow-up to #2677.



## [0.81.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.80.0...vta-service-v0.81.0) — 2026-11-12


### Added

- **vtc**: A VTC can take a level-1 did:webs as its own DID ([#2698](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2698))

* feat(vta-sdk): vtc-host-classical, the VTC template a level-1 did:webs can carry

  A level-1 did:webs holds one key-state signing key, and CONVENTIONS.md 0.2
  §9.2 refuses vtc-host's second (post-quantum) signing slot as keyAlgorithm and
  forbids a VTA to drop what a template describes; the template keys block has no
  optional slot (vta/did-templates/* 3.1). So a did:webs VTC (VTI-KEY-001) names a
  template that does not ask for the key: vtc-host-classical, vtc-host less the
  pq-signing slot, its verification method and its assertionMethod reference.
  It is derived from vtc-host when loaded, not shipped as a second file, so the
  two cannot drift (pinned by a test rendering both). The §9.2 check is
  unchanged: vtc-host stays refused, every other refusal stands.

  The §9.2 service rule reads a `{DID}#…` id as the DID's own fragment: a
  service supplied whole as a variable (SERVICE_TSP, SERVICE_DIDCOMM) keeps the
  placeholder, because a whole-value substitution is not substituted again, and
  was refused under did:webs as "not a fragment".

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

- **vta**: Provision an integration as a did:webs ([#2695](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2695))

The template var DID_METHOD=webs routes provision-integration's mint to
  create_did_webs: level 1, class `service` (VTI-KEY-192), shaped by the
  template with every CONVENTIONS.md 0.2 §9.2 check and refusal, gated by
  `[dids] webs_service_dids`, and published at WEBVH_SERVER (required: a
  did:webs has no serverless mode) on WEBVH_DOMAIN under WEBVH_PATH. No wire
  member is added to provision/integration/0.3: the method is a template var,
  as DID_METHOD=scid already was. A build without `webs` refuses the selection
  by name.

  The bundle stays SealedPayloadV1::TemplateBootstrap. Its keys are the
  key-state key and the designated X25519 key agreement key under the ids the
  did:webs document gives them (<did>#<CESR key>), config.did_document is the
  document the stream derives, and the stream itself rides a new
  TemplateOutput::WebsKeriCesr in place of a did.jsonl. It is emitted only for
  a did:webs, so every webvh/did:key/did:peer bundle is byte-identical; an
  opener that predates the variant refuses such a bundle by name. TemplateOutput
  becomes #[non_exhaustive] (breaking for vta-sdk Rust callers matching it
  exhaustively).

  Integration side: ProvisionResult(V2)::webs_keri_cesr,
  ProvisionResultV2::integration_secrets_bundle and
  DidKeyMaterialV2::secrets_bundle (the bundle a host service stores, led by
  the key its document lists for authentication);
  DidSecretsBundle::trust_task_signing_key_for picks that key by role
  (VTI-KEY-150) rather than the first Ed25519. vti-witness and
  vti-voting-service setup take `did_method = "webs"`, store keys by the
  bundle's ids and write no did.jsonl.

  build_did_secrets_bundle (what room-host fetches) now holds exactly the keys
  a did:webs document lists, led by its authentication key: it used to include
  the KERI pre-rotated successor (<did>#pre-rotation-<sn>), handing a service
  the key that controls the identifier's next rotation. ExportDeps gains
  `webs_ks` (breaking for vta-service).

- **vta**: A did:webs template's resolvedMethods is ignored, not refused ([#2691](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2691))

trustoverip/dtgwg-trust-tasks-tf#1170 (closing #1164) made a template's
  resolvedMethods member ignored, as @context is, in vta/webs/_shared/0.2
  §9.2: a did:webs node declares did:webs by using it, and the derivation
  renders no declaration of further methods (VTI-KEY-008). The checker
  follows, so VTI's node templates (dtg-witness, did-host-*, room-host,
  ballot-box) are now usable with vta/webs/dids/create/0.2; vtc-host is
  still refused, for its post-quantum second signing key.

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

- **vta**: A did:webs VTA provisions integrations from its key event log, and rotates its role keys ([#2685](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2685))

* feat(vta): rotate a key-role did:webs's role keys

  S6 slice 5, operation layer (docs/05-design-notes/did-webs-in-the-vta.md
  §4): planned rotation of a node identity's attestation, operational or
  messaging key, by a new key-role designation anchored in its key event
  log (Change::KeyRoles). Roles not named keep their key; the log's own
  keys are rotate_did_webs_keys'.

  A replaced attestation or operational key is retired (record revoked); a
  replaced messaging key stays held to decrypt what was sent to it. New
  keys are minted on fresh paths (VTI-KEY-071, VTI-KEY-184). Published
  before it is recorded (R2.1).

  When the DID is this VTA's own identity the result says so
  (own_identity): its keys' ids change with a role rotation, and only a
  restart loads them into every component that holds them — the caller
  restarts the VTA. A key-event-log rotation changes no role key, so it
  needs none.

  The wire (vta/webs/dids/rotate-keys with roles) needs a specification
  version first.

  Not breaking: new public items only.

- **vta**: Manage the runtime services of a did:webs VTA ([#2681](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2681))

A VTA whose own DID is a did:webs (VTI-KEY-001, alpha) can now enable,
  update, disable and roll back its TSP, DIDComm, REST and WebAuthn services
  and list them, as a did:webvh VTA does (did-webs-in-the-vta.md §4, S6).

  - `preconditions::load_vta_doc_state` switches on the DID's method.
    `VtaDocState` now holds `vta_did`, `current_doc` and a
    `VtaDocBacking { Webvh { scid, did_log, record }, Webs { record } }`. For
    a did:webs, the document is derived from the stored key event stream. An
    identity that first boot has not published yet is refused
    (`VtaDidNotPublished`, which each op reports as its `VtaDidLogMissing`).
  - `service_lifecycle::publish_patch` is now the only publish step, used by
    every family including DIDComm. For a did:webs it designates the patched
    `service[]` as the whole designated service set (`update_did_webs`)
    through the host named by the record's `server_id`. It leaves services
    that KERI endpoint data supplies to KERI, then reseeds this VTA's
    resolver entry for itself. The version is the log's `<sn>:<said>`. When
    the designated set is already the patched one (`noChange`), nothing is
    published and the version in force is returned.
  - The patchers find DIDComm as `#vta-didcomm`, but a did:webs designates
    `#didcomm`. Load gives the patchers `#didcomm` as `#vta-didcomm`, and
    publish designates it as `#didcomm` again.
  - Order (TSP > DIDComm > REST): the resolver renders designations in the
    order they are listed. A create and an update now sort designated
    services by type, which fixes setup designating `#didcomm` before
    `#tsp`.
  - WebAuthn is designated as an ordinary service. Passkey VMs are only
    ever added to did:webvh DIDs the VTA manages, never to its own document.
  - `list_services` reports a did:webs VTA's services from its document.

- **vta**: A VTA whose own DID is a key-role did:webs — setup, first-boot self-registration ([#2679](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2679))

* feat(vta)!: create a key-role did:webs, and keep this VTA's own DID from being deleted

  S6 slice 2 (docs/05-design-notes/did-webs-in-the-vta.md §4, decision 2):
  a node's durable identity is a key-role identity (VTI-KEY-070,
  VTI-KEY-173), so create can mint one.

  - CreateDidWebsParams::key_roles: two more Ed25519 keys, each on its own
    path, designated as the attestation and operational role keys, and the
    independently derived X25519 key as the messaging key, through the
    did:webs key-role extension; the key event log's own key is in no
    relationship (VTI-KEY-071, VTI-KEY-184). Each role key's record is
    named by the id its document gives it, so the VTA finds it by role.
  - WebsDidRecord and CreateDidWebsResult carry the attestation and
    operational key ids.
  - delete refuses this VTA's own DID (permissionDenied): a node's identity
    is retired by re-identifying it.

  Off by default: personas and relationship DIDs are minted as before. The
  wire does not expose it yet (vta/webs/dids/create/0.2's didClass, S7);
  setup will (slice 3).

  Breaking (vta-service): new fields on WebsDidRecord (serde-defaulted) and
  CreateDidWebsResult.

- **rooms**: A live watch while a conversation is open (rooms/watch 0.2, rooms/keys/watch 0.2) ([#2671](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2671))

* feat(rooms)!: a room may turn off its watch signals' randomised delay (rooms/signal-delay/set 0.1, info 0.4, create 0.3, owner/register 0.3)

  Implements trustoverip/dtgwg-trust-tasks-tf#1084. A room's signal delay (randomised, the default, or none) is stored on the host's room record (absent = randomised, no migration) and applied by RoomWatches::fire from the room, never the watch request. Both hosts serve rooms/signal-delay/set/0.1 (admin, idempotent, audited), rooms/create/0.3 and rooms/info/0.4 beside create 0.2 and info 0.3. The VTA serves rooms/owner/register/0.3, passing recordRetention and signalDelay through to create 0.3 and refusing hostRefused on a host that does not take it. pnm rooms signal-delay show|set, pnm rooms owner register --chat; the VTC console shows the setting.

- **vta**: A VTA authenticates with its authentication key, and can resolve itself as a did:webs ([#2675](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2675))

S6 slice 1 (docs/05-design-notes/did-webs-in-the-vta.md §4): the plumbing
  a did:webs VTA identity needs, with nothing changed for a did:webvh VTA,
  whose authentication and signing key are both #key-0.

  - SelfKeys gains the authentication key: a key-role identity's
    operational key (VTI-KEY-072), which is the key every request,
    response and DIDComm sender of this VTA proves with (proofPurpose
    authentication). The VTA's resident key at boot, the offline CLI
    bridge's signer, vta status's DIDComm profile and the operational-
    secret fallback now load it; attestation artefacts (credentials, the
    VtaAuthorization VC, room-owner registration) keep the signing
    (attestation) key. load_vta_issuer_secret_from_store takes the SelfKey
    to load.
  - A did:webs VTA preloads its own document into the resolver from the key
    event log it stores; readiness probes did:webs over the network and
    names its keri.cesr URL.
  - didcomm_light and url_from_did handle did:webs;
    vta_sdk::resolved_methods::is_durable_identity is webvh, scid or an
    optional durable method (did_scid::is_durable keeps meaning "has a
    webvh log").

  Breaking (vta-service): DIDCommBridge::signing_only and
  preload_self_did_document take the webs keyspace;
  load_vta_issuer_secret_from_store takes a SelfKey; SelfKeys has an
  authentication field.

- **vta,vtc**: A did:webs node acts only toward peers that declare did:webs ([#2673](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2673))

VTI-KEY-008 / VTI-KEY-009, sending side. A node initiating an exchange
  as its own durable identity, when that identity is of an optional method
  (did:webs), first holds the peer's verified current DID document to its
  resolvedMethods declaration; without it the node sends nothing and fails
  with methodNotDeclared, never acting under another identifier.

  Checked where a node initiates as its own DID and already resolves the
  peer's document to choose a transport:

  - the VTA's Outbound::send, when the VTA's DID is the document's issuer
    or the TSP/DIDComm sender (a persona issuing over HTTPS is not the
    VTA's durable identity). Outbound now reads the VTA's DID from the
    live config, or from_parts' caller;
  - the VTC's PeerTasks::select (its VTA, git bridge, ballot boxes, watch
    addresses) as PeerError::MethodNotDeclared, and its trust-registry
    selection as a permanent registry failure;
  - room-host's watch signals.

  Not checked, by the rule's own exception: the Trust-Task push engine,
  whose every recipient addressed the node under its identity (an enrolled
  approver device, a holder that asked, a joined member). The sends that
  bypass a resolving seam (push-gateway calls, the VTC hook writer, VTN
  requests, mediator login) are recorded in the design note for S6/S7,
  when a node can first be a did:webs.

  No node's own DID is a did:webs yet, so every send passes today.

- **vta-sdk**: ResolvedMethods declarations and the VTI-KEY-009 refusals ([#2672](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2672))

* feat(vta-sdk): resolvedMethods declarations and the VTI-KEY-009 refusals

  The VTI specification now admits did:webs as an optional, alpha method
  for a node's durable identity (dtgwg-vti-spec#121). A node acts as an
  identity of an optional method only toward a peer whose verified current
  DID document declares it resolves that method, in a top-level
  resolvedMethods member (VTI-KEY-008); otherwise it sends nothing and
  fails with methodNotDeclared. A party that cannot rely on material
  without resolving a method it does not resolve refuses it with
  unsupportedDidMethod (VTI-KEY-009).

  - vta_sdk::resolved_methods: the required methods, what this build
    resolves and declares, the lenient reader of a peer's declaration,
    require_declared (the sending-side rule) and declare (with the JSON-LD
    term VTI-KEY-008 fixes).
  - The VTA declares did:webs in every document it mints, and so do the
    built-in templates for the nodes this workspace runs (vtc-host,
    room-host, dtg-witness, ballot-box). Templates for software outside it
    declare nothing.
  - Receive side: a proof by a DID of a method this party does not resolve
    is refused as DiProofError::UnsupportedDidMethod before any resolver is
    asked, and answered proofInvalid with details.reason
    unsupportedDidMethod and the method (the VTA, the shared Trust Task
    spine, the VTC).
  - Typed errors end to end: AppError::{MethodNotDeclared,
    UnsupportedDidMethod}, VtaError::{MethodNotDeclared,
    UnsupportedDidMethod}, read back from a Trust Task rejection and a REST
    body. The spine's app_error_to_reject also gains the NoMatchingProtocol
    arm it lacked (it answered internalError).

  Not breaking: DiProofError, AppError and VtaError are non_exhaustive.
  The documents the VTA mints and the four templates gain resolvedMethods
  and a further @context entry, which a DID-document consumer ignores.

  The sending-side check at the outbound seams follows separately; no
  node's own identity can be did:webs yet.

- **rooms**: A room may turn off its watch signals' randomised delay (rooms/signal-delay/set 0.1, info 0.4, create 0.3, owner/register 0.3) ([#2667](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2667))

* feat(rooms)!: a room may turn off its watch signals' randomised delay (rooms/signal-delay/set 0.1, info 0.4, create 0.3, owner/register 0.3)

  Implements trustoverip/dtgwg-trust-tasks-tf#1084. A room's signal delay (randomised, the default, or none) is stored on the host's room record (absent = randomised, no migration) and applied by RoomWatches::fire from the room, never the watch request. Both hosts serve rooms/signal-delay/set/0.1 (admin, idempotent, audited), rooms/create/0.3 and rooms/info/0.4 beside create 0.2 and info 0.3. The VTA serves rooms/owner/register/0.3, passing recordRetention and signalDelay through to create 0.3 and refusing hostRefused on a host that does not take it. pnm rooms signal-delay show|set, pnm rooms owner register --chat; the VTC console shows the setting.

- **rooms**: Open a conversation at its newest records (rooms/records/list 0.7, rooms/keys/browse 0.5) ([#2668](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2668))

Implements trustoverip/dtgwg-trust-tasks-tf#1088.

  Pins rooms/records/list/0.7 and rooms/keys/browse/0.5 in vti-specs-rooms,
  beside the versions already pinned.

  Hosts (room-host and the VTC, through vti_rooms): rooms/records/list/0.7 is
  served beside 0.5 and 0.6. `order: newestFirst` returns rows in descending
  version, each cursor continuing downward; `sinceVersion` stays a lower bound,
  tombstones and `lastPrune` are as oldest first, and the commitment, count and
  head are over the whole room. A cursor is bound to its order (`v<N>` oldest
  first, `n<N>` newest first) and refused with the declared `invalidCursor`
  under the other (Order item 5). `vti_rooms::storage::list_records_page_in`
  takes a `RecordOrder`; `list_records_page` is unchanged (oldest first).
  Records are keyed by key, not version, so both orders sort the room in memory,
  which is no more than every page already pays for its uncached whole-room
  commitment; a version index belongs with a cached commitment.

- **vta**: A member's room read marker, kept by their VTA and shared across their devices (rooms/keys/read-marker 0.1, keys/list 0.3) ([#2665](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2665))

Implements trustoverip/dtgwg-trust-tasks-tf#1086.

  Pins rooms/keys/read-marker/set 0.1, rooms/keys/read-marker/moved 0.1 and
  rooms/keys/list 0.3 (beside 0.2) in vti-specs-rooms. Only the three new
  versions are added to the lock; the existing pins keep their digests.

- **vta**: Serve vta/webs/dids/*/0.1; pnm webs; VtaClient did:webs methods; docs ([#2564](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2564))

* feat(vta)!: did:webs operations refuse in the codes the tasks declare; setPrimary, additional services, admin gate

  The did:webs operations return `WebsError`: a declared refusal (`WebsRefusal`:
  methodDisabled, serverNotFound, hostDoesNotHostWebs, domainNotServed,
  pathRefused, serviceDidNotPermitted, notFound, versionConflict, noChange,
  serviceIdConflict, deactivated, publishRefused) or any other `AppError`, so the
  Trust Task slice answers with the code the task declares instead of reading it
  from a message. A host's refusal is sorted by the code the host sent.

  Create resolves the domain before incepting (`WebsHost::resolve_domain`, which
  refuses one the host does not serve), takes `setPrimary` (refused as
  serviceDidNotPermitted on the context holding this VTA's own DID, VTI-KEY-001)
  and further designated services. Update, rotate and delete require the admin
  role, as their webvh counterparts do. `WebsDeps::from_app_state`; a borrowed
  host is a `WebsHost`.

- **vta**: Update, rotate and delete did:webs DIDs, and act as one as a persona ([#2563](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2563))

* feat(vta)!: update, rotate and delete did:webs DIDs, and act as one as a persona

  Step 5 and 6 of docs/05-design-notes/did-webs-in-the-vta.md, operation layer
  (the vta/webs/dids wire is trustoverip/dtgwg-trust-tasks-tf#1082):

  - `update_did_webs`: replaces the designated services (`#didcomm` / `#tsp`
    through the mediator, plus any others), the further aliases, or the key
    agreement key (a freshly derived X25519 key, never the converted signing
    key), without touching `k` or `n`. `noChange` when nothing differs,
    `serviceIdConflict`, `versionConflict` on `expectedVersionId` (`<sn>:<said>`).
  - `rotate_did_webs_keys`: the committed successor signs a rotation committing a
    fresh successor; the event and the new successor's key record are staged in
    the record before publishing, then committed (successor active under its VM
    id, the replaced key revoked). A staged rotation is published again, never
    replaced: the next rotation answers it with `resumed`, and every other write
    completes it first.
  - `delete_did_webs`: a rotation to no next keys (`nt 0`), committed, then the
    host slot removed; the record is kept, deactivated, with the final stream. A
    repeat publishes nothing and retries the slot removal. A deactivated DID
    signs nothing more.
  - Personas: `persona_key_for` and `own_document` answer for a did:webs this VTA
    holds from its own stream (no resolution): the key state's signing key, as
    the document lists it under assertionMethod and authentication, and only its
    context's active Ed25519 record.

  Keys a record names are re-derived through `key_custody::derive_record_key`;
  the module's one raw seed access (`active_seed`) mints only fresh keys at paths
  allocated under the DID's context base. Startup lists staged did:webs
  rotations (finishing one needs its host). `WebsHost` gains `delete`.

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



### Changed

- **vta,vtc**: A node finds its own keys by role in its own DID document ([#2670](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2670))

A node addressed its own keys by fragment: `{did}#key-0` (signing),
  `#key-1` (key agreement), `#sealed-transfer-0`. That numbering is what one
  minting path gives a did:webvh, not a property of DIDs: a did:webs names each
  key by itself, and a key-role identity by its role's key (VTI-KEY-150). The VTC
  already read its ids from its document for messaging, yet registered its
  secrets under `#key-0`/`#key-1`, so on any other method the two never met.

  - `vta_sdk::node_keys::NodeKeyIds::from_document`: signing, authentication,
    key agreement and sealed-transfer ids from a node's own document, by
    `keyRoles` (attestation / operational / messaging) where the document has
    them, else by relationship (and the `sealed-transfer-0` assertion method a
    VTA's own did:webvh publishes). `conventional` is the did:webvh fallback.
  - `vta_service::self_keys`: the VTA's keys, each a key record id and a
    verification method, from its own document read from its own store (webvh
    log, did:webs key event stream; never resolved). Used by `init_auth`,
    `find_vta_key_paths`, the status trust-ping, the credential issuer key, the
    provision-integration VC and sealed-transfer keys, the offline CLI signer,
    and the VTA-as-room-owner key. `did:key` keeps its own shape.
  - VTC: startup and the status trust-ping register the secrets under the ids
    `vtc_key_ids` reads from the document (now through `node_keys`), and room
    files take the key agreement id it lists (`VtaStorage::with_key_agreement_id`,
    `#key-1` unless set).

  Nothing a did:webvh peer sees changes: a VTA's own did:webvh document, as the
  creation path renders it, gives exactly `#key-0`, `#key-1` and
  `#sealed-transfer-0` (tested), and a node whose document it does not hold falls
  back to them. A did:webs key-role document is read by role (tested).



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

- **vta-service**: Check a backup upload's token before reading its body, and read only its declared size ([#2692](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2692))

`POST /backup/blob/{bundle_id}` read the whole request body, up to the
  100 MB branch limit, before it looked the bundle up or checked the
  `X-Backup-Token`. Every request held its body in memory first, whatever
  its token.

  The upload now runs in this order:

  - `vta_backup::ops::blob::admit_import_upload` looks the bundle up and
    checks the token, the kind, the state and the expiry. No body is read.
  - A `Content-Length` that differs from the bundle's `expectedSizeBytes` is
    refused (400) without reading the body. So is a bundle whose declared
    size is over the 100 MB ceiling.
  - The body is then read chunk by chunk and refused (400) as soon as it
    passes the declared size. A client that sends nothing for 30 s is
    dropped (408).
  - At most two uploads are read at once, one per bundle: a second upload
    for the same bundle is 409, a third concurrent one is 503. The slot set
    is a plain mutex that is never held across an await.
  - `vta_backup::ops::blob::stage_import_blob` checks the size and SHA-256,
    then reads the record again and re-checks the state, expiry and token.
    So a bundle accepted, aborted or expired while the body was being read
    is not written over.

  `write_import_blob` remains as admit-then-stage for callers that already
  hold the bytes.

- **vta-service**: Outbound Trust-Task REST sends dial only vetted peer endpoints, through the guarded client ([#2687](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2687))

* fix(vta-service)!: outbound Trust-Task REST sends dial only vetted peer endpoints, through the guarded client

  A REST send's URL comes from the recipient's DID document, which whoever
  controls that DID writes, and the recipient of a room task is named by the
  caller. `Outbound::send_rest` posted to it with the ordinary REST client
  (timeouts and same-origin redirects only), so the endpoint could name a
  loopback or private-network service, the reply was read with no size limit,
  and a reply that was not JSON was copied into the error the caller saw. The
  push transport (`vti_common::trust_task_push::RestPushTransport`) had the
  foreign-fetch client but no URL check, and that client's resolver never sees
  an IP-literal host.

  - vta-sdk: `http::guard_peer_endpoint(url, policy)`. `https://` is decided by
    `guard_foreign_url`. `http://` passes only for an exact loopback host, and
    only with the private-endpoint opt-in. Userinfo is refused unechoed.
  - vta-service: `send_rest` (now `send_rest_to`, taking the policy) checks the
    URL with `guard_peer_endpoint` under `EndpointPolicy::process_default()` and
    sends through `foreign_fetch_client_for` with the same policy (no proxy, no
    redirects, a resolver that refuses non-public answers). The 30 s total
    request budget is kept. The reply is read under a 4 MiB cap
    (`read_body_capped`). A reply that is not JSON is reported by status, size
    and parse position; its text goes to the debug log only.
  - vti-common: `RestPushTransport::new` takes a `RestEndpointGuard`, run on each
    URL before it is dialled; a refusal is `MessagingError::NoEndpoint`. The VTA
    and VTC pass `guard_peer_endpoint` and build the client for the same policy.

  Behaviour changes: loopback and private-network peers (room hosts, DID
  hosting, push recipients) are reached only with `VTA_ALLOW_PRIVATE_ENDPOINTS=1`
  (the data-rooms quickstart already sets it); a peer's redirect is no longer
  followed; a reply over 4 MiB is refused; a non-JSON reply's body is no longer
  in the error.

- **room-host**: The operator names who may register rooms, and rooms and storage are bounded ([#2683](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2683))

* fix(room-host)!: the operator names who may register rooms, and rooms and storage are bounded

  `rooms/create` is the one task no room-issued credential can authorize, so
  `vti_rooms::authz::authorize_create` checks only that the signer is the owner
  it names, and leaves bounding registration to whoever hosts. room-host had no
  such bound: any signer, including a freshly minted `did:key`, could register
  any number of rooms, and the host's storage ceiling was unset by default.

  - New `room_host::creation::RoomCreation`: who may register (`Creators::None`,
    `Only(dids)` or `Any`), and how many rooms one owner and the host may hold.
    Set with `HostState::set_room_creation`. The count and the write happen
    under one lock, so concurrent creates cannot overshoot.
  - The binary: `--room-creator <DID>` (repeatable) names the parties it
    registers rooms for. With none named, and without `--any-room-creator`, it
    registers no new rooms; existing and mirrored rooms are served as before.
    `--max-rooms-per-owner` (default 100) and `--max-rooms` (default 10000)
    bound the count. A refusal is `permissionDenied` for a creator not named,
    and `taskFailed` with `details.limit` (`roomsPerOwner` / `rooms`) at a
    ceiling.
  - `--storage-capacity-bytes` defaults to `50GiB` across every room, deleted
    files awaiting collection included; `unlimited` keeps the old behaviour.
  - The library default (`open_state`) admits any signer within the default
    ceilings, so embedders and tests keep working; the binary is closed by
    default.

- **vta-service**: Vault proxy-login posts only to a vetted login URL, through the guarded client ([#2680](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2680))

* fix(vta-service): vault proxy-login posts only to a vetted login URL, through the guarded client

  The password driver for `vault/proxy-login` decided whether a plain `http://`
  login URL was loopback with a string test (`host.starts_with("127.")`), so a
  DNS name such as `127.example.net` passed and the entry's password was sent in
  clear text to whatever that name resolved to. The POST also went through a
  bare `reqwest` client with no address checks, so an `https://` login URL could
  name any private-network or loopback service.

  - The URL check parses the host. `http://` is accepted only for an exact
    loopback host (`localhost`, `127.0.0.0/8`, `::1`) — the shared
    `is_https_or_loopback` rule — and `0.0.0.0` is no longer treated as loopback.
  - `https://` URLs go through `guard_foreign_url` under the process endpoint
    policy, and the POST is sent through `foreign_fetch_client_for` with the same
    policy: no proxy, no redirects, a DNS resolver that refuses non-public
    answers, finite timeouts (the 15 s request budget is kept).
  - Loopback and private-network login targets (either scheme) need
    `VTA_ALLOW_PRIVATE_ENDPOINTS=1`; link-local and cloud-metadata targets are
    never accepted. Userinfo in the URL is refused without being echoed.
  - `vault/upsert` checks a newly sealed password entry's `loginConfig.loginUrl`
    the same way and refuses a bad one as `vault/upsert:sealedSecretInvalid`
    (`details.reason = "login_url_invalid"`), so it is caught when written rather
    than at first use. A metadata-only update is not re-checked.

  Behaviour changes: proxy-login and upsert refuse loopback and private-network
  login URLs unless `VTA_ALLOW_PRIVATE_ENDPOINTS` is set, refuse
  `http://0.0.0.0` and look-alike names, and no longer follow a DNS answer into
  non-public address space.

- **vta**: Build the vta binary without the webs feature ([#2688](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2688))

#2679's setup validation called operations::did_webs::check_path, which
  exists only with the webs feature, so the non-TEE Docker image
  (--no-default-features, webs not among its features) failed to build.
  Without webs, setup refuses vta_did kind create_webs outright, so the
  path check is gated with the module it calls.



## [0.80.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.79.0...vta-service-v0.80.0) — 2026-11-10


### Added

- **rooms**: The VTA writes a grant's purposes into the credential it issues (issue-authority 0.3, VTI-ACL-110) ([#2546](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2546))

The VTA serves rooms/owner/issue-authority/0.3 beside 0.2. The request's
  `purposes` are stated in the VAC's subject unchanged (DTG context v2), and a
  request stating none issues a credential stating none, which grants `any`
  (*Purpose of use* item 1).

  A credential is a grant the caller writes, so it may not grant purposes the
  caller's own entry does not (VTI-ACL-107): a purpose the caller does not hold,
  or none at all from a caller whose entry lists purposes, is refused rather
  than issued narrower or wider (item 2). This applies to 0.2 as well, which
  cannot state purposes: a caller whose entry lists purposes asks 0.3.

  - vta-sdk: TASK_ROOMS_OWNER_ISSUE_AUTHORITY_0_3 (Keyed) and
    VtaClient::room_owner_issue_authority_for.
  - vti-specs-rooms pins issue-authority 0.3; get/0.4's bundle takes the
    upstream description change (trust-tasks-tf #1077).

- **rooms**: Room hosts hold every read to the purposes its chain grants (VTI-ACL-110) ([#2545](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2545))

A room's authority credential may now state purposes (dtg-credentials 0.14,
  DTG context v2), and a host serving a read holds the request to them
  (`rooms/records/get/0.4`, *Purpose of use*).

  - vti-rooms: `purpose::ChainPurposes` and `PurposeDecision`; `VerifiedChain.purposes`
    (a new public field), `AuthorizedAction::purposes` and `admit_purpose`; get/0.4 is
    dispatched, with `blob_tasks::get_v4_purpose` and `read_purpose_refused`.
  - vti-rooms-dtg: `DtgChainVerifier` fills `purposes` from the verified chain, whose
    chain rule (a link may not widen its parent's purposes, VTI-ACL-107) dtg-credentials
    applies. A scope this build does not know grants nothing.
  - room-host and vtc-service serve `rooms/records/get/0.4`. A purpose the chain does not
    grant, or none where it lists several, is refused with `purposeNotGranted` after the
    chain verifies and before any record is read. get/0.2 and 0.3 cannot name a purpose and
    are decided as naming none (`permissionDenied` where the chain lists several).
  - The served read's purpose, or `unstated`, is recorded: `RoomOperationData.purpose`
    (vti-common, a new public field) at the VTC, the room operation log line at room-host
    (VTI-ACL-106).

- **rooms**: The key holder holds every opening to the caller's purposes (VTI-ACL-102) ([#2541](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2541))

* feat(rooms): the key holder holds every opening to the caller's purposes (VTI-ACL-102)

  Implements trustoverip/dtgwg-trust-tasks-tf#1076 at the VTA, as #2539 did for
  agent memory.

  Opening a room record discloses it, so it is purpose-bound (VTI-ACL-102). New
  versions rooms/keys/open/0.3, read/0.3 and file-key/0.3 carry the purpose the
  caller will use what it opens for (`purposeOfUse` on file-key, where `purpose`
  already means seal or open). The purpose is judged against the caller's stored
  ACL entry before anything is decrypted or the host is asked; one not granted is
  `purposeNotGranted`, disclosing nothing (VTI-ACL-103, -104). The earlier
  versions, still served, name none: served under `any` or a single listed
  purpose, refused as `taskFailed` under an entry listing more. Only a key to
  open a file is held to a purpose; a sealing key discloses nothing. Every
  opening's audit row records its purpose, served or refused (VTI-ACL-106).

  read/0.3 passes a named purpose to the host as rooms/records/get/0.4's, and
  asks get/0.3 of a host that answers unsupportedType.

  Not yet: room authority credentials stating purposes (VTI-ACL-110). A VAC has
  no such member until trustoverip/dtgwg-cred-spec#84 defines one, and
  dtg-credentials 0.13 refuses a VAC that carries it, so a chain grants `any`
  and the caller's entry is what narrows. issue-authority/0.3 is not pinned, and
  no host serves get/0.4 yet.

  The purpose helpers move from the memory handlers to trust_tasks::helpers.
  The signing test state now seeds the super admin's ACL entry, as a running VTA
  always has one.

- **acl**: Purpose of use on ACL entries and memory reads (VTI-ACL-100 – 110) ([#2539](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2539))


### Fixed

- **vta-service**: App-state refuses a context id that is not a context path ([#2526](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2526))

Application state is stored as `app:{context}:{namespace}:{key}` (and the
  `appv:`/`appc:`/`appt:` siblings). Its prefixes are unambiguous only
  because neither a context id nor a namespace contains `:`. The namespace
  was checked; the context id was not, and access does not imply a
  well-formed id: an unrestricted admin may name any context, including
  `acme:x`, whose rows then sit under `acme`'s prefix, where `acme`'s
  listings read them and `acme`'s purge erases them.

  Every app-state operation now checks the context id against the context
  path grammar (`validate_context_path`) before touching the store: get,
  get_many, put, put_many, delete, list, reap and purge. Memory already did
  this for its own calls ([#2115](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2115)); this moves the rule to the store so every
  caller inherits it.

  The tombstone sweeper skips, with a warning, any rows written under such
  an id before this change, rather than stopping the sweep of the rest.



## [0.79.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.78.0...vta-service-v0.79.0) — 2026-11-09


### Added

- **vta-service**: Memory reads are audited per item, and the trail names items by commitment, never by key ([#2116](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2116)) ([#2522](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2522))

#2116 asked which agent saw which memory. Answering it showed a problem
  with what the trail already held: the chained sink commits a DID-shaped
  resource but keeps any other resource in the clear inside the hashed
  event, on the rule that only a DID is personal data. A memory key is not
  a DID and is personal (it names what was remembered, often a person), so
  every memory.put and memory.delete wrote one where no erasure can reach
  it without breaking verification (VTI-AUD-005).

  - `AuditSink::commit` (provided, default `None`) and
    `vti_common::audit::commit_reference`: a domain-separated HMAC under the
    active audit key, `hmac-sha256:<key id>:<hex>`. The chained sink
    implements it. A sink with no key returns `None`, and the caller then
    records no reference: an unkeyed digest of a short name is a dictionary
    lookup away from the name.
  - Memory audit records now name each item by its commitment over
    (contextId, key):
    - put / delete: the commitment as the resource;
    - get: `items=N refs=…`, one per item returned (never a deferred or
      missing key);
    - list: `items=N keySet=…`, one commitment to the returned key set.
  - `pnm memory history --context … [--actor] [--from] [--to] [--limit]`:
    who read or changed a context's memory and when, newest first, from
    `audit/list` (one query per memory action, since the action filter is
    exact).
  - `MockVta` writes the chained trail production writes, not the flat
    keyless one. Three persona tests that read raw audit rows as flat
    entries now read both forms, as the VTA's own reader does.

  Records written before this change keep their keys until the retention
  sweep. That is recorded in the specification's divergence register
  (trustoverip/dtgwg-vti-spec#113).

- **pnm**: Memory commands use vta/memory 0.2; the 0.1 client methods are deprecated ([#2521](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2521))

The registry marked vta/memory/{put,list,delete}/0.1 superseded when 0.2
  was published ([#2115](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2115)) and will withdraw them. `pnm memory` moves to 0.2:

  - `plant` is an unconditional 0.2 put and prints the version it took.
  - `recall <key>` uses `vta/memory/get/0.1`. A bare `recall` pages through
    `vta/memory/list/0.2` instead of loading the whole context in one
    response. The `--json` output keeps 0.1's `{ items: [{ key, value }] }`
    shape, so scripts keep working.
  - `delete` / `forget` is a 0.2 delete. 0.2 answers a key holding nothing
    with `existed: false`, but pnm still fails on it, as it did on 0.1's
    `notFound`, so a mistyped key is never reported as forgotten.
  - `wipe` deletes each item conditional on the version it listed, so an
    item another writer changed after the operator confirmed stops the wipe
    with a `versionConflict` instead of being deleted with the rest.

- **vta-service**: Versioned agent memory — vta/memory/{put,delete,list}/0.2 and get/0.1 ([#2115](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2115)) ([#2520](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2520))

Serves the memory versions specified in trustoverip/dtgwg-trust-tasks-tf#1067.
  0.1 keeps working against the same store.

  The store. Memory 0.2 has application state's semantics with one
  namespace: a per-context counter that is both the `expectedVersion` token
  and the `sinceVersion` watermark, conflicts that carry the winner's view,
  tombstones reaped behind a watermark, and a version index that makes the
  change feed paginatable. `operations::memory` therefore stores items as
  application-state records, under a fixed namespace in the MEMORY
  keyspace, instead of keeping a second copy of that machinery. The
  keyspace stays memory's own, so backup, purge-on-context-delete and the
  memory capabilities are unchanged.
  - `app_state::put_measured` with `ValueMeasure`: memory measures the
    UTF-8 text of a value (as `put/0.2` says), not its JSON encoding, so a
    note full of quotes or newlines does not hit the 64 KiB cap early.
  - 0.1 rows (`mem:<ctx>:<key>`) move into the versioned layout at boot
    (`memory::migrate_legacy`). The migration is idempotent and never
    drops data: an over-cap value (0.1 had no cap) moves uncapped, and a row
    it cannot place stays where it is. Context-delete purges both layouts.
  - Memory tombstones are reaped on app-state's retention window.
  - A memory call naming a context id that is not a valid context path is
    refused, keeping the layout's prefixes unambiguous.

  The tasks.
  - put/0.2: `expectedVersion`; `versionConflict` carries `currentVersion`
    and `currentValue`, but the value is withheld from a caller holding
    `memoryWrite` without `memoryRead` (a conflict is a read).
  - delete/0.2: tombstone; optional positive `expectedVersion`; deleting
    nothing succeeds with `existed: false`.
  - list/0.2: a snapshot (prefix, cursor/limit, values by default) or the
    change feed with tombstones; `highWatermark`, `watermarkTooOld`,
    `cursorInvalid`, `filterConflict`.
  - get/0.1: up to 256 named items, answered in `items` / `missing` /
    `deferred`.
  - An access refusal is the declared `contextForbidden` on 0.2 and `get`.
    0.1 still answers `permissionDenied`.
  - 0.1 on the new store: put is an unconditional put, delete leaves a
    tombstone and still answers `notFound` when nothing was live, and list
    drains every page.

- **contexts**: Context-create capability so an agent gateway can provision sub-contexts ([#2302](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2302))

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

- **vta-service**: A webvh update that cannot reach its host keeps the typed NoMatchingProtocol refusal ([#2279](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2279)) ([#2514](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2514))

Publishing a webvh update to its hosting server wrapped every failure in
  `UpdateDidWebvhError::Publish(String)`, which maps to `AppError::Internal`.
  When the outbound seam shared no transport with the host, the typed
  `AppError::NoMatchingProtocol` was rendered to text: an online edit
  answered a retryable internal error instead of the refusal, so the SDK's
  `VtaError::NoMatchingProtocol` never reached the CLI, and the offline
  `vta webvh update-did` path detected the case by matching the rendered
  "no transport in common" text.

  `UpdateDidWebvhError` gains a `NoMatchingProtocol { step, refusal }`
  variant (additive; the enum is `#[non_exhaustive]`), built by
  `publish_failed` at every call that reaches the host: the reconcile
  re-publish, the publish of the new entry, agent-name operations, and the
  agent-name list and availability lookups. It maps to
  `AppError::NoMatchingProtocol` (502) at the boundary. Every other host
  failure is still `Publish` with the same text as before.

  The offline CLI now matches on the variant. `NO_TRANSPORT_MARKER` and the
  test pinning its wording are gone. The before/after-commit distinction
  from #2275 is unchanged.

- Hash canonical JSON, so digests don't depend on serde_json's map order ([#2500](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2500))

Idempotency hashes, list cursors' filter digests, the election ticket
  digest, the git namespace role digest, the admin-events change digest and
  the collection fingerprint all hashed `serde_json::to_vec` output. That is
  sorted only while serde_json's `preserve_order` feature is off, and any
  dependency can turn it on for the whole build (cargo unifies features).
  With it on, the same request with its members in another order hashed
  differently: a retry was refused as a different request, and a page cursor
  failed against the filters it was minted for.

  Each now hashes RFC 8785 canonical JSON (serde_json_canonicalizer, already a
  workspace dependency). For these inputs — ASCII keys, compact, integer
  numbers — the canonical bytes equal today's sorted output, so stored
  idempotency records and open cursors stay valid across the upgrade.

  The room file vectors test compares JSON values rather than text, since key
  order is not part of the vectors.

- **store**: Flush fjall memtables in the background so writes don't stay in memory ([#2492](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2492))

* fix(store): flush fjall memtables in the background so writes don't stay in memory

  fjall 3.1 (3.1.12 and 3.1.13) only flushes a keyspace once that one
  keyspace holds 64 MiB of unflushed writes. Its database-wide
  max_write_buffer_size is stored but never read, and max_journaling_size
  is only checked while a flush runs. The VTA spreads its writes over ~37
  keyspaces, so it never flushes: every write it has ever made, including
  every overwritten version of a record, stays in memory and is replayed
  from the journal at startup. On staging this OOM-killed the keyring
  runner VTA vta-78 461 times (84 MB journal, under 1 MB of live data).
  STORAGE_FJALL_WRITE_BUFFER and STORAGE_FJALL_MAX_JOURNAL had no effect.



## [0.78.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.77.0...vta-service-v0.78.0) — 2026-11-05


### Added

- **collection**: Collection by default is a stored setting of each trust context, with an off-only operator suspension (VTI-NTF-094 – 098) ([#2467](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2467))


## [0.77.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.76.0...vta-service-v0.77.0) — 2026-11-05


### Added

- **elections**: Check a vote after close against the head the community kept (VTI-VOT-053) ([#2460](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2460))

The VTA kept each receipt and could check it against a head and an
  inclusion proof, but nothing ever handed it either after close. Now:

  - VTA: vta/pcs/voter/receipts/list/0.1 returns the receipts kept for an
    election, whole, and the ballot box recorded at registration.
    vta/pcs/voter/read/0.7 also signs vtc/elections/tombstones/show/0.1, so a
    member can read the heads a community keeps once the election's board is
    deleted (VTI-BRD-009). voter/receipt answers notIncluded for a head too
    small to hold the cast before it looks at a path (consumer item 7.2), as
    the ballot box gives no inclusion proof for one.
  - vta-sdk: pcs_voter_receipts_list(_json); pcs_voter_read_json sends 0.7 only
    for a tombstone read, so list and show keep working against an older VTA.
  - pnm elections verify <id>: reads the head the community kept at close
    (show, or the tombstone on electionUnknown), lists the receipts, fetches
    each cast's voting/board/inclusion from the ballot box over its own
    connection, unsigned, and has the VTA check it. A cast the head omits is
    printed in red and the command fails.
  - Member portal: "Check my vote in my wallet" on a closed or tallied
    election, for a wallet that offers checkVote. The wallet answers in its
    own window; the page is told nothing.
  - Docs: pcs-engine.md step 7, elections.md.

  Pins vta/pcs/voter/read 0.7 and vta/pcs/voter/receipts/list 0.1 from the
  Trust Task PR's registry build (read 0.2/0.3/0.6 take its new deprecation
  notes); lock reset to trusttasks.org.

- **rooms**: The VTA watches rooms for its clients (rooms/keys/watch, rooms/keys/changed), act/0.12, and memberProfile's tie-break and rewrite near the head ([#2461](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2461))

* feat(rooms)!: the VTA watches rooms for its clients (rooms/keys/watch, rooms/keys/changed), act/0.12, and memberProfile's tie-break and rewrite near the head

  rooms/keys/watch/0.1, rooms/keys/changed/0.1 and rooms/keys/act/0.12
  (trust-tasks-tf #1040), pinned in vti-specs-rooms (act 0.8-0.11 are now
  marked superseded upstream, so their uses carry allow(deprecated)).

  The VTA serves rooms/keys/watch/0.1: up to 64 rooms at one host, one
  outcome per room. A delegate is refused permissionDenied, a member the
  VTA holds no authentication key for that the caller may act as is
  refused memberNotPrincipal (details.member), a room named twice is
  malformedRequest. Each room is its own rooms/watch/0.1 at the host,
  completed as act/0.12 completes one (presentation narrowed to read,
  granted to and signed by the member), with an address of the VTA's
  own: a did:peer:2 minted for that one watch from fresh keys, whose
  only service is DIDCommMessaging at the VTA's mediator. A re-arm of an
  unfired watch keeps its address; every other arming takes a new one.
  Per room: notAMember, actionNotHeld, limitReached (the VTA's own bound:
  64 per member, 64 per caller, 256 in all; a VTA with no mediator holds
  none), hostUnreachable, or hostRefused with the host's code unaltered.

  The record (operations::room_key_watch, keyspace room_key_watches,
  encrypted at rest, excluded from backup) is Recipient item 6's list and
  nothing else: caller, member, room, host, address and its keys, lapse.
  messaging::watch_addresses holds one mediator connection per address
  and runs the sweep. A rooms/changed at an address is passed on only
  when DIDComm authcrypt proved the watch's host as sender, it names the
  watch's room, and the watch has not lapsed; the watch is forgotten
  before the pass-on is sent. rooms/keys/changed carries roomId, member,
  host and latestVersion only, signed by the VTA, through the push path
  task-consent/granted uses, without a doorbell (Producer item 5) and
  with a deadline of one attempt window, so an accepted push is never
  re-sent (Producer item 4). A watch is also forgotten when cancelled,
  at its lapse (never later than the host's expiresAt, 30 days at most),
  when its caller loses standing to act as the member, and when the
  member's credentials for the room are gone. rooms/changed addressed to
  the VTA's own DID matches no watch and is dropped.

  rooms/keys/act/0.12 is served beside 0.8-0.11; its table adds
  rooms/watch/0.1 (read). A watch whose address is the caller's DID, the
  VTA's or the member's is refused malformedRequest (Producer item 6;
  Recipient item 6).



### Fixed

- **room-host**: Sign every answer as the host, and run a room watch end to end through a real mediator ([#2463](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2463))

* fix(room-host): sign every answer as the host, and run a room watch end to end through a real mediator

  A member's VTA believes only an answer signed by the host it addressed
  (`ReplyTrust::SignedByRecipient`; SPEC §7.3 item 7, VTI-KEY-106), but
  `room-host` answered unsigned over HTTP, DIDComm and TSP alike. So every
  success it returned to a VTA was refused as "bytes, not evidence": a VTA
  could not arm `rooms/watch` at a standalone host at all (`hostUnreachable`),
  nor run any other room task whose answer it acts on. `room_key_watch_tests`
  and `room_profile_tests` never saw it because their fixtures sign the host's
  answers themselves.

  `HostState` now takes an answer signer, and `dispatch` signs every answer it
  gives — refusals included, and the DIDComm binding's `identityMismatch` — once
  the host has one. `didcomm::serve` sets it from the host's identity (its
  Ed25519 key under its own DID). An HTTP-only host with no identity answers
  unsigned, as before.

  Found by `tests/e2e/tests/room_key_watch.rs`, new here: `rooms/keys/watch/0.1`
  and `rooms/keys/changed/0.1` through a real `TestMediator` — a VTA on its
  production inbound loop and address supervisor, a room host serving over the
  mediator and HTTPS, and a wallet with its own TSP session. It proves that the
  mediator takes a session for a VTA-minted `did:peer:2` watch address nobody
  registered, routes the host's `rooms/changed` to it (also when sent before
  the address's connection opened: held, then delivered when it connects), and
  carries exactly one `rooms/keys/changed` on to the wallet, with nothing for a
  second write that was not re-armed.

  What it also shows, recorded in data-rooms.md rather than changed: a watch
  address gets only the mediator's `global_acl_default`, and the shipped
  `DENY_ALL,LOCAL,SEND_MESSAGES,RECEIVE_MESSAGES` lets it connect but not
  receive (an empty allowlist, no RECEIVE_FORWARDED, no self-change bit), so the
  host's signal is refused there; and the VTA reaches a host only over HTTPS,
  because the `rooms/watch` it sends is the member's and DIDComm/TSP would
  authenticate the VTA instead.

  `MockVta` gains `start_with_transports_using` (configure the embedded
  mediator), `configure_messaging`, `start_watch_addresses` and
  `mediator_inbox_count`; `test_support::seed_room_membership` seeds a member's
  room credentials.



## [0.76.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.75.0...vta-service-v0.76.0) — 2026-11-05


### Added

- **rooms**: Members' names in a room (memberProfile), and rooms/watch with its rooms/changed signal on both hosts ([#2457](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2457))

A member's name in a room (trust-tasks-tf #1035, rooms/_shared/0.3
  member-profile): a record of kind `memberProfile` whose `title` is the
  name. `vti_rooms::member_profile` holds the writer's and reader's rules
  (MemberName: one line, no controls, at most 64 code points after NFC;
  empty or white space withdraws; MemberProfileRecord /
  MemberProfileCleartext shapes; `Names`, which takes per author the most
  recently stored version and refuses a rewrite by anyone but the original
  author). `record_members::used` names `memberProfile` for a body of that
  kind, so the writer's rule asks for `kind` and `memberProfile` listed;
  the SDK's copy (`RECORD_KIND_VALUES`, `MEMBER_PROFILE_KIND`) is pinned
  equal by the existing test. No host, seal or act change: a key holder
  seals the body unchanged, as the schema says. `pnm rooms name set|clear`
  writes the record (seal/0.3 + act/0.11 on sealed tiers, put/0.5 on open),
  over the member's existing name record when it holds one; `pnm rooms
  list|get|read` show a name record as a name, never a note, and an
  author's name beside their DID.

  rooms/watch/0.1 and rooms/changed/0.1 (trust-tasks-tf #1036), pinned in
  vti-specs-rooms. `vti_rooms::watch` is the host-neutral half both hosts
  call: authorized as a listing (`read`), with the task's chainTooDeep and
  subjectBindingMissing; one watch per room and address in its own
  keyspace (host state, never backed up, never consulted to authorize);
  lease 7 days by default, 30 at most, never past the presentation's
  first credential lapsing (`VerifiedChain::valid_until`, new);
  addressUnreachable when the address offers no transport the host
  speaks; limitReached past 1024 per room or 16 per member. After any
  successful room task the room's watches past their watermark are
  removed under one lock and signalled once, after a 2-6 s randomised
  delay, with the room and its latest version only; a watch whose
  presentation the held revocation list withdraws never fires. room-host
  signals over its mediator session (TSP before DIDComm, by service type);
  the VTC over `PeerTasks::send_one_way`, signed as the community. Neither
  sends REST or retries.



## [0.75.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.74.0...vta-service-v0.75.0) — 2026-11-04


### Added

- **rooms**: The VTA serves rooms/keys/browse/0.4 and the rooms/keys/read/0.2 batch; the SDK and pnm write kinds, replies and reactions under the room's recordMembers ([#2452](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2452))

The last stage of trust-tasks-tf #1027.

  The VTA serves rooms/keys/browse/0.4 (list/0.6 rows passed through as served, list/0.5 on
  unsupportedType) and rooms/keys/read/0.2: one record or up to 32, get/0.3 with the host's
  createdAt, createdBy and bodyStoredAt (get/0.2 on unsupportedType), each key answered on
  its own with the code and details it would have been refused with alone, notAttempted past
  512 KiB of answers or 15 s, whole-request refusals as one trust-task-error, and repairs once
  per batch under the per-member lock. read/0.1 is answered by the same reader.

  vta-sdk gains room_browse, room_read, room_read_batch, room_seal_as_principal_v0_3,
  room_act_v0_11 and the writer gate room_check_record_members (typed
  VtaError::RecordMembersNotPermitted, profile cached per room epoch). pnm rooms put takes
  --kind, --reply-to and --react/--to, sets writtenAt where the profile permits it, and prints
  the `pnm rooms profile set --record-members` fix on a refusal; pnm rooms read reads a batch
  through the VTA; get/list/put default to get/0.3, list/0.6 and put/0.5 with fallback.

- **rooms**: Hosts serve put/0.5, list/0.6 and get/0.3 and record createdAt, createdBy, bodyStoredAt ([#2451](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2451))

Stage 2 of trustoverip/dtgwg-trust-tasks-tf#1027, the room host side, on room-host and
  the VTC's community room host.

  - Serve rooms/records/put/0.5 beside 0.3 and 0.4. An open room's cleartext may carry
    kind, inReplyTo, writtenAt and editedAt, and its file width, height and preview; each
    is held to its schema (vti_rooms::record_members::check) and stored as received
    (Host item 14).
  - Record the host's createdAt and createdBy (first version only, never moved; createdBy
    on open and attributed only) and bodyStoredAt (every put, never a curation) on every
    put version (Host items 16-17). Rows stored earlier read with all three absent.
  - Serve rooms/records/list/0.6 (RecordMetadataV3: kind on open only, absent on a
    tombstone) and rooms/records/get/0.3 beside list/0.5 and get/0.2. None of the new
    get/0.3 members is committed; the leaf is unchanged.
  - Host item 15 (a MAY): on an open room, refuse with permissionDenied a new version of
    a message or reaction by anyone but its original author. On by default; off with
    room-host --allow-rewrites-by-others or the VTC's [rooms] refuse_rewrites_by_others.
  - vtc-client asks get/0.3 and list/0.6 and falls back on unsupportedType; a mirror
    keeps its primary's record times.

- **rooms**: Record kinds, replies and image previews at the VTA — serve rooms/keys/seal/0.3 and act/0.11, carry recordMembers ([#2449](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2449))

The first stage of trust-tasks-tf #1027: a record says what it is to a
  reader (kind), what it answers (inReplyTo), when it was written and edited
  (writtenAt, editedAt), and a file can carry an image's width, height and
  preview. A room's profile lists which of these its writers may use
  (RoomProfile.recordMembers).

  Pinned in vti-specs-rooms beside the versions already pinned:
  rooms/keys/seal/0.3, rooms/keys/act/0.11, rooms/records/put/0.5,
  rooms/records/list/0.6, rooms/records/get/0.3, rooms/keys/browse/0.4 and
  rooms/keys/read/0.2. Every bundle referencing rooms/_shared was re-vendored:
  #1027 changed SealedRecordBody, RoomProfile and FileManifest in place.



### Fixed

- **rooms**: A member removed from a room can be admitted again ([#2441](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2441))

* fix(rooms): a member removed from a room can be admitted again

  Group state with a removal recorded is a prior membership, not a join
  (rooms/keys/welcome/0.1, rooms/keys/open/0.2; trust-tasks-tf #1031).
  `join` refused every Welcome once group state existed, and a removal
  keeps the group state, so a re-admitted member's VTA refused the new
  Welcome and nothing sealed after the removal ever opened for it.

  `join` now accepts a Welcome when a removal is recorded: the ended group,
  its join epoch and its removal epoch move into a `room-prior` list, the new
  group becomes current, its join epoch is kept in `room-joined`, and the
  removal row is cleared, in one conditional batch. `alreadyJoined` stays
  for current state with no removal.

  Opening goes by the record's epoch: at or above the current join epoch,
  the current group; within a prior membership's [join, removal), that
  membership's group and links; between a removal and the next join,
  `removed` with that removal's epoch; below the first join, `beyondChain`.
  This holds for open_record (and so keys/open, read, browse and act's
  opens), file-key, and the profile location and walk. A member removed and
  not yet re-admitted has no current epoch: sealing, file-key-to-seal and a
  profile write answer noGroup, and act answers notAMember.

  `forget` discards prior memberships and the join epoch; the epoch floor
  drops a prior membership wholly below it and the rest's rungs at or below
  it (rooms/epoch/prune/0.2). The welcome handler's spent-invitation check
  answers alreadyJoined only for a current membership.



## [0.74.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.73.0...vta-service-v0.74.0) — 2026-11-04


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

- **discovery**: Answer trust-task-discovery 0.4 and advertise the expiry horizon ([#2437](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2437))

The VTA, the VTC and the witness answer trust-task-discovery/0.4
  (trust-tasks-tf #1030, trust-tasks-rs 0.37.2). Its acceptance window carries
  the thirty-day expiry horizon up to which a stated expiresAt is honoured
  (VTI-OPS-028), so a sender can state an expiry within it instead of issuing a
  new attempt every max_age (VTI-TRN-047).

  AcceptanceWindow gains expiry_horizon. VTI_ACCEPTANCE_WINDOW sets it to
  EXPIRY_HORIZON, and freshness_policy applies it, so the advertised horizon is
  the applied one by construction. Each node's test reads the horizon back out
  of its own answer and checks it against the spine's policy.

  The superseded 0.3 is still answered, with the same list and a window without
  the horizon, for the clients that still ask it (the SDK, the console and the
  git-ns bridge probe).



### Fixed

- **vta**: Provision from a context-scoped DID template ([#2443](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2443))

provision-integration checked the template in the context but rendered it
  with template_context: None, which searches global and built-in only, so a
  context template passed the checks and then was not found. Also correct
  the 'not registered' hints: pnm did-templates create takes --file, not a
  name.



## [0.73.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.72.0...vta-service-v0.73.0) — 2026-11-04


### Added

- **trust-task-push**: Pushed documents state their delivery deadline as expiresAt (VTI-TRN-048) ([#2428](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2428))

A pushed document stated no expiry, so a recipient accepted it for ten
  minutes after its issuedAt. A push runs for hours or days (thirty for a
  removal notice), so a copy a mediator held while the recipient was offline
  was refused as stale when collected, and the engine had to keep issuing new
  documents under VTI-TRN-046 for the delivery to land. Since #2423 a VTI
  consumer accepts a document until its stated expiresAt, up to thirty days
  (VTI-OPS-024, VTI-OPS-028), so stating the deadline keeps the document
  acceptable for as long as it is pursued.

  vti-common trust_task_push:
  - `state_delivery_expiry` stamps an unsigned document's expiresAt at its
    push's deadline, counted from issuedAt in whole seconds, keeping an earlier
    expiry the task already states, and refusing a signed document. New
    attempts already carry it unchanged.
  - The engine places a document by its acceptance end (VTI-TRN-044): the
    stated expiry, bounded by the horizon, or issuedAt + the maximum age
    without one. It no longer issues new attempts at ten minutes for a
    document that is still acceptable, and counts a copy collected inside its
    stated expiry as delivered.

  Stated at every push whose window outlasts the ten-minute maximum age: the
  VTC's removal, authority-reduced, authority-reduction-pending, step-up passkey
  and break-glass notices, its notifications, and its consent requests (the
  action's expiry, capped at a week); the VTA's credential-exchange steps.
  The VTA's step-up and consent pushes run five to ten minutes, inside the
  maximum age, and are unchanged.

- **idempotency**: Keep a keyed operation's record until the latest acceptance end under its key (VTI-OPS-066) ([#2426](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2426))

A keyed Trust Task's idempotency record lived 24 hours (the NonDestructive
  class TTL). The attempts at one operation are separate documents, and since
  #2423 a document stating an expiresAt is acceptable for up to thirty days
  (VTI-OPS-028), so an attempt arriving after the 24 hours would perform the
  operation again. VTI-OPS-066 requires the record to last until the latest
  acceptance end, plus the skew, of any document carrying the key that the node
  has accepted.

- **trust-tasks**: Honour a stated expiresAt up to 30 days, and keep the replay record to the acceptance end (VTI-OPS-024, VTI-OPS-028, VTI-OPS-029) ([#2423](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2423))

trust-tasks-rs 0.37 (trustoverip/dtgwg-trust-tasks-tf #1021), with
  affinidi-tdk 0.37, affinidi-messaging-sdk 0.45 (affinidi-tdk-rs #983) and
  mediator 0.50 (affinidi-messaging-mediator #55), which move with it.

  Acceptance. A document that states an expiresAt is accepted until then, up to
  thirty days after its issuedAt, whatever the ten-minute maximum age
  (VTI-OPS-024, VTI-OPS-028). An expiry beyond the horizon is clamped, not
  refused. A document without one keeps the ten-minute window. The horizon is
  `vti_common::trust_task::acceptance::EXPIRY_HORIZON`, applied by
  `AcceptanceWindow::freshness_policy`, so every VTI consumer takes it.

  Retention. Every record of an accepted document was capped at
  issuedAt + max_age + skew, relying on the freshness check to refuse anything
  older. Under 0.37 that check accepts a document with a later expiresAt, so
  the record would be dropped while its document was still acceptable and a
  replay would execute twice. One rule now decides retention for every consumer,
  `vti_common::trust_task::acceptance::retain_until`: the acceptance end plus the
  skew (VTI-OPS-029), bounded by the horizon. It is used by the shared receive
  pipeline (VTA and VTC accepted-id records), the VTC's spent step-up approver
  statements, vti-witness and room-host.

  Behaviour change for producers: a document stating a long expiresAt is no
  longer refused as stale after ten minutes. Step-up approver statements are
  included, as VTI-OPS-028 requires of any document that states an expiry.

  Not here: idempotency records still live 24 hours although a keyed document
  can now be acceptable for 30 days (VTI-OPS-066, next step); room-host's replay
  record is still in memory and lost on restart (VTI-OPS-029).

- **vta**: Collection for the principal's identifiers — claims, the collector, collection by default off (VTI-NTF-080 – 093) ([#2421](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2421))

* feat(vti-specs): pin vta/collection/{claim,release,list} 0.1

  From trustoverip/dtgwg-trust-tasks-tf#1023 and #1024: a client's
  collection claim on a persona DID, its release, and the listing of who
  collects for each of a context's identifiers (VTI-NTF-080 – VTI-NTF-093).



### Fixed

- **vta-service**: A re-admitted room member acts on the room's later grant instead of being locked out ([#2424](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2424))

A member removed from a room and offered it again holds the room's first
  AuthorityCredential and MembershipCredential beside the re-issued ones:
  accepting stores the new credentials and nothing retires the old. The
  presentation oracle refused any persona holding two of a kind from one
  room, so from the accept on every action in that room failed with
  "which one to attenuate from is not a question this can answer safely",
  at every VTA version, with no way out short of archiving the older
  credential by hand.

  The oracle now uses, of each kind separately, the credential with the
  latest validFrom among those in force (one not yet valid never displaces
  one that is). That is the room's own rule rather than a guess: a removal
  withdraws the member with a subject entry covering every credential
  issued before its revokedAt (rooms/revocations/put, Matching), so after
  re-admission the earlier credential is the withdrawn one. Only two
  equally recent credentials are still refused, and the refusal now names
  their vault ids so the holder can archive the one it does not mean.

  Reported from Keyring (berkmancenter/keyring-wallet
  docs/upstream/2026-11-rooms-findings.md, finding 1).

- **contexts**: Purge every context-scoped record on delete ([#2419](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2419))

vta/contexts/delete removed a context's keys, DIDs, ACL scope, DID
  templates, app state and memory ([#2415](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2415)), but every other store that holds
  data for a context kept its rows. Most are keyed by the context id, or by a
  digest of it, so a context later created under the same id inherited them.

  Seen with OpenVTC: a context deleted and recreated under the same id failed
  vta/pcs/root-request with memberMismatch. The vetter engine record
  (pcs_engine vetter:<sha256(ctx, community)>) had survived, still pinned to
  the old member DID and to a derivation path under the old context's base.

  delete_context now purges, for every context in the subtree:

  - pcs_engine: vetter, applicant, voter and trustee records whose contextId
    is the context, with the wrapped state beside each (secret:<key>, and a
    voter's secret:voter-casts:<digest>). The keys are digests, so the purge
    scans each record prefix and matches the record's own contextId.
  - persona: every context-scoped prefix (pb, pc, pcr, pca, pcl, pd, plp, plb),
    driven from PREFIX_SCOPES so a new context-scoped prefix is purged without
    anyone remembering to; and the agent-scoped face-value edges that name one
    of the context's local profiles.
  - vault: credentials in the context's custody (with their index rows) and
    vault entries, hard-deleted whatever their lifecycle state.
  - notifications: held records with their dedup and bound rows (the sweep's
    removal, factored out and shared).
  - consent: grants decided in, and pending requests scoped to, the context;
    consent_approvers: its approver bindings.
  - external_accounts / external_secrets: each live account deleted the way
    external/accounts/delete deletes one (secret gone, id retired).
  - contexts: the daily quota counters (quota:<ctx>:...).
  - imported_secrets / internal_keys: the material of each key record the
    purge removes, as revoke_key does for an imported key.

  Each store purges itself next to the code that writes it, and the counts go
  in the deletion's log line. As in #2415 none of this is in the not-empty
  gate: the gate must agree with preview-delete, whose wire shape has no
  member for these, so surfacing them needs a spec revision.

  Kept on purpose: the audit log; issued credentials (revoked through the DID
  cascade, never deleted); operator policy; room groups and invitations (keyed
  by persona DID / credential id, unreachable from a recreated context); and
  external accounts' retired: tombstones, which hold no data and stop a
  recreated context reusing an account id a provider-side trust policy may
  still name.

  The census is now a claim the code is held to:

  - vta_keyspaces::context_delete_effect classifies every keyspace for a
    context deletion (Purged / Retained / Lapses / Unrelated), and
    context_delete_labels_match_the_cascade ties the Purged set to the
    cascade's own list.
  - did_delete_effect labelled most keyspaces Cascade (and five Blocks) though
    the DID deletion reaches only keys, webvh, acl, sessions, issued
    credentials and contexts. Those labels are now Orphaned, with the intended
    effect beside each, and did_delete_labels_match_the_cascade holds
    Cascade / Blocks / Revoke to DID_DELETE_REACHES.



## [0.72.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.71.0...vta-service-v0.72.0) — 2026-11-03


### Added

- **vta-service**: The accepted-document-id record in the store, shared with the VTC (VTI-OPS-026, VTI-OPS-027) ([#2417](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2417))

The VTA kept its record of accepted document ids (SPEC §7.2 item 11) in a
  process-local InMemoryReplayGuard, so a document accepted before a restart
  executed again when replayed after it, still inside its acceptance window
  (VTI-OPS-026).

  The VTC's store-backed record moves into vti-trust-task-server as
  StoreAcceptedIds (with its sweep and tests) and the VTA adopts it over a new
  `accepted_ids` keyspace: encrypted, excluded from backup, Unrelated to DID
  deletion, swept on the storage thread's timer. Rows keep the `accepted:<id>`
  shape, so the VTC needs no migration. admit_carried_document now returns the
  claim it took, and the deposit handler settles it.

  Also fixes a document refused after its claim (schema, spec policy, proof,
  idempotency) keeping its id spent as in-flight: the corrected resend under
  the same id was answered 202 and never ran. The post-claim work is now
  dispatch_claimed, and the caller settles the claim on every outcome.

  Retention is unchanged (issuedAt + max_age + skew); it moves to expiresAt when
  the nodes adopt trust-tasks-rs 0.37.



### Fixed

- **contexts**: Context deletion purges the context's app-state and agent memory ([#2415](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2415))

vta/contexts/delete removed a context's keys, DIDs, ACL entries and DID
  templates, but left its application state (app:/appv:/appc:/appt:<ctx>:…)
  and agent memory (mem:<ctx>:…) in place. Both are keyed by context id
  alone, so a context later created under the same id inherited them.

  Seen with OpenVTC: a profile wiped locally (config, keychain) and its VTA
  context deleted, then re-provisioned into a fresh context under the same
  id, synced the deleted profile's personas and communities straight back
  from vta/app-state — personas whose keys were gone, so every one failed to
  load with "not within the caller's scope".

  - operations::app_state::purge_context removes every record family for a
    context (records live and tombstoned, version index, write counters, reap
    watermarks), so a recreated context starts with an empty store and a
    change feed from zero.
  - operations::memory::purge_context removes the context's memory entries.
  - delete_context calls both for every context in the deleted subtree, and
    logs the counts.
  - Not added to the not-empty gate: the gate has to agree with
    preview-delete, whose wire shape has no member for either, and a refusal
    the preview cannot explain is the failure that function already warns
    about. Surfacing them in the preview needs a spec revision.



## [0.71.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.70.0...vta-service-v0.71.0) — 2026-11-03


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

- **notifications**: Deposit to the VTA, a community's received notifications and relay decision, and four fixes (VTI-NTF-005, 034, 041, 047, 054 – 056, 070 – 074) ([#2405](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2405))

* feat(vti-specs): pin vta/notifications/deposit 0.1 and vtc/notifications/{list,show,relay} 0.1

  From trustoverip/dtgwg-trust-tasks-tf#1017: the client's hand-over of a
  notification received for a persona DID (vti-specs-vta), and a
  community's administrators' view and relay decision (vti-specs-vtc).
  notifications/notify and relay 0.1 changed in prose only; their pinned
  digests are unchanged.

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

- **voting**: Credential rolls proven at the ticket claim, and elections shown only to whom they concern (VTI-VOT-015 – 018, VTI-VOT-025 – 029) ([#2395](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2395))

* build(specs): pin the credential-roll and election-privacy task versions

  voting/_shared/0.4 and every task carrying it (dtgwg-trust-tasks-tf #1008,
  #1010, #1011): voting/election/register/0.4, show/0.4;
  vtc/elections/create/0.5, show/0.6, list/0.5, tickets/issue/0.3;
  vta/pcs/voter/register/0.5, voter/read/0.6, vote/0.4, vote-encrypted/0.5,
  trustee/{deal,justify,keys}/0.5, enrol/0.4, read/0.4. Older versions stay
  pinned.



### Fixed

- **idempotency**: Never re-run a keyed Trust Task whose earlier attempt died ([#2409](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2409))

VTI-OPS-061 requires a node to perform a keyed operation at most once per
  key. The dispatcher claims the key, the handler commits its effect, then
  `record_outcome` marks the key done. Those are separate writes. A process
  that died between the effect and the record left an in-flight claim, and
  after the 10-minute grace `IdempotencyStore::claim` reclaimed it and ran the
  handler again. The new restart test shows the result: a retry of
  `keys/create` minted a second key ([#2402](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2402)).

  A stale in-flight claim is now `ClaimOutcome::Abandoned { claimed_at }` and
  is never reclaimed while its record lives. The VTA answers it with
  `taskFailed` ("outcome unknown", `details.claimedAt`). The caller checks
  whether the effect exists and uses a new key if it is still wanted. Inside
  the grace a retry still gets `unavailable`. An expired record is claimed
  afresh, as before.

  A store error while claiming now answers `unavailable` rather than
  dispatching unguarded. A keyed request run without its claim is one a
  later retry can run again.

  BREAKING CHANGE (vti-common): `ClaimOutcome` gains `Abandoned` and is now
  `#[non_exhaustive]`; `claim` no longer reclaims a stale in-flight record.

- **vta**: Room profile padding converges instead of oscillating ([#2408](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2408))

sign_padded aimed each retry at the last signed length. A base58
  Ed25519 proof is 88 characters about four times in five, so after a
  short proof it bet on the unlikely length again and could run out of
  attempts, which made a_curators_profile_is_accepted_and_padded_to_a_block
  fail about 1 run in 60.

  Aim at the longest unpadded length seen instead, and when the aim has
  not moved, add a whole block and keep it: Ed25519 is deterministic, so
  re-signing a body already tried returns the same short proof.
  300 consecutive runs pass.



## [0.70.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.69.1...vta-service-v0.70.0) — 2026-11-02


### Added

- **voting**: TextReleaseThreshold may be as low as 1, disclosed below 10 (VTI-VOT-065) ([#2379](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2379))

* build(specs): pin voting/election register+show 0.3, vta/pcs voter/vote/trustee next versions, vtc/elections create 0.4 + show 0.3

  The voting/_shared/0.3 manifest lets textReleaseThreshold be as low as 1
  (VTI-VOT-065); every task carrying the manifest moves a version. The old
  versions stay pinned; their bundles take the registry's deprecation note.

- **vtc**: Archive, unarchive and remove a community-owned data room ([#2380](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2380))

A community could create, describe and staff a room it owns, but never close
  or remove one. This adds the owner's lifecycle beside the host's computed one,
  stored on the owner's record: active -> archived (readOnly | noAccess) ->
  removalScheduled -> purging -> removed
  (vtc/rooms/community/{archive,unarchive,remove}/0.1,
  vtc/rooms/community/removal/cancel/0.1).

  - readOnly freezes the host record (vti_rooms::Room::frozen_at): the host
    refuses every task but a read, except the owner's own Admin acts. Open
    offers are withdrawn.
  - noAccess, and every removal, resets the room: one `room` withdrawal through
    rooms/owner/revoke, the only withdrawal a private room's host applies.
    Admitted members become `suspended`. The community's own credentials are
    re-issued after the second the reset falls in, because a credential whose
    validFrom is before revokedAt is withdrawn. The reset is recorded as a
    pending change before it is asked for, and rooms::community_lifecycle (the
    one retry owner) finishes it; a reset the host accepted is never repeated.
  - Unarchiving restores suspended members with fresh credentials (same actions
    and expiry), delivered as an offers/list renewal.
  - Removal only from archived, with a grace period (default 30 days,
    `[rooms.community] removal_grace_days`) or at once. The purge deletes host
    rows, every blob (including moved copies), usage, the storage assignment,
    group bindings and the served DID log; it asks the VTA to delete the DID (a
    SHOULD, reported and never holding the purge); and it keeps a tombstone.
  - get/list 0.4 carry `status`, members/list 0.2 and memberships/list 0.2 the
    `suspended` state, and members/add 0.2 refuses `wrongState`. The 0.3 and 0.1
    reads stay served: purged rooms are hidden from them, and a suspended
    admission reads as admitted. members/add 0.1 is no longer served.
  - The VTA serves rooms/keys/act 0.10, which adds memberships/list 0.2.
    vta-sdk and pnm move to it.
  - cnm rooms archive|unarchive|remove|cancel-removal, list --state; the admin
    console's state chips, filter, Lifecycle card and dialogs (remove requires
    typing the room's label); the member portal's room-state wording.



## [0.69.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.69.0...vta-service-v0.69.1) — 2026-11-01


### Added

- **vta-sdk**: Voter tasks in JSON forms that carry signed documents byte for byte ([#2371](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2371))

The typed pcs_voter_* / pcs_vote* methods round-trip through generated
  structs holding timestamps as chrono DateTimes: a manifest published with
  `.000Z` reaches the VTA as `Z`, another manifest with another digest, so
  the ticket is refused (VTI-VOT-001 depends on both sides digesting the same
  manifest). Signed reads and casts coming back are re-serialised the same way.

  Adds pcs_voter_{read,register,accept,receipt}_json and pcs_vote{,_encrypted}_json,
  schema-checked like the typed forms, and notes the hazard on the typed ones.
  pnm drops its private raw dispatch and uses them. A loopback test in
  vta-service pins both: the JSON form sends the manifest as given, the typed
  form rewrites it.



## [0.69.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.68.0...vta-service-v0.69.0) — 2026-10-30


### Added

- **vta**: Serve vta/webvh/dids/update/1.1 — list or remove an existing log's did:scid alias ([#2354](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2354))

* feat(vta)!: serve vta/webvh/dids/update/1.1 — list or remove an existing log's did:scid alias

  Every did:webvh log is also `did:scid:vh:1:<scid>`; the two forms are one
  subject only while the did:webvh document lists
  `did:scid:vh:1:<scid>?src=<source>` in `alsoKnownAs` (VTI-KEY-164).
  create/1.2 lists it at creation. update/1.1 (trustoverip/dtgwg-trust-tasks-tf#992)
  adds `scidAlsoKnownAs` so an operator can list or remove it on a log that
  already exists, without building the DID URL or sending a whole document.

  VTA (one handler serves 1.0 and 1.1; 1.1 extends 1.0):
  - `<source>` derived by `vta_sdk::did_scid::scid_forms` (`:` -> `/`,
    percent-encoding kept), applied to `document` or the current document.
    `true` appends unless listed and replaces a stale `src` in place; `false`
    removes every did:scid entry for the SCID.
  - `scidAliasRequired` when the VTA presents the identity as its did:scid
    (VTI-KEY-166): the `presented` flag create/1.2 records on the did:scid
    identity (`webvh_store::ScidIdentity`), or `vta_did` being this log's
    did:scid. Also refuses a supplied `document` that drops the alias, under
    1.0 too (as a validation error).
  - `noChange` when the resulting document and parameters equal the latest
    entry's: nothing published, no rotation.
  - Otherwise a document change: publishes and rotates the update key, so the
    task stays Destructive. The response reports `scidAlsoKnownAs` and
    `scidDidUrl`; 1.0 and rotate-keys responses are unchanged.
  - The did:scid identity record follows the published document, so the
    did:scid DID addresses the log exactly while the alias is listed.

- **rooms**: Files in open rooms — serve rooms/records/put/0.4 and rooms/keys/act/0.9 ([#2348](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2348))

An open room could hold notes and nothing else: a file's manifest only
  travelled inside a sealed body, and its key could only be derived from a
  storage key an open room does not have. rooms/records/put/0.4
  (trust-tasks-tf #987) puts the manifest in cleartext.file, with the random
  key its blob is sealed under in fileKey; rooms/keys/act/0.9 ([#990](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/990)) adds put
  0.4 to the closed table a member's VTA completes.

  Hosts (room-host, vtc-service, through vti-rooms):
  - Serve rooms/records/put/0.4 beside 0.3. The cleartext, file included, is
    stored and served as received (Host item 13).
  - On an open room, refuse as malformedRequest a record whose blobs is not
    exactly [cleartext.file.blobRef], or whose file has no fileKey — before
    blobNotFound and before anything changes (Host item 12). 0.3 is unchanged.



## [0.68.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.67.0...vta-service-v0.68.0) — 2026-10-30


### Added

- **auth**: Answer step-ups with auth/step-up/approve-response/0.7, and stop serving 0.4 and 0.6 ([#2346](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2346))

Every step-up answer moves to approve-response 0.7
  (trustoverip/dtgwg-trust-tasks-tf#983). A user-verified WebAuthn assertion
  by the approver's own registered passkey is evidence on its own, so the admin
  console answers unsigned. A delegated key's proof never counts as the
  approver's. A didSigned or approverSigned answer, and every denial, still
  needs the approver's own proof.

- **specs**: Generate the Trust Task wire types VTI pins, with trust-tasks-build ([#2340](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2340))

* feat(specs): generate the Trust Task wire types VTI pins, with trust-tasks-build

  trust-tasks-rs 0.36 deprecates every prebuilt trust_tasks_rs::specs module.
  Five new crates generate the versions VTI uses instead:

  - vti-specs-rooms, vti-specs-vta, vti-specs-vtc, vti-specs-core: each
    build.rs runs trust-tasks-build (.index(true)) over its own
    trust-tasks.lock and vendored bundles. Each version is pinned in exactly
    one crate, so a type is the same type across the workspace. rooms stands
    alone so vti-rooms-wasm compiles nothing else.
  - vti-specs: re-exports every family at its trust_tasks_rs::specs path and
    merges the four Type URI indexes (type_index::lookup) into a drop-in
    schema_index, plus is_pinned. Framework specs fall through to
    trust_tasks_rs::schema_index.
  - vta-sdk re-exports it as vta_sdk::specs.

  664 versions are pinned: every version module the workspace names, plus the
  Type URIs it sends or serves as strings (registry/*, did-management/*,
  push/provision, ...).

  spec_pin_census in vta-service and vtc-service fails on a dispatched,
  served, sent or TASK_* Type URI no crate pins: an unpinned URI answers None
  from the index, and the gates that read None as nothing to check fail open.

  Nothing moves to the new crates yet; the import rewrite follows.

- **rooms**: Rooms/owner/group/remove 0.4 for attributed and private rooms ([#2337](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2337))

The VTA serves `rooms/owner/group/remove/0.4` (trust-tasks-tf #975), one
  version that removes a member from either sealed tier, and no longer serves
  0.1 or 0.3. trust-tasks-rs 0.36.2 marks both superseded by 0.4, and no client
  outside VTI sends them.

  - Attributed room: unchanged from 0.3. The member's credentials are withdrawn
    at the host first (the room's next revocation list, signed with
    `signingKeyId`), then the leaf is removed and the room advances. The
    response now carries `withdrawn: true`. A request naming no
    `signingKeyId` is refused `noSigningKey` (item 2).
  - Private room: the leaf is removed and the room advances. No revocation list
    is built, signed or sent, `signingKeyId`, `mirrors` and `until` are not
    needed, and the response is `{roomId, member, withdrawn: false, epoch}`
    (items 4 and 10). `privateRoom` is no longer declared.
  - Pending-removal settlement (item 8) is unchanged. A private room's removal
    now settles an earlier one with its own `earlierRemovalRefused`, where 0.1
    answered `hostRefused`. A pending removal with no list is settled by its
    epoch alone (item 8.3).



### Changed

- **specs**: Take every Trust Task wire type from the generated vti-specs crates ([#2343](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2343))

Every `trust_tasks_rs::specs::<family>` path becomes `vti_specs::<family>`
  (`vti_specs_rooms::rooms` in vti-rooms, which stays wasm-light), and every
  `trust_tasks_rs::schema_index::*` call becomes `vti_specs::schema_index::*`,
  which answers for exactly the versions the vti-specs-* locks pin. The
  framework's own specs are re-exported from vti_specs unchanged.

  No crate turns a trust-tasks-rs spec family on any more: the workspace
  compiles none of the deprecated prebuilt modules, only `validate`.

  The generated types are the same generator's output at the same module paths,
  but they are distinct Rust types from the prebuilt ones: a downstream crate
  that passes a `trust_tasks_rs::specs` value into a vta-sdk API must move its
  import to `vta_sdk::specs` (a find-and-replace).

  CLAUDE.md's rule now points at the generated crates and says how to pin a
  version; the SPEC FAMILIES notes in Cargo.toml are replaced.

- **rooms**: Serve and send only the current rooms/* and vtc/rooms/* versions ([#2335](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2335))

The VTA serves rooms/keys/act 0.8 and rooms/keys/browse 0.3 only; the room
  hosts (room-host, vtc-service) serve rooms/records/put 0.3, records/list 0.5,
  info 0.3 and epoch/chain 0.2 only; the VTC serves vtc/rooms/offers/list 0.4
  only. The VTA's own requests to a host (browse, catch-up, anchor, the room's
  profile, group add/remove) send only those versions, with no fall-back for a
  host that predates them.

  pnm-browser-plugin sends only current versions since its cut-over
  (#384-#387); openvtc, vti-rooms-wasm and vta-mobile-core send no superseded
  room version.

  Kept, with a one-line #[allow(deprecated)] reason each:
  - rooms/owner/group/remove/0.1: 0.3 refuses a private room and points it at
    0.1; no successor yet (spec gap).
  - rooms/keys/act/0.8's own closed table (Recipient item 1) still names
    superseded host-bound versions and vtc/rooms/offers/list 0.1-0.3; the VTA
    completes them rather than diverge from the specification.

  Removed public API: vta-sdk TASK_ROOMS_KEYS_ACT_0_1, TASK_ROOMS_KEYS_ACT_0_5,
  TASK_ROOMS_KEYS_BROWSE_0_1; vti-rooms ROOMS_RECORDS_PUT_TYPE,
  ROOMS_RECORDS_PUT_V2_TYPE, ROOMS_RECORDS_LIST_TYPE, ROOMS_EPOCH_CHAIN_TYPE,
  ROOMS_INFO_TYPE, blob_tasks::{info, put_v2_blobs, INFO_TYPE, PUT_V2_TYPE} and
  the Payload impls of PutRecordBody, ListRecordsBody and ChainBody; vtc-client's
  re-export of ROOMS_RECORDS_LIST_TYPE.

- **vta**: Serve and send only vta/contexts/delete/1.1 ([#2332](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2332))

* refactor(vta)!: serve and send only vta/contexts/delete/1.1

  vta/contexts/delete/1.0 is superseded by 1.1 (trust-tasks-tf #967). The
  VTA now dispatches only 1.1 and the SDK sends only 1.1:

  - `VtaClient::delete_context` sends 1.1 with `abandonHostCopies: false`,
    so a host copy that cannot be confirmed removed is refused
    (`vta/contexts/delete:hostCleanupFailed`) with nothing deleted, instead
    of being dropped silently as the 1.0 call did.
  - `delete_context_with_outcome`, `TASK_CONTEXTS_DELETE_1_0` and the
    hand-written 1.0 payload `DeleteContextBody` are removed; use
    `delete_context_settling_hosts`.
  - `pnm`/`cnm contexts delete` no longer falls back to 1.0.
  - retry_safety, the conformance sweep, the error-code census baseline,
    the deprecation-table fixture, the vta-mcp guard test and the docs follow.

  The offline break-glass `vta contexts delete` keeps the report-after
  host-copy policy, which is no longer a wire contract.



### Fixed

- **step-up**: One approve-request version, 0.5, across the VTA, the VTC and the mobile approver ([#2327](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2327))

`auth/step-up/approve-request` was minted at three versions: the VTA at 0.2
  (a hand-built JSON payload), vtc-service at 0.4 (inline in a refusal) and the
  did-hosting RP at 0.5. An approver therefore had to read all three, and
  vta-mobile-core read only 0.1 and 0.2 — so it could answer the VTA but not
  the RP or the VTC.

  - vta-service mints 0.5, built through the generated
    `approve_request::v0_5::Payload` and its schema check (as vtc-service
    already does) rather than a hand-written `json!`; the type URI comes from
    `<Payload as trust_tasks_rs::Payload>::TYPE_URI`. On the wire:
    `acceptableEvidence` -> a required `accepts`, `ttl` -> `ttlSeconds`;
    `sessionId` is still sent, since this is a session step-up.
  - vtc-service's inline request moves 0.4 -> 0.5 (`ttl` -> `ttlSeconds`).
    `bound_step_up::ApproveRequest` is now the 0.5 payload, hence `!`.
  - vta-mobile-core's `parse_step_up_request` accepts 0.5 only, matched
    exactly, and reads `accepts`. `approverSigned` is surfaced as
    `approver-signed` rather than dropped. The UniFFI record keeps its shape: a
    request that names no session (0.5 makes `sessionId` optional) surfaces an
    empty `session_id`, the convention `stepup`'s response draft already reads.
  - The VTC console reads `accepts` only (the 0.3 `acceptableEvidence`
    fallback is gone) and shows `ttlSeconds`.

  The browser wallet cuts over with this: pnm-browser-plugin matches the
  agent's request at 0.2 today and moves to the single 0.5 pin it already
  holds for the RP.



## [0.67.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.66.0...vta-service-v0.67.0) — 2026-10-28


### Added

- **vta**: Speak AclEntry 0.2 — acl/*/0.2 and acl/list/0.3 ([#2324](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2324))

The VTA moves its ACL surface to AclEntry 0.2 (`acl/_shared/0.2`), where every
  authority axis is explicit, and stops serving acl/{grant,show,update,
  change-role,revoke}/0.1 and acl/list/0.1. `operations::acl_v0_2` maps each
  0.2 value onto the stored (role, contexts) model and refuses the ones the
  store cannot hold (`act: all` on a non-admin, `act: none` on admin →
  invalidActScope) rather than approximating them. change-role carries the act
  scope across unchanged; update never narrows act (revoke {kind: act} does);
  list/0.3 pages with signed, filter-bound cursors and honours role,
  subjectPrefix and capability. RETIRED_TASK_TYPES moves approval rules naming
  the 0.1 URIs to their successors at boot.

- **policy**: A requireConsent decision states its quorum and requester exclusion (policy/_shared 0.4) ([#2322](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2322))

trust-tasks-rs 0.36 publishes policy/_shared/0.4 and policy/evaluate/0.4,
  which make requireConsent.minApprovals and excludeRequester REQUIRED with no
  default (SPEC §6.6 rule 5: a shared component supplies no governance
  default). Under 0.3 a decision omitting either meant a quorum of one, or a
  requester allowed to approve itself, with nothing on the wire to show it.

  vta-policy's mirror of the schema moves to 0.4: RequireConsent no longer
  defaults either member, so a policy whose decision omits one no longer
  deserialises and the PDP fails closed (deny), as for any other malformed
  decision. The declarative approvals generator (vta-sdk::approvals) and the
  VTC already emit both members; hand-written operator policies that omit
  them must add them.

  policy/evaluate is still not served (its PolicyInput.site remains required
  in 0.4), so there is no wire version to move.

- **vta**: Finish deleting a context whose DID host is gone (vta/contexts/delete/1.1) ([#2320](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2320))

* chore(deps)!: trust-tasks-rs 0.36, affinidi-tdk 0.36, affinidi-messaging-sdk 0.44, mediator 0.48

  One trust-tasks-rs in the graph again, at 0.36.1 — the first release
  carrying vta/contexts/delete/1.1 (trust-tasks-tf #967). TDK moved in
  lockstep (affinidi-tdk-rs #978: affinidi-tdk 0.36, affinidi-messaging-sdk
  0.44) and so did the mediator (affinidi-messaging-mediator #46, released as
  0.48.0: test-mediator, mediator-admin, mediator-tui).

  trust-tasks-rs 0.36 emits trust-task-error/0.6, which adds the
  unsupportedExtension and indeterminate standard codes (framework 0.7,
  SPEC §8.3). Both services' framework_error_type_uri() move to 0.6 so an
  unrouted refusal speaks the same version as a routed one — the drift
  unrouted_and_routed_errors_agree_on_the_type_uri exists to catch — and the
  fixtures standing in for this workspace's own refusals follow, keeping
  one error version in vtc-service's binding census. Fixtures for foreign
  peers (a DID host) keep 0.5: a consumer still accepts it (SPEC §5.2).
  vta-sdk and the admin console recognise any trust-task-error/ version.

  0.36 also marks every prebuilt spec module deprecated in favour of
  trust-tasks-build. The workspace already allows `deprecated`;
  vta-external, vti-vetting-pcs and vta-persona did not inherit the
  workspace lints, and now do.

- **auth**: Serve only the current passkey invite, approver invite, passkey revoke and login versions ([#2321](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2321))

The VTC now serves:

  - auth/passkey/enroll/invite/0.3 (was 0.2) and
    auth/step-up/approver/invite/0.2 (was 0.1): the invite lifetime is
    `ttlSeconds`, not `ttl`. Nothing else in either payload moved.
  - auth/passkey/revoke/{start,finish}/0.2 for an administrator's own
    session (login) passkeys too, which were still on 0.1. One Type URI
    now serves both purposes: start resolves the credential among the
    subject's session and step-up credentials, and finish routes the
    handle back to whichever started it. For a session credential, per
    0.2: lastCredential is refused at start before a challenge is issued
    (and re-checked at finish), the handle is bound to its producer
    (another producer's handle is revocationNotFound), the assertion must
    carry the UV flag, and the response carries `subject` and
    `purpose: "session"`. An administrator naming another administrator's
    session passkey as `subject` is notAuthorized: a login passkey is
    revoked only by its owner on this door.

  The VTA's REST passkey-login routes declare only
  auth/passkey/login/{start,finish}/0.2; the 0.1 constants are removed
  from vta-sdk (TASK_AUTH_PASSKEY_LOGIN_{START,FINISH}_0_1). The routes
  never read `purpose`, the only member 0.1 spelt differently
  (`step-up` vs `stepUp`), so no wire behaviour changes there. The VTC
  already served login 0.2.

  The admin console sends ttlSeconds and the 0.2 revoke URIs; openapi.json
  and wire.ts are regenerated for the revoke/finish response.

- **voting**: Register and show elections at voting/election 0.2, and serve vtc/elections create 0.3, list 0.3, show 0.2 ([#2317](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2317))

* feat(voting)!: register and show elections at voting/election 0.2, and serve vtc/elections create 0.3, list 0.3, show 0.2

  trust-tasks-rs 0.35 deprecates every superseded Trust Task version and
  withdraws each about 90 days later. Every party to an election is in this
  workspace, so all of them move to the current versions together, and the old
  ones are refused `unsupportedVersion`. Every current version is already in
  trust-tasks-rs 0.35.3.

  | Task | Was | Now | What changed on the wire |
  |---|---|---|---|
  | voting/election/register | 0.1 | 0.2 | the manifest (voting/_shared/0.2) names its instants `registrationOpensAt`, `votingOpensAt`, `votingClosesAt` |
  | voting/election/show | 0.1 | 0.2 | the same manifest in the answer |
  | vtc/elections/create | 0.1 | 0.3 | the 0.2 manifest; a parked binding election's next step expects `vtc/admin/actions/show/0.3` |
  | vtc/elections/list | 0.1 | 0.3 | `next` is `nextCursor` (0.2); items' `votingOpens`/`votingCloses` are `votingOpensAt`/`votingClosesAt` (0.3) |
  | vtc/elections/show | 0.1 | 0.2 | the 0.2 manifest |
  | vta/pcs/voter/register | 0.1 | 0.2 | the 0.2 manifest |
  | vta/pcs/voter/read | 0.1 | 0.2 | signs `vtc/elections/list/0.3` or `show/0.2` |
  | vta/pcs/vote | 0.1 | 0.2 | the 0.2 manifest |
  | vta/pcs/vote-encrypted | 0.2 | 0.3 | the 0.2 manifest |
  | vta/pcs/trustee/enrol | 0.1 | 0.2 | the 0.2 manifest |
  | vta/pcs/trustee/{deal,keys,justify} | 0.2 | 0.3 | the 0.2 manifest |
  | vta/pcs/trustee/read | 0.1 | 0.2 | an `election` read signs `voting/election/show/0.2` |

  - vti-voting reads the 0.2 manifest throughout (rules, tally, audit, the
    encrypted levels, the voter's checks).
  - vti-voting-service (the ballot box) dispatches by version: register and show
    at 0.2, every other voting/* task at 0.1, its current version. A known task
    at another version is refused `unsupportedVersion` naming the one served
    (was `unsupportedType`).
  - The VTC sends register 0.2 and serves the elections tasks above. The VTA's
    voter and trustee tasks (`vta/pcs/*`) carry the manifest too, so they move
    in the same change: a 0.2 manifest does not parse in the 0.1 task. `cnm`,
    `pnm`, vta-sdk, vta-mobile-core, vtc-client and the admin console move with
    them.
  - Action summaries: a template for `vtc/elections/create/0.3` (pointers
    `/manifest/votingOpensAt` and `/manifest/votingClosesAt`), pinned in the
    build and in the console. The 0.1 template stays so a binding election
    parked under it still renders in the history.

  **Elections registered before this build are not carried over.** A manifest's
  digest — which every ticket, cast and certification is bound to — is over its
  member names, so a 0.1 manifest cannot be re-read as 0.2 without becoming a
  different election. Rather than fail as a manifest "missing
  registrationOpensAt", every reader refuses it by name with
  `vti_voting::rules::require_current_manifest`:

  - the ballot box will not start while its journal holds such an election
    (restore fails, as for any journal entry that no longer parses), with
    "election <id> was registered under voting/election/register/0.1 … this
    build reads only the 0.2 manifest and cannot carry it over. Finish or cancel
    it on the previous release, or remove it";
  - the VTC's `vtc/elections/show` answers that election with the same message
    and its audit and decryption steps fail it the same way.
    `vtc/elections/list` still lists it.

  Finish or cancel open elections before upgrading.

- **vta**: Serve only the current vta/* and messaging/ping versions ([#2316](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2316))

The VTA and its clients move off superseded `vta/*` versions, and the VTA
  stops serving the old ones:

  - vta/did-templates/{list,create,get,update} 2.0/3.0 -> 3.1: the record's
    `createdAt`/`updatedAt` are RFC 3339 instants (`vta/_shared/0.7`). A record
    stored with integer seconds still reads.
  - vta/app-state/{put,put-many} 1.0 -> 1.1 (`created` -> `wasCreated`),
    vta/app-state/list 1.0 -> 1.1 (`limit`/`nextCursor`).
  - vta/attestation/mnemonic-export 1.0 -> 1.1, mnemonic-status 0.1 -> 0.2
    (`windowRemainingSecs` -> `windowRemainingSeconds`).
  - vta/credentials/list 0.1 -> 0.2 (`limit`/`nextCursor`).
  - vta/passkey-vms/enroll-submit 0.1 -> 0.2 (`clientDataJSON`; the REST twin
    still reads `clientDataJson`).
  - vta/services/{list,get,enable,disable,drain/list} 1.0 -> 1.1,
    {update,rollback} 1.0/1.1 -> 1.2, report 0.1 -> 0.2 (`drainTtlSeconds`,
    `handshakeTimeoutSeconds`, `drainEndsAt`, `firstSeenAt`/`lastSeenAt`).
  - vta/backup/{initiate-export,initiate-import,finalize-import} 1.0 -> 1.1,
    vta/contexts/update-did 1.0 -> 1.1, vta/webvh/dids/create 1.0/1.1 -> 1.2,
    vta/webvh/agent-name/list 1.0 -> 1.1, vta/witness/list 0.1 -> 0.2.
  - messaging/ping 0.1 -> 0.2 (`serverTime` -> `respondedAt`).

- **auth**: Serve only the current auth, audit/list, policy, task-consent and discovery versions ([#2313](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2313))

The VTA, the VTC and every client in the workspace move off superseded Trust
  Task versions of these families, and the services stop serving the old ones:

  - auth/authenticate 0.1/0.2 -> 0.3 (proxied-login members; a `principal` that
    is not the signer is refused `delegationNotRecognized`), auth/refresh 0.1 ->
    0.2, auth/revoke-session -> 0.2, auth/signing-key/enroll 0.1 -> 0.2.
  - auth/step-up/approve-response 0.1/0.2/0.3 -> 0.6 on the VTA (one typed
    handler; vta-mobile-core builds 0.6, a bound approval may carry no
    `sessionId`).
  - auth/oob/{request,redeem,claim} 0.1 -> 0.2, grant 0.1/0.2 -> 0.3, respond
    0.1 -> 0.3 (`claimClosesAt`, `decisionClosesAt`, `sessionEndsAt` as RFC 3339
    instants rather than epoch seconds), on the VTC and the member portal.
  - audit/list 0.1 -> 0.2 and policy/list 0.2 -> 0.3 (`limit`/`nextCursor`),
    policy/upsert 0.1/0.2 -> 0.3 (`created` -> `wasCreated`), on both services
    and their clients.
  - task-consent/decision 0.1 -> 0.2, trust-task-discovery 0.1 -> 0.3.

  An approval rule names its task by exact versioned Type URI, so a stored rule
  naming a version the VTA no longer serves would never match again and the task
  it gated would run ungated. `vta_policy::approvals::RETIRED_TASK_TYPES` maps
  each retired version to its successor; boot moves stored rules onto it, and the
  policy write path refuses a new rule naming a retired type.

  Deliberately not moved, because a peer outside this workspace pins them:

  - auth/step-up/approve-request stays at 0.2 on the VTA: the fielded approvers
    (vta-mobile-agent-ios, which routes by a hard-coded 0.1/0.2 type list, and the
    browser plugin) accept only 0.1 and 0.2.
  - the VTC still serves auth/step-up/approve-response/0.4 beside 0.6, for the
    console's unsigned session-passkey answer, which 0.5 onward forbids.

- **vta**: Serve only the current keys/list, consent/list, persona and did-management versions ([#2318](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2318))

The VTA and its clients move off these superseded versions, and the VTA stops
  serving the old ones:

  - keys/list 0.1 -> 0.2: paging moves from `offset`/`total` to `cursor` +
    `limit` -> `nextCursor`. The VTA pages by key id under a cursor bound to the
    filters it was minted for, and refuses one it did not issue. The did-secrets
    bundle export, `fetch_context_secrets` and pnm's mediator console follow the
    cursor; `pnm`/`cnm keys list` take `--cursor` in place of `--offset` and print
    the next one.
  - consent/list 1.0 -> 1.1 (`since` -> `syncToken`, `cursor` ->
    `nextSyncToken`; the VTA offers neither yet, so only the version moves).
  - persona/correlation/analyze 1.0 (retired) and 1.1 -> 1.2 (a finding's `why`
    -> `reason`), persona/profile/timeline 1.0 -> 1.1 (an event's `at` ->
    `occurredAt`; an event stored as `at` still reads). The retired
    persona/facet/{put,list,delete}/1.0 aliases are no longer routed: use
    persona/world/*.
  - The VTA's outbound did-management vocabulary: did/list 0.1 -> 0.2, which the
    hosting service already serves (`cursor`/`nextCursor` in place of
    `offset`/`total`; the reconcile reads until no cursor is offered),
    server/register and registry/admin-register 0.1 -> 0.2, and the retired
    did/{publish,enable,disable} and domain/disable replaced by did/set-state and
    domain/set-state.

- **external**: Serve and send only the current external/* versions ([#2311](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2311))

trust-tasks-rs 0.35 deprecates every superseded Trust Task version and withdraws each about 90 days later. Every current `external/*` version is already in 0.35, so the VTA serves it now and stops serving the old one, and every client in the workspace sends it.

  Served now (the old versions are refused `unsupportedVersion`/`unsupportedType`):

  - `external/accounts/{list,get,create,update,bindings/grant,bindings/revoke,probe,keys/rotate,suspend,resume,archive,restore}` 0.2 (from 0.1). `secret/set`, `setup` and `delete` stay at 0.1, their current version.
  - `external/credentials/issue` 0.3 only (0.1 and 0.2 are no longer served).

  On the wire:

  - An account's `lastProbe` (`AccountProbeReport`, `external/_shared/0.2`) names when the probe ran `probedAt`, not `at`. A report stored by an earlier VTA is answered under the new name; nothing is rewritten.
  - Issuance is 0.3's: a `scope` for every brokered model but `s3-static-presign`, which takes a `presign` batch of at most 64 operations (a 65th is `malformedRequest`); a batch whose sealed answer would not fit is `responseTooLarge` and costs none of the binding's rate. 0.1's single, unbound presigned request is gone with it.

  Clients move with it:

  - `vta-sdk`: `TASK_EXTERNAL_ACCOUNTS_*_0_1` become `_0_2`; `TASK_EXTERNAL_CREDENTIALS_ISSUE_0_1`/`_0_2` are removed. `VtaClient::external_credentials_issue` sends 0.3 (it took the 0.1 payload); `external_credentials_issue_v2`/`_v3` are removed, and `external_credentials_issue_presign` no longer falls back to 0.2.
  - `vta-external`: `batch::PresignBatch`/`PresignRequest` are 0.3's types and `MAX_OPERATIONS` is 64; `MAX_OPERATIONS_0_3` is removed.
  - `pnm external issue` drops `--object-key` (0.3's `scope` takes none; an `s3-static-presign` account is asked with `--presign`).
  - The VTC (`auth: vta-account` storage) asks its VTA only at 0.3: the account check is a one-`get` batch on the canary, reads and deletes are batches of one, and a write the VTC makes itself is presigned as a `put` bound to its length and SHA-256 (`PresignedBlobs::put` hashes the staged file whenever its presigner `presigns_ops`). It no longer falls back to 0.2 for a VTA without 0.3.

- **rooms**: Serve and send only the current rooms tasks, keeping what pnm-browser-plugin sends ([#2315](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2315))

The rest of the `rooms` family, and `vtc/rooms/offers/list`, move off their superseded versions (part of the migration off the versions trust-tasks-rs 0.35 deprecates, trust-tasks-tf #921). Every sender in this workspace goes at the current version with no fallback. The versions `pnm-browser-plugin` still sends stay served (below).

  ## Old → current

  | Task | Was served | Now served | What changed on the wire |
  |---|---|---|---|
  | `rooms/keys/act` (VTA) | 0.1–0.6 | **0.8**, and 0.1 and 0.5 (kept) | 0.8's request and response schemas are 0.6's. Its closed table adds, from 0.7, `vtc/rooms/offers/list/0.4`, `rooms/records/put/0.3`, `rooms/records/list/0.3`–`0.5`, `rooms/info/0.2`–`0.3` and `rooms/epoch/chain/0.2`, and from 0.8 `rooms/records/prune/0.1`/`0.2` and `rooms/records/retention/set/0.1` as `admin`, with a presentation. 0.1 and 0.5 keep their own tables and refuse those `typeNotActable`. |
  | `rooms/keys/browse` (VTA) | 0.1, 0.2 | **0.3**, and 0.1 (kept) | `lastPrune` passed through from `rooms/records/list/0.5`, its instant named `prunedAt`. |
  | `rooms/owner/register` (VTA) | 0.1, 0.2 | **0.2** | Unchanged. The 0.1 refusal of a failed list delivery is gone. |
  | `rooms/info` (hosts) | 0.1, 0.2 | **0.3**, and 0.1 (kept) | `lastPrune.at` → `prunedAt` (`rooms/_shared/0.2`). |
  | `rooms/records/list` (hosts) | 0.1–0.3 | **0.5**, and 0.1 (kept) | `cursor` → `nextCursor` (0.4); `lastPrune.at` → `prunedAt` (0.5). |
  | `rooms/records/prune` (hosts) | 0.1 | **0.2** | `prune.at` → `prunedAt`. |
  | `vtc/rooms/offers/list` (VTC) | 0.1–0.3 | **0.4**, and 0.2 (kept) | `renewals[].renews` → `renewsAt`. |

  Hosts are `vtc-service` and `room-host` (through `vti-rooms`); the act and browse key holder is `vta-service`.

  Senders moved:
  - **vta-sdk:** `room_act` and `room_act_community` send `rooms/keys/act/0.8` only and return its types; `room_owner_register` sends 0.2 only. `is_offer_type` / `is_community_type` include `vtc/rooms/offers/list/0.4`. `TASK_ROOMS_KEYS_ACT_0_{2,3,4,6}`, `TASK_ROOMS_KEYS_BROWSE_0_2` and `TASK_ROOMS_OWNER_REGISTER_0_1` are removed; `TASK_ROOMS_KEYS_ACT_0_8` and `TASK_ROOMS_KEYS_BROWSE_0_3` are added.
  - **vtc-client:** `room_info` sends `rooms/info/0.3` (`room_info_v2` and `RoomInfoV2Response` are gone); `prune_records` sends `rooms/records/prune/0.2`; `list_records` sends `rooms/records/list/0.5`.
  - **pnm (vta-cli-common):** `rooms list`, `put` and the tier read go through act 0.8 at `records/list/0.5`, `records/put/0.3` and `info/0.3`; `rooms offers list|renew|accept` list at `vtc/rooms/offers/list/0.4` only.
  - **vti-rooms:** `RecordPrune::to_wire` writes `prunedAt`; `ROOMS_INFO_V3_TYPE`, `ROOMS_RECORDS_LIST_V5_TYPE`, `ROOMS_RECORDS_PRUNE_V2_TYPE` replace `ROOMS_INFO_V2_TYPE`, `ROOMS_RECORDS_LIST_V3_TYPE`, `ROOMS_RECORDS_PRUNE_TYPE`; `ROOMS_RECORDS_LIST_V2_TYPE`, `record_tasks::list_v3_response` and `blob_tasks::list_v2_response` are gone.

  `retry_safety`, `budget`, `ALL_URIS`, the policy gate's subject rule, both services' conformance tables and error-code censuses are updated. Docs are updated, except design-note version histories.

  ## Kept for a deployed peer

  `pnm-browser-plugin` (`@openvtc/pnm-core`, outside this workspace) sends these today, so they stay served until it moves:
  - `rooms/keys/act/0.1` and `rooms/keys/act/0.5`
  - act-wrapped `rooms/info/0.1`, `rooms/records/list/0.1`, `rooms/records/put/0.1` and `0.2`, `rooms/epoch/chain/0.1`
  - `rooms/keys/browse/0.1`
  - `vtc/rooms/offers/list/0.2`

  `rooms/owner/register/0.2`, which it also sends, is current.

  Also kept: `rooms/owner/group/remove/0.1`, the only task that removes a member of a `private` room from its group (the specification problem recorded in #2295).

  ## Breaking changes

  - **API:** the public `vta-sdk`, `vtc-client` and `vti-rooms` surfaces above change.
  - **Wire:** a client sending a dropped version gets `unsupportedType` / `unsupportedVersion`. The SDK and `pnm` no longer fall back: an agent or community that does not serve the current version is reported for upgrade.

  ## Not done here

  - `pnm rooms put` still refuses provenance on an `open` room. Act 0.8 now completes `rooms/records/put/0.3`, which `pnm` sends, but it does not yet write the provenance members into the cleartext.
  - `pnm-browser-plugin` needs a follow-up there to move to act 0.8, and the versions above can then go.

- **vta**: Serve only the current vault/* and device/* versions ([#2309](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2309))

The VTA, its SDK, CLI and MCP bridge move off the superseded vault and device
  Trust Task versions, and the VTA stops serving the old ones:

  - vault/list 0.1/0.2/0.3 -> 0.4: request `pageSize` -> `limit`, response
    `truncated`/`cursor` -> `nextCursor`. The VTA now pages for real (keyset on
    entry id, the cursor bound to the filters it was minted for) and answers a
    foreign cursor `vault/list:cursorInvalid`, since 0.4 requires a `nextCursor`
    whenever more entries match.
  - vault/get 0.1/0.2 -> 0.3, vault/upsert 0.1/0.2/0.3 -> 0.4 (`created` ->
    `wasCreated`), vault/release, proxy-login and sign-trust-task 0.1 -> 0.2.
  - vault/credentials/get 0.1 (retired) -> 0.2, which carries the body as stored
    in the member its format calls for: `credential` for a Data Integrity
    credential, `credentialBase64` for an SD-JWT or an mdoc (dtgwg-trust-tasks-tf
    #919). 0.1 could only answer with a JSON object, so every SD-JWT VC in the
    vault failed to fetch.
  - device/register, wipe, set-wake 0.1 -> 0.2, device/list 0.1/0.2 -> 0.3
    (`limit`/`nextCursor`, keyset paging), device/heartbeat 0.1/0.2 -> 0.3
    (`serverTime` -> `respondedAt`). The device handlers parse the generated
    payloads and emit camelCase enum values themselves.

  The `wire_v0_2` edge transform no longer retypes a request to a 0.1 URI and
  dispatches it through a 0.1 handler: the dispatch table registers the served
  version, and the transform only rewrites the vault enum values between the
  wire's camelCase and the storage types' kebab-case. The JWE-sealing handlers
  always seal camelCase cleartext, so the task-local wire version is gone. The
  vault and device rows leave `deprecation::SUPERSEDED_TASKS`.

  `vault/_shared/0.3`'s `VaultEntry` no longer declares the archival-lifecycle
  members `vault/_shared/0.1` carried (`status`, `archivedAt`, `deletedAt`,
  `graceUntil`) and is `additionalProperties: false`, so an archived or deleted
  entry now carries them in `ext["org.openvtc.vault-lifecycle"]` (SPEC §4.5.1);
  an active entry carries none, as before. Restoring them to the shared
  component is a registry change.



### Build & CI

- **deps**: Compile only the trust-tasks-rs spec families each crate uses ([#2326](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2326))

The workspace `trust-tasks-rs` entry enabled `all-specs`, so every crate that
  depends on it, and every consumer of a published VTI crate, compiled all 34
  generated spec families (~70 MB of Rust, 14 GB peak rustc RSS). The workspace
  entry now enables `validate` only, and each crate lists the families it names:
  a `trust_tasks_rs::specs::<family>` path, or a Type URI it sends, serves or
  looks up in `schema_index`.

  The workspace union is 29 families. The five dropped (chat, process-attestation,
  sync, vrc, webvh) appear nowhere in VTI: no path, no Type URI, no handler. A
  received document of one of those types was already refused as unsupported;
  it is now dispatched to that refusal without a schema check first.

  What shrinks: `vti-rooms-wasm` compiles `rooms` alone (trust-tasks-rs dev
  build 14.2 GB / 174 s -> 1.5 GB / 7 s). Everything that depends on vta-sdk
  still needs 23-29 families, so the workspace, service and mobile builds are
  roughly unchanged (mobile `check` 12.9 -> 11.1 GB); the swap safety nets stay.



### Chore

- **deps**: Trust-tasks-rs 0.36, affinidi-tdk 0.36, affinidi-messaging-sdk 0.44, mediator 0.48 ([#2319](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2319))

One trust-tasks-rs in the graph again, at 0.36.1 — the first release
  carrying vta/contexts/delete/1.1 (trust-tasks-tf #967). TDK moved in
  lockstep (affinidi-tdk-rs #978: affinidi-tdk 0.36, affinidi-messaging-sdk
  0.44) and so did the mediator (affinidi-messaging-mediator #46, released as
  0.48.0: test-mediator, mediator-admin, mediator-tui).

  trust-tasks-rs 0.36 emits trust-task-error/0.6, which adds the
  unsupportedExtension and indeterminate standard codes (framework 0.7,
  SPEC §8.3). Both services' framework_error_type_uri() move to 0.6 so an
  unrouted refusal speaks the same version as a routed one — the drift
  unrouted_and_routed_errors_agree_on_the_type_uri exists to catch — and the
  fixtures standing in for this workspace's own refusals follow, keeping
  one error version in vtc-service's binding census. Fixtures for foreign
  peers (a DID host) keep 0.5: a consumer still accepts it (SPEC §5.2).
  vta-sdk and the admin console recognise any trust-task-error/ version.

  0.36 also marks every prebuilt spec module deprecated in favour of
  trust-tasks-build. The workspace already allows `deprecated`;
  vta-external, vti-vetting-pcs and vta-persona did not inherit the
  workspace lints, and now do.

- **deps**: Affinidi-messaging-sdk 0.43, affinidi-tdk 0.35, mediator 0.47 (messaging/* 0.2) ([#2304](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2304))

affinidi-messaging-sdk 0.43 (affinidi-tdk-rs #977) speaks ping,
  account/{get,list,add,update}, audit/list and message/status at 0.2,
  falling back to 0.1 for a mediator before 0.47. affinidi-tdk 0.35 goes
  with it, and the mediator crates move to 0.47, the first release that
  serves 0.2 (affinidi-messaging-mediator #40, #42).

  From 0.42 the SDK generates its own messaging/* types at build time and
  takes and returns those (`affinidi_tdk::messaging::tasks`), not
  `trust_tasks_rs::specs::messaging`. Two call sites move:

  - vta-sdk's acl_setup builds the client's allow-all ACL as the SDK's
    account/update 0.2 `MediatorAcl`.
  - pnm-cli takes `AccountType` from mediator-admin's 0.2 re-export.

  The SDK's generator (trust-tasks-build, typify, schemars 0.8) joins the
  graph as a build dependency. Still one trust-tasks-rs and one SDK.



## [0.66.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.65.0...vta-service-v0.66.0) — 2026-10-27


### Added

- **rooms**: Room hosts serve only the current create, records/get, epoch/prune and blobs versions ([#2297](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2297))

Room hosts (vtc-service, room-host) stop serving rooms/create/0.1,
  rooms/records/get/0.1, rooms/epoch/prune/0.1, rooms/blobs/get/0.1 and
  rooms/blobs/upload/{begin,chunk,commit,abort}/0.1, and every sender in the
  workspace moves to the current version (trust-tasks-tf#921).

  A proxied upload's chunk, commit and abort are now always signed by the
  single-use uploadKey the begin names, never by the member
  (rooms/blobs/upload/begin/0.2 items 3, 14-15).

  rooms/records/put 0.1/0.2 and rooms/epoch/chain 0.1 stay served: rooms/keys/act
  0.6, the newest act VTI serves, completes no later version of either, so
  removing them would break every member write and chain read made through a
  VTA. Direct senders move to put 0.3 and chain 0.2 now.

- **persona**: Serve only the current attribute/profile/world/contact task versions ([#2296](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2296))

* feat(persona)!: serve only the current persona attribute/profile/world/contact versions

  attribute/put, attribute/promote, profile/put, profile/compose,
  local/profile/put, world/put and contact/lists/put move 1.0 -> 1.1;
  contact/put 1.0 and 1.1 -> 1.2; contact/get and contact/list 1.0 -> 1.1.
  The old versions are no longer served. On the wire the create-or-replace
  responses rename created -> wasCreated; contact get/list answer the
  holder's annotations.

- **rooms**: Serve and send only the current rooms/keys and rooms/owner/group versions ([#2295](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2295))

The VTA stops serving the superseded member-key-holder and owner-group versions,
  and every sender (vta-sdk, vta-cli-common/pnm, the VTC as a community's owner)
  sends the current one with no fallback:

  - rooms/keys/open 0.1 -> 0.2, file-key 0.1 -> 0.2, seal 0.1 -> 0.2,
    key-package 0.1 -> 0.2, list 0.1 -> 0.2, chain 0.1 -> 0.2,
    backfill 0.1 -> 0.2 (fetching with rooms/epoch/chain/0.2 only)
  - rooms/owner/group/add 0.1, 0.2 -> 0.3; remove 0.2 -> 0.3; renew 0.1 -> 0.2

  rooms/owner/group/remove/0.1 is kept, served and sent: 0.3 refuses a private
  room (privateRoom) and names 0.1 as that tier's removal, so withdrawing 0.1
  would leave no way to remove a member of a private room.



### Chore

- **deps**: Trust-tasks-rs 0.35 (affinidi-messaging-sdk 0.41, affinidi-tdk 0.33, mediator 0.46) ([#2300](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2300))

* chore(deps)!: trust-tasks-rs 0.35 (affinidi-messaging-sdk 0.41, affinidi-tdk 0.33, mediator 0.46)

  trust-tasks-rs, -proof, -https, -didcomm, -tsp and -capability-client
  0.34 -> 0.35 (0.35.3), in lockstep with affinidi-messaging-sdk 0.41,
  affinidi-tdk 0.33 (affinidi-tdk-rs #975) and the mediator crates 0.46,
  which are built on them. One trust-tasks-rs in the graph.

  0.35 brings the lowerCamelCase registry/* versions with record validity
  windows (trust-tasks-tf #925), which the VTC's registry client needs
  ([#2287](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2287)), and marks every superseded spec version deprecated
  (trust-tasks-tf #921). VTI still names many superseded versions while it
  moves to the current ones, so `deprecated` is allowed for the workspace
  (and in room-host, vti-rooms, vti-voting and vti-witness, which do not
  inherit its lints), with a note to remove it when that move is done and
  before those versions are withdrawn.

  0.35's Type URI parser accepts any scheme but `http`, case-insensitively,
  for third-party registries (trust-tasks-tf #922, #934), and keeps the
  authority as written. `HTTPS://trusttasks.org/...` now parses, as a
  lookalike authority rather than an unparseable string; the proof-purpose
  classifier still gives it Authentication, never the attestation purpose.
  The classifier test moves it to the lookalike list.



## [0.65.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.64.0...vta-service-v0.65.0) — 2026-10-26


### Added

- **vta-vault**: Narrow a vault query to one subject with subjectDid (vault/credentials/query/0.1) ([#2284](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2284))

vault/credentials/query/0.1 gained a `subjectDid` request member
  (dtgwg-trust-tasks-tf #884, in trust-tasks-rs 0.34): it narrows the other
  constraints to credentials whose subject — the DID a presentation of the
  credential is made as — is that DID. The VTA now honours it, matching the
  stored `subject_did` (Data Integrity `credentialSubject.id`, SD-JWT `sub`).

  It narrows only. On its own it is no filter, so a query naming nothing
  but `subjectDid` is still refused as an enumeration.

  This lets a wallet offer a VTC member-directory verification only the
  credentials bound to the member's DID, which is the only holder the
  VTC accepts.

- **vta**: The voter engine keeps no clear member-to-cast pairing, and pnm takes the ticket in its own run ([#2278](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2278))

Two privacy gaps from the community-voting threat model (CONVENTIONS §5 item 3, §6 items 3–4):

  - The VTA's voter record kept the member-signed ticket request beside every cast's board leaf
    hash, readable without the seed, and never discarded either. The member's documents and the
    blinded request now go once the ticket is held; leaf hashes and receipts are wrapped under the
    seed in their own secret (`voter-casts:`). The storage sweeper discards the ticket when voting
    closes and the record, casts and receipts `RECEIPT_RETENTION` (30 days) later, with the voter
    key's path. Nothing is audited: a row naming the election would be the pairing VTI-VOT-100
    forbids.
  - `pnm elections vote` took the ticket and cast in one run, so the community and the ballot box
    could pair them by their clocks. `pnm elections ticket` is now its own step; `vote` with no
    ticket held takes one and stops unless given `--now`.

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

- **rooms**: Record provenance, record retention and prune, and the epoch floor ([#2272](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2272))

* feat(rooms)!: a record says what kind of claim it is and when it lapses — rooms/records/put 0.3 and provenance in the sealed body

- **vta**: Vault/credentials/present — present a held credential to a verifier the client names ([#2265](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2265))

Serves vault/credentials/present/0.1 (trust-tasks-tf #871): the VTA
  presents a credential from its principal's vault to the audience the
  client names, bound to the client's nonce, as the persona the
  credential is held by. A Data Integrity credential is wrapped in a VP
  signed by the holder; an SD-JWT-VC is presented with a kb-jwt naming
  the audience and nonce, disclosing only the requested claims. A request
  that would disclose more than it names is refused wouldOverDisclose
  unless the client allows it.

  Gated on the new credentialPresent capability, classified in
  retry_safety, audited at the dispatch spine, and guarded in vta-mcp
  like the other vault writes. Bumps trust-tasks-rs to 0.33.2, whose
  record_expiry now includes the skew allowance; the retention test
  expects that bound.

- **pnm**: Select the TEE claim key by its DID, not by slug ([#2207](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2207))

* feat(pnm): select the TEE claim key by its DID, not by slug

  The claim DID is minted before the VTA exists, so no slug can be known then.
  `claim-did create` stores the key under its DID and `bootstrap connect
  --claim-did` selects it; `--slug` only names the VTA locally (default: the
  VTA DID's tail). A malformed or unknown claim DID is refused before any
  network call, and the not-found error no longer suggests minting a new claim
  DID, which the VTA would not accept.

  Older command lines keep working: without `--claim-did`, connect uses the key
  stored under the slug, as earlier pnm did; with it, a slug-keyed key is used
  only if it holds that DID. `claim-did create/show/discard --slug` stay as
  hidden flags.

  A VTA whose enclave predates vta-service 0.63 cannot parse the v2 claim and
  answers 422; connect now says so and names the workaround.

- **vta**: Star a directory member whose DID you have not been shown — persona/contact/put/1.1 linking form ([#2255](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2255))
- **voting**: Pnm elections trustee, vta/pcs/trustee/read, end-to-end tests over a mediator, and the voting service guide ([#2248](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2248))

* feat(voting): pnm elections trustee {status,step} — a trustee runs its round from the command line; vta/pcs/trustee/read (trust-tasks-tf #855)

  Nothing drove a trustee's part in a sealed or tallied-encrypted election: the VTA served every
  step, but no client carried them, and on a private board a trustee's client could not even read
  the election — the trustee tasks take its manifest, and the reads are answered only to a party
  signing as a trustee, whose key the VTA holds.

  - vta/pcs/trustee/read: the VTA signs voting/trustees/status or voting/election/show as the
    trustee, addressed to the ballot box, and nothing else. pcsTrustee; RetrySafe; not audited
    (it keeps nothing), as voter/read is not.
  - The ballot box answers voting/election/show to every trustee the manifest names on any board.
  - pnm elections trustee step <id> [--watch]: reads both, then takes every step the ceremony needs
    of this trustee now — enrol, deal, confirm (with any justifications), answer complaints against
    its dealing, keep its key share, decrypt after close — carrying each signed document to the
    ballot box's HTTPS door. Idempotent; --watch repeats every 30 s until the result is out.
    `status` shows where the ceremony stands.
  - Temporary [patch.crates-io] onto #855's branch until it is released.

- **vta**: A contact's star, petname, lists and directory link — persona/contact/*/1.1 and persona/contact/lists/*/1.0 ([#2245](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2245))

The VTA side of the member directory's personal layer (P3): what a member
  keeps *about* other people — a star, a petname, their own lists, a link to the
  community directory entry a contact was met through — lives in their own VTA,
  never at a community, so no operator holds the graph of who watches whom.

  - `persona/contact/put/1.1`: a filing may carry annotation changes, applied
    with it or not at all; the annotating form (`contactId`, no document) changes
    them without appending a revision or moving `rev`. Each annotation given
    replaces, each `removeX` removes, `lists` replaces the set; a list the
    context does not hold is `listUnknown` and changes nothing; an unchanged
    request answers `annotationsChanged: false` and writes nothing. Petnames and
    notes are kept exactly as written.
  - `persona/contact/get/1.1`: the current annotations with any revision, `lists`
    naming only lists that still exist.
  - `persona/contact/list/1.1`: `starred` always, `petname`, `lists`,
    `directoryRef` and the contact's own `displayName` (never the DID or the
    petname); filters `knownByPersona`, `changedSince`, `starred`, `listId`
    (`listUnknown`), `directoryVtcDid`; a stable order and a cursor bound to the
    filters (`cursorInvalid`).
  - `persona/contact/lists/{put,list,show,delete}/1.0`: names unique in the
    context, compared exactly (`nameTaken`), at most 256 (`tooManyLists` with
    its limit); listed by order then name with contact counts; deleting one takes
    it off every contact in one batch, revising none, echoing nothing.
  - Storage (`vta_persona::annotations`): annotations beside the contact
    (`pca:`), lists `pcl:`, both context-scoped and in the persona keyspace (so
    backed up); deleting a contact discards its annotations. No petname, note or
    list name reaches a log or the audit trail.

- **voting**: Community voting — polls, surveys and elections with blind tickets, a separate ballot box and trustee-encrypted levels (VTI-VOT-001 – 100) ([#2239](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2239))

* feat(voting): vti-voting, PCS voting tickets, casts and the ballot box

  Phase 0 of community voting (design: community voting, draft VTI-VOT-*):
  the cryptographic core on the Predicate Credential System, no wire types
  until the voting/* Trust Task family is specified.

  - registrar: the community's voting helper key, under its own deployment
    label (`<community>#voting-pcs`) and key-derivation info, so it is never
    the vetting key. Issues tickets blind under `voter/<election>`,
    sequentially under one lock.
  - voter: a fresh key per election, the blinded ticket request, the cast:
    `attest_in_context` for a hash-to-curve election point, with the
    community, election, manifest digest and ballot bytes bound into the
    context (VOT-012).
  - ballot_box: verifies on the published `hvk` alone (VOT-007); the tag is
    the per-election nullifier, recorded once under the revote rule
    (VOT-002) through an atomic NullifierStore.

  Measured (examples/scale.rs, 500 voters, release, M5 Max): issuance
  2.0 ms (~500/s per VTC), cast 3.2 ms, admit 3.0 ms (~330/s per core),
  recount 0.21 ms per ballot on 18 threads (~1 min for 300,000); a cast's
  attestation is 248 bytes compressed.

  publish = false until its first published consumer.

- **vta**: VtaPin and remoteApprover UV keys for wallet sign-in ([#2228](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2228))

Browser wallets without a PRF passkey could not approve auth/oob/grant.
  Two new UV key kinds:

  - vtaPin: the browser enrols K = PBKDF2(PIN) as verifier; a grant is
    approved by a transport-key decision plus HMAC-SHA256(K,
    "org.openvtc.uv-pin/v1|" + D), checked in constant time against a
    persisted, CAS-updated guess limit (5 wrong -> 15 min lock, doubling
    to 24 h, reset on success). Refusals oobUvPinWrong (attemptsRemaining)
    and oobUvLocked (lockedUntil). Replacing a PIN on heartbeat requires
    ext org.openvtc.uv-key-change.pinProof. The verifier is never returned,
    audited or logged (PinVerifier redacts Debug).
  - remoteApprover: the grant is approved on the member's phone. The VTA
    raises a task-consent request bound to the enrolled approver and the
    grant digest (PendingTaskConsent::bound_approver), pushes the signed
    task-consent/request/0.1, and answers oobUvPending (matchCode,
    expiresAt) until the phone's task-consent/decision/0.1 approves;
    oobUvDeclined / oobUvExpired otherwise. The approver must be
    designated by the operator (the device's stepUpApprover or an
    approver-set member), not created by the device. Candidates are
    listed via heartbeat ext org.openvtc.uv-approvers.

- **vta**: Rooms/keys/act/0.6 — completes vtc/rooms/offers/list/0.3, so a member collects the renewals of the rooms they hold ([#2226](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2226))

* build: trust-tasks-rs 0.32.6, which carries vtc/rooms/offers/list/0.3 and rooms/keys/act/0.6 (trust-tasks-tf #843)

- **vta**: A PRF-sealed UV key for wallet sign-in approvals (`prfSealedKey`) ([#2208](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2208))

The VTA signs an auth/oob/grant only on a task-consent/decision made by the
  device's enrolled UV key. Two kinds existed: a phone's biometric-gated
  hardware key, which signs the decision itself, and a WebAuthn passkey, whose
  assertion the device's transport key carries as evidence. The browser plugin
  used the second, which needs its own ES256 credential beside the wallet's PRF
  unlock passkey — on Chrome on Linux, a security key and three PIN rounds.

- **vta-sdk**: The vtc-group built-in DID template, a community group's own identity ([#2206](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2206))

`vtc/groups/create` has the community's VTA mint each group a DID of its own,
  which then issues the group's membership credentials under an authorization
  credential from the community. `vtc-group` is that identity's shape.

  It is a did:webvh with a signing key (assertion and authentication) and a
  key-agreement key. It has no service, because nothing delivers messages to a
  group yet; group messaging will add one by a DID update. It has no name,
  description or label, so resolving the DID says nothing about the group. It
  requires `WEBVH_SERVER`; `WITNESSES` is optional. Its methods are numbered from
  `#key-1`, and the key records follow the document, as the `room` template's do.

- **vta**: Keys/sign-document — a Data Integrity proof made only as the DID a document names ([#2200](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2200))

The VTA now serves keys/sign-document/0.1: an eddsa-jcs-2022 proof over a JSON document from a key that never leaves the VTA. It is what lets a member whose key their agent holds sign their external directory card (vtc/directory/card/publish, whose card names the membership DID as `issuer` for exactly this), and it is how a producer issues a credential as a DID without holding its key.

  The checks run in the specification's order:
  1. The `sign-document` capability. `sign` is not accepted in its place, because this VTA frames keys/sign payloads and a `sign` grant was never given with an issuer binding.
  2. The document's own checks: `proofPresent`; `documentInvalid` for `noSigner`, `signerMalformed` or `notCanonicalizable` (integers beyond 2^53 are refused, not rounded).
  3. The key: in scope, active, Ed25519.
  4. The issuer binding. The key must be a verification method of the DID the document names in `issuer` or `controller` (`issuerMismatch`), listed under the requested purpose (`purposeNotAuthorized`).
  5. `created` within five minutes of the VTA's clock.

  The signer DID's document is never taken from the request. A did:key's is read from the identifier, a did:peer's derived from it (`persona::own_document`), a did:webvh this VTA minted read from its own log, and anything else resolved.

  The VTA builds the proof configuration and the 64 bytes of hash data itself (`sign_formats`), with the document's @context, and `challenge` and `domain` when they are given. It signs those bytes as ProtocolDefined through the same chokepoint as keys/sign, so scope, signing policy and quota apply. The audit row names signer, method, purpose, the document's id and type, and the SHA-256 of the hash data, never the document.

- **rooms**: Rooms/owner/group/add 0.3 and renew 0.2 settle a pending removal like remove 0.3 (trust-tasks-tf #824) ([#2197](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2197))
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

- **vtc**: The member portal's directory — signing delegated by auth/oob 0.2 ([#2190](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2190))

A member reads the directory and edits their own card from the portal, signed
  by the browser's sign-in key the member lets act for them in the directory for
  that session (trustoverip/dtgwg-trust-tasks-tf #820, auth/oob/grant/0.2).



### Documentation

- Move per-flow detail out of the workspace CLAUDE.md ([#2263](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2263))

The workspace CLAUDE.md had grown to 155k characters, loaded into every
  session. It is now 39.9k, under Claude Code's 40k warning.

  - The 38 integration-flow entries move verbatim to the CLAUDE.md of the
    crate that owns them (vta-service, vtc-service, vti-witness), which
    loads when working in that crate. The root keeps an index naming every
    flow and where it lives.
  - The versioning, test-suite and CI sections move verbatim to
    docs/04-reference/workspace-engineering-notes.md; the root keeps the
    rules and the CI command block.
  - The longest crate-map rows (vti-voting, vti-voting-service, vta-mcp,
    vti-witness) move to new crate CLAUDE.md files; the hot-spots list
    moves to vta-service/CLAUDE.md.
  - Rationale and incident history elsewhere is shortened; no rule is
    dropped.



### Fixed

- **vta**: Say why the offline dids edit could not publish, and what to run instead ([#2275](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2275))

* fix(vta): say why the offline dids edit could not publish, and what to run instead

  `vta did-mgmt dids edit` holds no mediator session, so the outbound seam
  can initiate REST and nothing else. Against a DID host whose document
  advertises only `TSPTransport` and `DIDCommMessaging` (what a host
  provisioned through a VTA with a mediator gets) it stopped with
  `publish error: publish_did: no transport in common with ...: it
  advertises [tsp, didcomm] and this agent can initiate [rest]`, and left
  the operator to work out that the new log entry was already committed
  locally and that the running VTA is the one that can publish it.

  The offline command now keeps that commit (it persists the store before
  returning, as the success path does) and prints what happened and the
  fix: the entry is pending, the running VTA re-publishes it before its
  next update of the DID, and the command to make the change there is
  `pnm did-mgmt dids edit --did <did> --document <file> --no-confirm`.
  When the publish error is the no-transport refusal it also explains the
  HTTPS-only reach of the offline command and what the host would have to
  advertise (`TrustTaskHTTPS`, or `WebVHHosting` at an https:// origin).
  The hint keys on the text `NoMatchingProtocol` renders; a test pins
  that coupling.

  Three doc comments said the offline seam "falls to DIDComm" when no TSP
  socket is held (`Outbound::from_parts`, `WebvhDeps::tsp`,
  `bootstrap_cli`). That is true of a DIDComm handler, which holds the
  live bridge, and false of the offline CLI and the wizards, which hold a
  signing-only bridge. They now say so.

  `docs/03-vtc/community-lifecycle.md` gains the `TrustRegistry` referral
  entry as a worked example of a post-mint document change, and a note on
  what the offline command can and cannot publish to.

- **vta**: Register the vsock REST listener with AsyncFd::register (tokio 1.54) ([#2276](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2276))

tokio 1.54 deprecates AsyncFd::new as unsound (RUSTSEC-2026-0386): its safe
  constructor accepts any AsRawFd. The listener owns its descriptor for its
  whole life, which is register's contract, so the all-features build stops
  tripping -D deprecated.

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

- **voting**: Trustees and voters act only on signed steps, the community authorizes decryption, the key needs t dealers, ballots bind their tag ([#2254](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2254))

* chore(deps)!: trust-tasks-rs 0.33, affinidi-messaging-sdk 0.38, affinidi-tdk 0.29 and the mediator 0.44 crates; an mdoc presentation binds the OpenID4VP 1.0 handover

  The release train behind trust-tasks-rs 0.33 (affinidi-tdk-rs #963, affinidi-messaging-mediator
  #25). These versions move together because the messaging SDK's public API carries
  `trust_tasks_rs` types, so the workspace takes them in one step:
  - trust-tasks-rs 0.33.1, which carries the voting hardening specifications of trust-tasks-tf
    #860;
  - the trust-tasks-* transport crates at 0.33;
  - affinidi-messaging-sdk 0.38;
  - affinidi-tdk 0.29;
  - affinidi-messaging-mediator-{admin,tui} and affinidi-messaging-test-mediator 0.44.

  affinidi-tdk 0.29 re-exports affinidi-mdoc 0.4 (affinidi-tdk-rs #961), which implements
  OpenID4VP 1.0 Final's mdoc handover (Appendix B.2.6.1): `[client_id, nonce, jwk_thumbprint,
  response_uri]`. That replaces ISO 18013-7's `mdocGeneratedNonce`. A DeviceAuth signed over the
  old handover verifies at no 1.0 verifier, so the holder's `Oid4vpSession` changes shape:

  - **Breaking (vta-sdk):** `mdoc_generated_nonce` is removed. In its place is an optional
    `jwk_thumbprint`, the base64url SHA-256 thumbprint (RFC 7638) of the key the verifier
    encrypts its `direct_post.jwt` response to. It is absent for an unencrypted response, which
    the handover encodes as CBOR `null`. The field has no specification of its own and nothing in
    the workspace sent it.
  - A new test checks that the DeviceAuth verifies against exactly that transcript, and against
    none without the thumbprint or with another nonce.

  The test mediator 0.44 still asks for affinidi-tdk 0.28, so dev builds hold that copy beside
  0.29. Both share one messaging SDK and one trust-tasks-rs, and nothing passes a type between
  them.

- **vta**: Offline did-mgmt commands sign what they send a DID-hosting server ([#2251](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2251))

* fix(vta): offline did-mgmt commands sign what they send a DID-hosting server

  `vta did-mgmt dids create --server <id>` (and the offline publish, register
  and delete paths) always failed with "could not sign the DID-management task
  with this VTA's operational key", however the VTA was configured. Every
  document sent to a DID-hosting server carries this VTA's proof, and the signer
  is installed on the DIDComm bridge only when the daemon starts; the offline
  CLI handed the operation a bare placeholder bridge with no signer.

  The offline commands now build `DIDCommBridge::signing_only`: a placeholder
  that signs as this VTA with the key the daemon signs with
  (`{vta_did}#key-0`, read from the same store through the new
  `operations::credentials::load_vta_issuer_secret_from_store`). With no
  mediator session the request reaches the host over its HTTPS endpoint, where
  the proof is the whole of the authentication.

  A signing key that will not load is a warning, not an error, so a local-only
  delete, which signs nothing, still works as a break-glass. A VTA with no
  `vta_did` keeps the bare placeholder, and the hosting client still refuses it
  by name before anything is signed.

  * test(vta): sign a push/wake document in the offline-bridge tests, not a new Trust Task literal

  The fixture named did/check-name/0.1, a URI vta-service produces with no
  published schema, which produced_census rightly flags. push_wake_document is a
  document this VTA already produces and the census already accounts for.

- **rooms**: A room host's DID advertises TrustTaskHTTPS, and rooms/create accepts retentionPolicy ([#2247](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2247))

Found setting up a room from the wallet's console, which stopped at step 2 for
  a host minted from the room-host template.

  - The room-host template published its rooms/* surface as VTARest. A room host
    is not a VTA; the HTTPS binding's service type is TrustTaskHTTPS, which is
    what every Trust Task client — the wallet's console included — looks for, so
    the console found no endpoint and refused to continue. The VTA's own sender
    reads either; this makes the template say the right thing. Hosts minted from
    the old template need their DID updated.
  - rooms/create/0.1 declares retentionPolicy (and ext), and rooms/owner/register
    0.2 forwards retentionPolicy, but both hosts parsed rooms/create into a
    hand-written type with deny_unknown_fields that had neither — so any room
    registered with a retention policy was refused as malformed, and the policy
    was hard-coded to chained. CreateRoomBody gains both members and room-host
    and the VTC store the owner's choice (chained when absent); a fromJoin room
    then refuses epoch links, as it already would.
  - data-rooms §8.1: --listen is opt-in and when it is needed, enrolment and the
    scoped admin grant room-host prints, the TrustTaskHTTPS endpoint, and that a
    private room is not served yet.

- **audit**: Bounded chain-head recovery and paged audit readers ([#2229](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2229))

* fix(audit): bounded chain-head recovery and paged audit readers

  Chain-head recovery read the whole audit keyspace to find one row, which
  cannot work over vsock where the result must fit a single 16 MiB frame.
  Recovery now scans the newest rows under the writer's own prefix, falling
  back to a bounded deep scan only while a legacy log is being migrated, and
  failing closed rather than silently re-anchoring.

  Adds `ScanOpts` / `KeyspaceHandle::scan_raw` (a bounded, directional read
  with an exclusive resume key) across both backends, and `OP_SCAN` on the
  enclave proxy with the usual capability negotiation. `ScanPager` decides its
  strategy once per walk, so a proxy that cannot bound a read is asked for the
  range once rather than once per page.

  Audit verification and listing walk through the pager instead of
  materialising the keyspace.

- **rooms**: A read catches up on missed commits and the room's history before refusing; the portal says why a record will not open ([#2231](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2231))

In any room with more than two members, every membership change left every other
  member a commit behind, and every new member held nothing sealed before they
  joined. The only repairs were `pnm rooms keys commit --host` and `pnm rooms keys
  backfill`, by hand, and the wallet and member portal ran neither, so records showed
  "Did not open" in both directions.

  rooms/keys/read now repairs before it refuses (trust-tasks-tf #848, amending the
  read/0.1 draft): it fetches and applies the commits the host relays for a newer
  epoch, or fetches the epoch links for an older one, from the same host, as the same
  persona, under the same read grant, at most once per read, never for a removed
  member. It is serialised per member, and waiters time out rather than queue behind a
  wedged host (R1.3). What still does not open is the declared
  rooms/keys/read:cannotOpen with details.{epoch, reason}, not malformedRequest, and
  read and backfill answer the declared hostUnreachable / hostRefused.

  Member portal: a record that does not open says why in plain words; a joined room
  has one way to open it (a direct link once shared, else "Open it here…" through
  the wallet, then straight to the room) instead of two buttons and a red
  "Joined" box.

- **vtc,vta**: Creating a community group no longer fails "addTspService: this document names no DIDComm mediator" ([#2230](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2230))

`vtc/groups/create` failed against a VTA whose stack and mediator carry TSP. The
  VTA refused the group's mint `malformedRequest` with: addTspService: this document
  names no DIDComm mediator. Two defects met:

  - The VTC asked for the group's identity without saying anything about
    transports. The `vtc-group` template carries no service: nothing delivers
    messages to a group yet. The mint now says so explicitly
    (`addMediatorService: false`, `addTspService: false`).
  - The VTA turned its own default into a demand. A caller that names no
    `addTspService` gets whatever this VTA and its mediator can carry ([#1652](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1652)), and
    for a rendered template that answer reached `with_tsp_in_rendered_document`
    as if the caller had asked. That path refuses a document with no DIDComm
    mediator, which is right when the caller asked for `#tsp` and wrong when
    nobody did. Only an explicit request refuses now; a defaulted one mints the
    document as rendered.



### Chore

- **deps**: TSP 1.0 and trust-tasks-rs 0.34 (affinidi-messaging-sdk 0.40, affinidi-tdk 0.32, mediator 0.45) ([#2282](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2282))


## [0.64.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.63.0...vta-service-v0.64.0) — 2026-10-18


### Added

- **rooms**: Rooms/owner/register 0.2 and group/remove 0.3 — a room's revocation list is reported and redelivered, and a refused redelivery never loses a withdrawal (trust-tasks-tf #821) ([#2191](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2191))

* feat(rooms)!: rooms/owner/register 0.2 and group/remove 0.3 — a room's revocation list is reported and redelivered, and a refused redelivery never loses a withdrawal (trust-tasks-tf #821)

  Implements trust-tasks-tf #821 on trust-tasks-rs 0.32.

  rooms/owner/register/0.2
  - A registration the host accepted answers success whatever became of the
    room's revocation list, with `revocation {head, status, code?}`: `inForce`
    only when the host answered with that list's head, `refused` with the host's
    code, `pending` otherwise (item 3). `hostUnreachable` / `hostRefused` report
    the registration alone, now mapped from the host's answer (they were bare
    task failures before, at 0.1 too; the census baseline loses both rows).
  - The outstanding delivery (room, host, sequence, and the persona whose `admin`
    grant delivers it) is retained durably *before* the delivery is attempted, so
    a process dying mid-delivery leaves it for the sweeper.
  - `trust_tasks::room_list_delivery` is the single retry owner (item 4): every
    30 s it attempts what is due, as that persona under authority confined to the
    persona key's own context, delivering the latest list held; capped
    exponential backoff (30 s .. 1 h) with full jitter; `inForce` and `refused`
    both end it, and a refused list is never delivered again (item 5). `stale`
    with no later list of this agent's own is logged at warn with
    `security_alert` as possible key equivocation. Remote first: the record is
    dropped only after the host's answer. Any delivery that reaches the host
    (revoke, a removal) settles it; a revoke the host refuses ends it.
  - 0.1 is still served as before: a failed delivery is refused with a message
    saying the room is registered and naming `pnm rooms owner revoke`.

  rooms/owner/group/remove/0.3
  - Item 8.2, by refusal code, when a pending removal's list is refused on
    redelivery: `listInvalid` / `entryNotPermitted` / `sequenceConflict` discard
    the whole removal (the list only while it is still the one held;
    `sequenceConflict` surfaced as equivocation); `stale` with a later held list
    delivers that list and confirms the withdrawal through it; anything else
    discards the advance and keeps the list. Whatever is discarded, the request
    is refused and does none of its own work: `earlierRemovalRefused`
    `{member, code, listKept}` at 0.3; `hostRefused` with the same details at
    add / renew / remove 0.1.
  - The settle path is shared, so this fixes every version: 0.2 used to discard
    the list on any refusal and carry on, losing an entry a host may enforce.
    0.2 has no `earlierRemovalRefused`, so it answers its closest declared code,
    `hostRefused` at `stage: revocation` (details closed to `{stage, code}`),
    with the earlier member and whether the list was kept in the message.
  - An unanswered epoch query while settling now carries `details.stage:
    advance` at 0.2/0.3, which their schema requires.

  Clients
  - SDK: `room_owner_register` asks 0.2 and falls back to 0.1 on
    `unsupportedType`/`unsupportedVersion`, returning 0.2's response;
    `room_group_remove_v0_3` asks 0.3 and falls back to 0.2. Both new URIs are
    classified in `retry_safety` (RetrySafe / Keyed) and in the budget set.
  - pnm: `rooms owner register` says plainly when the list is not in force and
    prints the `pnm rooms owner revoke` fix (never re-register);
    `rooms owner group-remove` uses 0.3 and explains `earlierRemovalRefused`.
  - VTC: community `members/remove` and the departure worker ask
    `group/remove/0.3`, falling back to 0.2; an `earlierRemovalRefused` is
    surfaced to the administrator as `keyHolderRefused` saying what to do.

  trust-tasks-rs 0.32 breaks handled
  - `SealedRecord` gains `version` ([#816](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/816)): `pnm rooms file get` now opens and
    verifies at `sealed.version`, which the previous release could not read.
  - The device `Capability` enum gains `sign-document` ([#819](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/819)): this VTA neither
    grants nor serves it; mapping goes through serde, so nothing else moves.



## [0.63.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.62.0...vta-service-v0.63.0) — 2026-10-18


### Added

- **rooms**: Every surface shows a member the same community rooms, and finishes an acceptance any other began ([#2186](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2186))

* feat(rooms): every surface shows a member the same community rooms, and finishes an acceptance any other began

  A member reaches their community from several surfaces — the member portal
  through their wallet, pnm, OpenVTC — and each kept no shared view: offers/list
  drops an accepted offer after seven days, so a room accepted in one surface
  was invisible to the others after that, and an acceptance one surface began
  could be finished by no other (its mint replaced the private half the kept
  Welcome is sealed to, and the community answered alreadyAccepted).

  VTC
  - vtc/rooms/memberships/list/0.1: the community's own record of the signer's
    admissions to the rooms it owns — offered, admitted, removed; never a
    withdrawn offer, never a credential — with repeatAcceptUntil while a sealed
    admission's Welcome is kept. Answers only an active member, for themself.

  VTA
  - rooms/keys/key-package/0.2: returns the outstanding KeyPackage for the same
    room, member and invitation (alreadyMinted: true, original expiresAt), and
    mints only otherwise; serialised so concurrent requests get the same one.
    RetrySafe, where 0.1 is Keyed.
  - rooms/keys/welcome/0.1: a Welcome under a spent invitation, for the member
    who joined with it, is alreadyJoined (welcome/0.1's rule) rather than
    "invitation already used" — so a surface finishing another's acceptance
    reads it as success.
  - rooms/keys/act/0.5: 0.4 ([#2183](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2183)), and vtc/rooms/memberships/list/0.1 —
    COMMUNITY_TYPES, 0.4's OFFER_TYPES_0_4 and memberships/list. 0.3 and 0.4
    refuse memberships/list (their schemas' type pattern); an acceptance's
    KeyPackage may come from key-package 0.1 or 0.2.

  SDK / pnm
  - VtaClient::room_key_package_v0_2, room_act_community (act 0.5, then 0.4 and
    0.3 for the offer types an older VTA completes), unsigned_community_request,
    is_community_type.
  - pnm rooms memberships: the community's record beside the VTA's custody, as
    every surface shows it. pnm rooms offers accept checks custody first, asks
    for the KeyPackage at 0.2 (0.1 against an older VTA), and reads
    alreadyJoined as joined.

  pnm's offer steps keep #2183's OfferStepError and offers/list 0.2 to 0.1
  fallback, now through room_act_community.

  trust-tasks-rs floor 0.31.16.

- **rooms**: Rooms/keys/act 0.4 — a member reads each offered room's description (vtc/rooms/offers/list 0.2) ([#2183](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2183))

Serve `rooms/keys/act/0.4` (trust-tasks-tf #810) beside 0.3, 0.2 and 0.1.

  - VTA: 0.4's offer row adds `vtc/rooms/offers/list/0.2` beside `0.1`, on
    the same terms — no presentation, `issuer` required and resolved without
    a room credential (recipient item 2b). `room_act::OFFER_TYPES` stays
    0.3's closed table; `OFFER_TYPES_0_4` is 0.4's, and `ActVersion::
    completes_offer` picks by the version asked, so a 0.3 request wrapping
    list 0.2 is still refused `typeNotActable` (0.3 recipient item 1).
    Dispatch, policy-gate subject (`/document/issuer`), conformance witness
    and `RetrySafe` classification as for 0.3.
  - SDK (breaking): `TASK_ROOMS_KEYS_ACT_0_4`; `room_act` and
    `unsigned_room_request` take and return the 0.4 generated types. A room
    request is asked at 0.4 → 0.3 → 0.2 → 0.1, list/accept 0.1 at 0.4 → 0.3,
    and list 0.2 at 0.4 only (`UnsupportedTaskType` otherwise).
    `is_offer_type` includes list 0.2.
  - pnm: `rooms offers list` asks list 0.2 through act 0.4 and prints each
    room's description on an `about:` line, every control character replaced.
    It falls back to list 0.1 (act 0.3 when the VTA lacks 0.4) when either
    the member's VTA or the community answers `unsupportedType` /
    `unsupportedVersion` — each party's refusal is kept apart
    (`OfferStepError`). `accept` reads the offer the same way.
  - Member portal: the offers card shows the description the wallet carries
    (`PageOffer.description`), as text, bounded to the schema's 1000.
  - Docs: community-rooms (the description gap closes; what remains is an
    older VTA or VTC), the quickstart, data-rooms, the files design note.
  - trust-tasks-rs floor 0.31.15 (the act 0.4 and offers/list 0.2 generated types).

- **rooms**: Rooms/owner/revoke and group/remove 0.2 — the owner's VTA withdraws a member at the host before it advances ([#2174](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2174))

The key-holder half of trust-tasks-tf #804. Only the room signs a revocation
  list, and the owner's VTA holds the room's key, so the VTA is where lists are
  made.

  - The list is kept with the room's key: `room_groups` (backed up, encrypted),
    `room-revocations/<roomId>`, one per room whatever persona signs. Building
    and signing a room's next list is serialized per room (owner/revoke item 3),
    signed as the room through `RoomKeySigner` — the gated oracle that mints the
    room's credentials, `ProtocolDefined` — and kept and persisted before it is
    delivered anywhere (item 4).
  - `rooms/owner/revoke/0.1`: roomSubject, noSigningKey, noAuthority, noList
    before anything is signed (item 1); the tier from registration or
    `rooms/info` when a withdrawal names anyone (entryNotPermitted on private,
    tierUnknown otherwise; item 2); `revokedAt` stamped at signing; delivered to
    every host with `rooms/revocations/put` presenting the owner persona's
    `admin`, each outcome reported (`accepted` only when the host answered with
    this list's head; item 5). A success whatever the deliveries (item 6); a
    `stale` answer is surfaced as a security signal. Before signing it asks each
    host for its list and adopts a later one the room signed (verified under the
    room's own key and a method under the room's DID) — recovery for a key
    holder restored from an old backup.
  - `rooms/owner/group/remove/0.2`: signingKeyId required, `mirrors`, `until`;
    refuses a private room (privateRoom). The commit, link and the signed list
    are retained as the room's pending advance before anything is sent (item 5);
    the list goes to the host first and nothing advances until it is accepted
    (item 6: a refused list discards the whole removal, list included, rolling
    the held list back only while nothing was built on it); then the advance (a
    refused advance keeps the withdrawal); then the mirrors (`mirrorsPending`).
    A later request settles a pending removal by delivering its list again first
    (item 8). `hostUnreachable`/`hostRefused` carry `details.stage`.
  - `rooms/owner/register` records the room's tier and delivers the list it
    holds to the host before answering, so a room moving hosts arrives with its
    withdrawals.
  - SDK: `room_group_remove_v0_2`, `room_owner_revoke`; both `Keyed` in
    `retry_safety`, in the budget's host-reaching set and the MCP guard as
    Sensitive. `room_group_remove` stays 0.1.
  - pnm: `rooms owner group-remove --signing-key` asks 0.2 and falls back to
    0.1 only on `privateRoom` — the one case the specification hands to 0.1;
    without `--signing-key` it is 0.1 and says the credentials stay valid.
    `rooms owner revoke --host … [--subject|--credential|--reset]` (no
    withdrawal re-delivers).

- TEE first-boot enrols the claim DID as the bootstrap admin instead of minting a key ([#2066](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2066)) ([#2182](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2182))

A TEE VTA's first-boot claim (`POST /bootstrap/request`) used to mint an
  admin did:key inside the enclave and HPKE-seal its private key back to the
  claimant (`SealedPayloadV1::AdminCredential`). That contradicts VTI-CLT-001 /
  VTI-CLT-002: the client generates its own key and its private key never
  leaves it. Since #1987 the claimant already arrives with a key of its own,
  the pre-registered `tee.bootstrap_claim_did`, so the enclave now enrols that.

  Server (wire version 2, `vta_sdk::tee_bootstrap`):

  - On a verified claim, under `MODE_B_LOCK` and with the same carve-out
    ordering, durability and integrity-manifest reseal, the enclave writes an
    ACL entry for the claim DID itself (VTI-CLT-010): Admin, unrestricted (as
    the minted admin was), expiring after 24h (VTI-CLT-014), and marked as a
    hand-off (VTI-ACL-054) whose granter is the VTA DID as first-boot authority
    and whose bound is an unrestricted, permanent admin.
  - The answer is an attested acknowledgement (`FirstBootAck`) with no key
    material: vtaDid, adminDid, expiresAt, producerDid and the Nitro quote. The
    quote's user_data is unchanged (SHA256(client || nonce || producer)), so
    --expect-pcr0 / --expect-pcr8 pinning works as before. Nothing is sealed,
    so no SealedPayloadV1 variant is added and none is reshaped.
  - The claim signature now binds the target VTA DID under a new domain tag:
    `vti/bootstrap-claim/v2\0 || client_pub || nonce || utf8(vtaDid)`. The
    enclave refuses a claim naming any DID but its own (403, before the
    carve-out, after the claimant check). Together with the quote this means
    the acknowledgement for a nonce can only come from an enclave holding the
    DID the claimant signed.
  - `GET /bootstrap/request` answers `{version, vtaDid}` for `--vta-url`
    clients (declared in REST_EXCEPTIONS beside the POST).
  - `acl/grant/0.1` with `ext["org.openvtc"].handoffRollover: true` exercises
    the caller's hand-off marker onto a successor the caller minted
    (VTI-CLT-017, VTI-ACL-055 - 057), via the existing `exercise_handoff`.

  Client (`pnm bootstrap connect`):

  - Signs a v2 claim, verifies the acknowledgement against the claim
    (`FirstBootAck::verify`) and the pinned image, registers the VTA, mints the
    long-term did:key locally, persists it, exercises the hand-off as the claim
    DID, confirms by authenticating as the new key, then destroys the claim key
    (VTI-CLT-033 - 035). A 403 stays the substitution signal (VTI-CLT-016).
  - Not `acl/swap-key`: a rotation preserves expiry exactly (VTI-CLT-029), so
    rotating off the expiring bootstrap entry would leave the VTA's only admin
    expiring with it, and nobody could lift it.
  - An interrupted run is resumed by re-running `connect`: a 410 for a slug
    that already registered that VTA DID (only written after a verified, pinned
    acknowledgement) continues the hand-over with the staged key.
  - `--expect-digest` / `--no-verify-digest` are removed from `connect` (there
    is no bundle to digest); `--expect-pcr0` is required, `--no-verify-pcr0` is
    the warned opt-out.

- **rooms**: A room's own profile — rooms/keys/profile/{read,write}, sealed inside the room ([#2171](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2171))

Implements trustoverip/dtgwg-trust-tasks-tf#807 on the key holder's side. A
  room's name, description, tags and emoji (RoomProfile) now live inside the
  room: one record per epoch at profile_key(E) — HKDF-SHA256 over the epoch's
  storage key, info "openvtc/room/profile/v1" || roomId || u64be(E), 16 bytes,
  base64url — sealed like any record, so the host stores one more opaque record
  and cannot tell which one names the room. An open room's is the record at
  `room-profile`, its signed body in cleartext.body.

  VTA (vta-service):
  - rooms/keys/profile/read/0.1: walks from the current epoch down (bound 32),
    fetching each location as the member under their own `read` grant,
    verifying the host's reply as rooms/keys/read does, and takes the newest
    profile it accepts (`found`, `stale` below the current epoch), stops at a
    retraction (`cleared`), or answers `absent`, with `searched`.
  - Readers decide who may name the room
    (operations::room_profile::check_statement): the SealedRecordBody rules
    (1)-(4) — no unknown member, the author's assertionMethod proof, signed for
    the location read, the host-recorded author on attributed — plus
    RoomProfileStatement items 1-4: a profile and nothing a record carries,
    sealed under the epoch that located it, issuedAt within
    [updatedAt − 1h, updatedAt + 5m], and an authority chain conferring
    `curate` or `admin` on the author at the room's scope, every link valid at
    issuedAt (vti_rooms_dtg::profile::verify_profile_authority). Anything that
    fails is ignored and reported in `rejected` with its reason and author; a
    rename by a member holding only `write` is `noAuthority` and the room keeps
    the profile before it. This VTA holds no RevocationList, so item 5 never
    applies (revocation is not retroactive).
  - rooms/keys/profile/write/0.1: refuses `noAuthority` before contacting the
    host without `write` and `curate`/`admin` (`curate` to clear); signs the
    statement as the principal (assertionMethod, through the gated oracle) with
    the room-issued chain inside, pads the signed body to a 1 KiB multiple,
    seals it under the current epoch and puts it as the member under a `write`
    grant; re-seals for the version the host assigned, then `contended`.
    `clear` retracts the current location with a `curate` grant, storing a
    profile there first when it holds none. Delegates are refused.
  - The epoch-advance re-write: rooms/owner/group/{add,remove,renew} read the
    profile before the advance and write it again under the new epoch as the
    owner once the host accepts — never failing, delaying or undoing the
    advance (tried a few times, then logged), never for `absent`/`cleared`,
    never retracting the earlier one (add 0.1 and 0.2, remove, renew; the
    speaker is HostCall::profile_speaker, so a later version reuses it).
  - rooms/keys/read does not open a profile location (answers
    ext["org.openvtc.rooms"].roomProfile) and rooms/keys/browse leaves profile
    records out, counting against everything the host listed.
  - Both tasks dispatched ([None Secret true] / [Mutating Metadata true]),
    classified RetrySafe in vta_sdk::retry_safety, counted in budget, guarded in
    vta-mcp, with conformance entries.

- **rooms**: A member's own private name, description, notes and tags for each room they hold ([#2167](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2167))

* build(deps): trust-tasks-rs 0.31.14 — rooms/keys/label/0.1 and rooms/keys/list/0.2



### Fixed

- **rooms**: A curated sealed record opens again — keep the version its body was sealed at ([#2185](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2185))

* fix(rooms): a curated sealed record opens again — keep the version its body was sealed at

  Archiving, restoring or pinning a record on an `attributed` or `private` room
  left it unreadable to every member ("record did not open: it was sealed under
  a different key, epoch, or location"). `curate_record` keeps the body unless it
  retracts but moves the record to a new version, as rooms/records/curate/0.1
  requires; the body is bound — by the AEAD (`sealed.rs`, `room|key|version|epoch`)
  and by its author's signed location (`SealedRecordBody`) — to the version it was
  sealed at, and nothing remembered that version. Every reader opened at the new
  one. No test curated a sealed record and read it back.

  Rooms `_shared/0.1` `SealedRecord` gains `version` (dtgwg-trust-tasks-tf):

  Host (vti-rooms, both room-host and vtc-service):
  - `Record::sealed_version` keeps the version a kept body was sealed at, set at
    the first curation of a sealed body and never moved by a later one; a new
    body (`put_record`) or a retraction clears it. Stored rows without it load
    unchanged (`serde(default)`).
  - Served as `sealed.version` only where it differs from the record's own, so
    no record changes shape until a curation needs it; part of `sealed`, so the
    committed leaf covers it. Mirrors copy it (`Record::from_wire`).
  - `SealedContent::sealed_at` refuses a `sealed.version` above the record's.

  Agent (vta-service):
  - `room_groups::open_record_at` opens at a given version and, with
    `Search::Earlier`, searches earlier ones newest first — never later — and
    names the version that opened. For records curated by a host predating
    `sealed.version`: the AEAD makes a wrong guess fail rather than mislead.
  - rooms/keys/read and the profile reader open at `sealed.version` (searching
    where the host gave none) and check the profile's location there.
    rooms/keys/open searches from the version the caller passed. Both say where
    the body opened in `ext["org.openvtc.rooms"].sealedAt` when it is not the
    version asked, because the caller verifies the author's signature there.

  CLI (vta-cli-common): `open_and_verify` opens at the sealed-at version and
  verifies where the VTA says it opened (refusing a later one). `pnm rooms file
  get` parses the host's reply with a generated type that gains `version` with
  the next trust-tasks-rs; until then the VTA's search covers it.

- **rooms**: Rooms/keys/read answers a sealed record's plaintext as base64url ([#2164](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2164))

The VTA put the opened bytes into the response with json!(Vec<u8>), which serializes as an array of numbers. rooms/keys/read/0.1 gives plaintext as a base64url string, so a client following the spec could not open any sealed record it read — found live, the member portal's 'base64url.decode expects a string, got object'. open, browse and the other tasks already encode it; read now does too.

  No SDK or CLI code read this member, so only the wallet is affected.

- **rooms**: A member who leaves the community leaves its rooms, and a Welcome to an expired KeyPackage is refused ([#2156](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2156))

Two gaps in community-owned data rooms (P13).

  A departing member kept their community rooms. `vtc/rooms/community/members/add`
  item 6 says the community SHOULD remove a member from every room it owns when
  they leave; until now an administrator had to remove them room by room.

  - A departure records a removal owed for each room the member holds an
    admission or an open offer in, durably, in the `community_rooms` keyspace
    (backed up), without asking the VTA anything: at the leave and admin-remove
    ceremony (`ceremony::execute::depart`, before the member row changes), an ACL
    revocation (`routes::acl::remove_entry`), a suspension
    (`admin_actions::save`), and `vtc acl remove` offline.
  - `vtc_service::rooms::departures` is the one retry owner (R2.1). Its worker
    withdraws an open offer, records an open room's removal, and on a sealed
    room has the VTA remove the member from the group (`rooms/owner/group/remove`)
    before recording it — the removal and the dropped row one batch. A VTA that
    does not answer or refuses is retried with capped exponential backoff (30 s
    doubling to an hour); a retry after a lost answer is answered `notMember`,
    which counts as done. An administrator's own removal settles the row too.
    Each removal is audited (`memberRemoved` / `offerWithdrawn`, actor
    `vtc:member-departure`, reason naming the departure).
  - A reconciler on the same worker finds what has no event — an ACL entry that
    expired — and any departure a crash cut off, from durable state only, after
    seeing it for a minute so a write in flight (a key rotation) is not read as
    one. Rejoining re-adds nothing.
  - Owed removals are surfaced on `vtc/rooms/community/{get,list,members/list}`
    under `ext["org.openvtc"].departureRemovals` (cause, status
    pending/retrying, attempts, next attempt, last error), and on the console's
    room page.
  - The administrator's `members/remove` now shares `remove_from_group` with the
    worker; its behaviour is unchanged.

  `rooms/keys/welcome` joined from a pending KeyPackage without checking its
  expiry, though `rooms/keys/act/0.3`'s `holds_key_package` already treats an
  expired one as not held, and `rooms/keys/key-package/0.1` requires its private
  half to be discarded at expiry. `room_groups::join` now refuses an expired
  pending KeyPackage, deleting it, and the welcome handler answers the declared
  `rooms/keys/welcome:welcomeInvalid`; the invitation is not spent.

- **rooms**: Say whose each rooms/keys/list entry is, and let a client name the member a custody task acts as ([#2161](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2161))

One VTA can hold two members of one room: an administrator whose VTA is also
  the community's holds the community's own place in a room the community owns
  and their own membership in it. rooms/keys/list then returned the room twice
  with nothing saying whose each entry was, and every custody task refused as
  ambiguous ("act from the context of the one you mean") — which a client whose
  session acts in both contexts cannot do. The wallet and the member portal hit
  both in a live test: the room listed twice, and sharing it with the portal
  refused as rooms/keys/act:principalAmbiguous.

  - rooms/keys/list: one entry per (room, member) as before, and
    ext["org.openvtc.rooms"].held, index for index with rooms: the member
    (persona DID), the trust context its key lives in, and the actions the
    room's grant to it confers. The specification's entry has no member of its
    own and forbids extra members, so it rides in ext.
  - read, browse, backfill, open, seal 0.1, file-key, commit and chain take
    ext["org.openvtc.rooms"].member, naming the persona to act as. It only
    narrows: a persona the caller may not act as answers as "no group state",
    the same as one nobody here holds. Naming none keeps the refusal for two
    (rooms/keys/read/0.1: "acts as the one its caller acts as, and refuses
    rather than choose"); rooms/keys/act keeps taking the member as issuer
    (act 0.3 recipient item 2).
  - pnm rooms keys list prints the member of each entry.
  - Member portal: Share rooms passes the signed-in member to the wallet
    (choose({ hostDid, member })), which only picks among the identities it
    holds for this community; each shared room says whom it is shared as; a
    wallet refusal for a room held as two identities is explained in plain words.



## [0.62.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.61.0...vta-service-v0.62.0) — 2026-10-16


### Added

- **witness**: Witness 0.2 — the member presentation and personhood outcome evidence as spec members, and vta/witness/list ([#1068](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1068)) ([#2147](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2147))

* feat(witness)!: witness 0.2 — the member presentation and personhood outcome evidence as spec members ([#1068](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1068))

- **rooms**: Rooms/keys/act 0.3 — a member takes up a community's offer as themself, with only a KeyPackage their VTA minted ([#2148](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2148))

Serve `rooms/keys/act/0.3` (trust-tasks-tf #797) beside 0.2 and 0.1.

  - The table gains `vtc/rooms/offers/list/0.1` and
    `vtc/rooms/offers/accept/0.1`, with no presentation inserted
    (`room_act::OFFER_TYPES`, apart from the 0.1/0.2 host-bound table;
    0.1 and 0.2 still refuse them by schema).
  - Recipient item 2b: for the offer types `issuer` is required
    (`principalAmbiguous` without it, never picked for the caller), and the
    VTA acts as it only where it holds a key that DID lists for
    `authentication` and the caller may act as it (`issuerNotPrincipal`).
    No room credential is asked for.
  - Recipient item 10 (security): an acceptance's `keyPackage` is completed
    only when this VTA minted it with `rooms/keys/key-package` for that room
    and member and still holds its unused, unexpired private half —
    compared by KeyPackageRef (`room_groups::holds_key_package`), never by
    the leaf credential — else `keyPackageNotHeld`. The existing per-member
    pending-KeyPackage row is the record: a Welcome consumes it (used), its
    `expiresAt` bounds it. Completing an acceptance does not consume it, so
    a retry after a lost answer is the identical acceptance and is answered
    with the same Welcome (rooms/owner/group/add 0.2 item 8).
  - Policy and audit subject is the member, as at 0.2.

- **rooms**: Rooms/owner/group/add 0.2 — a repeated admission is answered with its Welcome ([#2146](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2146))

* feat(rooms)!: rooms/owner/group/add 0.2 — a repeated admission is answered with its Welcome

  Serve `rooms/owner/group/add/0.2` (trust-tasks-tf #795) beside 0.1, and
  raise the trust-tasks-rs floor to 0.31.11, which carries it.

  Under 0.1 a caller that lost an admission's answer and sent the identical
  request again was refused `alreadyMember`: the member had a leaf and no
  Welcome anyone could give them. 0.2 item 8:

  - The owner's VTA keeps the last admission it applied for a room —
    member, the KeyPackage's KeyPackageRef (RFC 9420 §5.2), epoch and
    Welcome — in `room_groups` (`room-admitted/<room>/<persona>`, beside the
    pending advance that already holds the same Welcome, under the same
    storage encryption and backup membership). It is discarded when the
    owner builds its next advance of the room, after 24 hours (checked on
    read, and swept by the storage thread), and with the member's group.
  - A request naming the same room, a string-equal member and a KeyPackage
    with the same KeyPackageRef is answered — after item 1 and the
    authorization checks — with that epoch and Welcome: the host is not
    contacted, the group not changed, no new Welcome built. Anything else
    for a member with a leaf stays `alreadyMember`.
  - Item 6 hands over to item 8: a pending admission settled by the
    identical request becomes the retained one and answers it.
  - 0.1 is unchanged.

- **rooms**: Rooms/keys file-key, open and act 0.2 — removed, beyondChain, and the member as act's subject ([#2145](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2145))

trust-tasks-rs 0.31.10 (trust-tasks-tf #786, #787, released in #788) publishes
  rooms/keys/file-key/0.2, rooms/keys/open/0.2 and rooms/keys/act/0.2. The
  workspace floor moves to 0.31.10.

  VTA (served beside 0.1, whose behaviour is unchanged):

  - file-key 0.2: a file sealed at or after the member's removal is
    `unknownEpoch` with `{reason: removed, removedAtEpoch}` (oracle item 4 —
    an oracle that knows of the removal MUST NOT answer `notDelivered`). 0.1's
    closed details schema has no `removed`, so 0.1 still answers
    `notDelivered` with the removal in its message.
  - open 0.2: `unknownEpoch` carries the declared closed details. An older
    epoch the retained chain does not reach is `{reason: beyondChain,
    earliestEpoch}`; 0.1 still answers it as a bare validation failure.
    `room_groups::OpenError` gains `BeyondChain` (the enum is
    `#[non_exhaustive]`).
  - act 0.2: `subjectPath` is `/document/issuer`. The policy gate evaluates
    act 0.2 against the member — `issuer`, or where it is absent the one member
    of the room the caller may act as (`room_act::act_subject`) — never against
    no subject. The 0.2 audit row names the member as its target, with the type
    and room in its detail; a 0.1 row still names the room. Recipient item 2a
    (a room-less type is completed only as its `issuer`; absent is
    `principalAmbiguous`, never a member picked here) was already this VTA's
    behaviour and is now tested at 0.2.
  - Dispatch, conformance witnesses, and `vta_sdk::retry_safety`
    (open/file-key ReadOnly, act RetrySafe) for the three new URIs.



### Fixed

- **rooms**: Say a removed member's file key is a removal, and keep NoMatchingProtocol typed ([#2135](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2135))

Three rough edges from the end-to-end data-rooms run.

  FileKeyError gains Removed and becomes #[non_exhaustive] (breaking for
  vta-service). file_key now reads the room-removed row exactly as
  open_record_detailed does, so a file sealed at or after the member's
  removal is Removed rather than NotDelivered. On the wire it stays
  rooms/keys/file-key:unknownEpoch with reason notDelivered: the spec's
  detailsSchema for that code is closed (reason in {notDelivered,
  beyondChain}, additionalProperties false), so there is no `removed` to
  send until the specification declares one. The message says it was a
  removal, and `pnm rooms file get` now prints the same remedies a record
  refusal prints (catch up / backfill / removed), sharing one hint function.

  AppError gains NoMatchingProtocol(Box<vti_common::error::NoMatchingProtocol>)
  (peer, ours, theirs, note; boxed for clippy::result_large_err), breaking
  for vti-common. Outbound::pick_transport returned AppError::Validation,
  which the Trust Task spine renders as malformedRequest: the producer was
  told its document was wrong and lost both transport sets. It is now
  taskFailed (SPEC 8.3 defines no transport code, and the peer is not
  unavailable), not retryable, with details.reason no_matching_protocol
  plus counterpartyDid/ours/theirs; REST renders 502 with the same members.
  The SDK maps both back to VtaError::NoMatchingProtocol and the CLI prints
  which side can add which service.



## [0.61.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.60.0...vta-service-v0.61.0) — 2026-10-15


### Added

- **vta**: External/credentials/issue 0.3 — responseTooLarge, sized before the rate, and the VTC splits ([#2127](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2127))

* build(deps): trust-tasks-rs 0.31.8 — external/credentials/issue 0.3 (trust-tasks-tf #781)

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

- **rooms**: Direct uploads — rooms/blobs 0.2 straight to storage, presigned by the VTA (trust-tasks-tf #775) ([#2121](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2121))

* build(deps): trust-tasks-rs 0.31.5 floor — external/credentials/issue 0.2 (trust-tasks-tf #775)

- **vta**: Rooms/owner/group/renew renews a sealed room; pnm rooms renew refuses a sealed room ([#2112](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2112))

Implements trustoverip/dtgwg-trust-tasks-tf#773.

  A sealed room's (`attributed` / `private`) epoch is its MLS group's epoch plus
  one, so a bare `rooms/epoch/mint` moves the host and no member: every write is
  then refused as sealed under a superseded epoch, and the owner's next
  group/{add,remove} fails epochConflict. Until now a sealed room with a stable
  membership had no correct way to renew, and one way to brick itself that
  looked like a renewal.

  The VTA now serves `rooms/owner/group/renew/0.1`, the third advance beside add
  and remove, on the same remote-first machinery:

  - Item 1: `noGroup` (an open room renews with rooms/epoch/mint), `noAuthority`
    before anything is settled or built.
  - Items 2, 3, 7: `vti_rooms::sealed::SealedRoom::renew` builds a self-update
    commit (no proposal adding or removing anyone) and the epoch link on a copy;
    `room_groups::prepare_renew` retains it durably as the room's one pending
    advance, of the new kind `AdvanceKind::Renewal`, before anything is sent.
  - Items 4, 5: `rooms/epoch/mint` (epoch, link, commit, the owner persona's
    `admin` presentation, reason), signed as the owner persona; applied on
    acceptance, discarded on refusal (`hostRefused`, or `epochConflict` with
    `details.hostEpoch` on `nonSequential`), kept on an unknown outcome
    (`hostUnreachable`).
  - Item 6: any pending advance — admission, removal or renewal — is settled
    through `rooms/info` before another is built.

- **rooms**: Rooms/keys/act refuses a sealed room's mint (sealedRoomMint); trust-tasks-rs 0.31.4 floor ([#2110](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2110))
- **rooms**: Act as the member's persona — rooms/keys/act, seal 0.2, and read/browse/backfill as the principal ([#2107](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2107))

Implements the member-acts-as-persona half of trustoverip/dtgwg-trust-tasks-tf#771
  (trust-tasks-rs 0.31.3, now the workspace floor).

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

- **vault**: Present P-256-bound SD-JWT-VCs with an ES256 kb-jwt ([#1988](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1988)) ([#2099](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2099))

A credential bound to a P-256 `cnf.jwk` (swiyu, EUDI) can now be presented
  from the VTA's vault. Its holder is the key's own `did:key` (`zDn…`), a
  derived P-256 key the VTA custodies.

  - `resolve_holder_keys` accepts a P-256 holder key: the `kb-jwt` signer is
    ES256 (raw r||s), the consent secret P-256.
  - `vta_vault::consent::holder_suite` fixes the Data Integrity suite by the
    holder key: `eddsa-jcs-2022` for Ed25519, `ecdsa-jcs-2019` for P-256. Consent
    receipts and DI presentations sign under it; `verify_proof` requires the
    suite the subject `did:key`'s type takes, never the one the proof names.

  This also fixes mdoc presentation, which signs its consent receipt with the
  P-256 device key: `consent::create` asked that key to sign `eddsa-jcs-2022`,
  which affinidi-data-integrity refuses, so no mdoc could be presented.

  CLAUDE.md's key policy names the holder-key exception alongside the
  foreign-protocol identity one.

- **vta**: Data rooms act as the member's persona DID, never the client's ([#2094](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2094))

In a data room a member is one DID: the invitation's subject, the identity on
  their MLS leaf, the subject of their VMC/VAC, the owner a host records, and the
  signer of every leaf their VTA narrows. That DID is now always a **persona** —
  a DID this VTA holds for the person in one of their trust contexts — and never
  the did:key of the interface client (pnm session, wallet extension, agent)
  that happens to be calling.

  One resolver, `operations::persona::persona_signing_key`, generalised from
  `room_host::owner_signing_key`, decides "a persona the caller may act as, and
  the key it signs with":

  - a did:webvh this VTA minted (webvh builds only): the caller acts in the
    DID's context (`has_context_access`, act_scope-based); the key is the first
    `assertionMethod` entry under the DID in its own published log whose public
    key is an active Ed25519 record of that same context;
  - a did:key: an active Ed25519 record with that key, in a context the caller
    acts in (super-admin for a context-less record).

  Anything else is `None`, indistinguishably for unknown DIDs and DIDs held in
  another context, so no refusal says whose personas live here. The VTA's own
  DID is not a persona (it is shared by every principal and would link their
  rooms); `rooms/owner/register` keeps accepting it as `ownerDid`, there only.

- **vta**: Rooms/owner/group/remove — remove a member from a sealed room's group from the owner's agent ([#2090](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2090))

The VTA now serves `rooms/owner/group/remove/0.1`, the mirror of
  `rooms/owner/group/add`, on the same remote-first machinery:

  - Item 1: `noGroup`, `notMember` and `ownLeaf` (the key holder's own leaf;
    an owner leaving hands the room on with rooms/owner/transfer). `ownLeaf`
    is answered before any host is contacted. No `admin` grant is
    `noAuthority`, before anything is built.
  - Items 2-3: the commit removing the leaf and the epoch link are built on a
    copy (`vti_rooms::sealed::SealedRoom::remove_member`, which already existed)
    and retained durably as the room's pending advance before anything is sent.
  - Items 4-5: `rooms/epoch/mint` (epoch, link, commit, the owner's `admin`
    presentation, reason) goes to the host; only an accepted advance replaces
    the live group. A refusal discards the pending removal (`hostRefused`, or
    `epochConflict` with `details.hostEpoch` on `nonSequential`); an unknown
    outcome keeps it (`hostUnreachable`).
  - Item 6: the next add or remove asks the host its epoch (`rooms/info`) and
    applies (host at the pending epoch), discards (host at the previous one) or
    discards and refuses `epochConflict` (anywhere else).

  One pending-advance slot per room (item 3). `room_groups::PendingAdd` becomes
  `PendingAdvance { kind: Admission | Removal, welcome: Option<_>, .. }`, stored
  at `room-advance:<room>` and claimed with an atomic insert-if-absent, so a
  second advance cannot be retained over a first. The admission-only row
  `room-add:<room>` is still read (its JSON deserialises with `kind`
  defaulting to `Admission`), settled like any other, and cleared with the
  slot; it is never written. `forget` clears the slot too. add and remove
  share `HostCall::{settle_pending, admin_presentation, advance}`, each with
  its own task's error codes, so a pending admission found at a removal is
  settled first and vice versa.

- **vta**: Rooms/owner/group/{create,add} — found a sealed room's group and admit members from the owner's agent ([#2088](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2088))

* feat(vta): rooms/owner/group/{create,add} — found a sealed room's group and admit members from the owner's agent

  A sealed room (`attributed`, `private`) cannot be written to until its MLS
  group exists, and the owner's half of a group — founding it, admitting a
  member — was library code only. The VTA now serves both owner tasks
  (trust-tasks-tf #763):

  - `rooms/owner/group/create/0.1` founds the group with the owner as its only
    leaf, at room epoch 1, the epoch a host records at registration. The gate
    is the one issuing the room's credentials uses — control of its signing
    key — checked by a new `keys::require_key_nameable` that applies
    `sign_payload`'s scope, status, context and caller-key-filter gates
    without signing anything. A room this VTA already holds a group for is
    refused `alreadyExists`, never replaced.
  - `rooms/owner/group/add/0.1` admits a member's KeyPackage, remote first:
    the add is built on a copy and kept as a pending admission
    (`room-add:<room>` in `room_groups`, the advanced group snapshot with its
    link, commit and Welcome) beside the untouched live group; the room is
    advanced at its host with `rooms/epoch/mint` (link, commit, the owner's
    `admin` presentation); only an accepted advance replaces the live group.
    A refusal (`hostRefused`, or `epochConflict` on `nonSequential`) discards
    it. An unknown outcome (`hostUnreachable`) KEEPS it, and the next admission
    asks the host its epoch (`rooms/info`) and applies or discards it first —
    a key holder cannot process its own commit from the wire, so the pending
    group is the only way to follow a host that did advance. The Welcome is
    returned for delivery to the newcomer's key holder, never sent to the host.
    The KeyPackage must identify `member` (`keyPackageInvalid` otherwise); a
    member already in the group is `alreadyMember`; no `admin` grant in the
    vault is `noAuthority`, before anything is built.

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



### Fixed

- **pnm**: Rooms and setup messages say what happened and print the fix ([#2126](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2126))

Three operator-facing messages from a live run.

  A sealed-room write at a superseded epoch (after `pnm rooms owner
  group-renew`, before the member applied the commit) printed a raw HTTP 400
  body. The VTC and room-host now refuse it with the declared
  `rooms/records/put:epochMismatch` (vti_rooms::blob_tasks::record_epoch_refused,
  checked before the store, which keeps its own check as the backstop), and
  pnm matches that code to say the room moved on and print
  `pnm rooms keys commit --room <room> --host <url> [--host-did <did>]` with
  the real values.

  A member removed from a sealed room was told "a commit has not been
  delivered" when reading a newer record. The VTA now records the removal
  (`room-removed/<room>/<persona>`) when it applies the commit that removed
  its member, clears it on a fresh join, and `rooms/keys/open` answers the
  declared `unknownEpoch` with `details.reason` `removed` or `notDelivered`
  (as `rooms/keys/file-key` already does). `pnm rooms get` tells a removed
  member so, without suggesting `keys commit`; a member who is only behind
  gets the catch-up command with the real values.

  `pnm setup continue` always ended with the `vta import-did` advice. It now
  authenticates as the phase-1 identity (which is also the cold start's
  rotation) and prints the advice only when the VTA refused it or could not
  be reached; on success it reports the rotated DID, which is also what the
  non-interactive JSON line now carries as `admin_did`.

- **vta**: Send a persona-signed room request on the binding whose sender is its signer ([#2125](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2125))

Two defects in `Outbound` transport selection, found in a live data-rooms
  run against a VTC on a mediator.

  1. `initiable_protocols` dropped TSP when it was not wired but never
     DIDComm. A REST-only VTA (`[messaging] kind = "skip"`) picked DIDComm
     for a VTC advertising DIDComm and HTTPS and failed "DIDComm messaging
     not initialized". DIDComm is now in this VTA's set only while the bridge
     holds a live mediator session, as TSP already was.

  2. A document signed by a member's persona went over DIDComm (or TSP)
     authenticated as the VTA's own DID, and the VTC refused it
     `identityMismatch`. That refusal is required: framework SPEC §4.8.1 and
     §7.2 item 6, `bindings/didcomm/0.2` §3 and `bindings/tsp/0.1` §3 make
     the in-band `issuer` a cross-check against the transport-authenticated
     sender. The HTTPS binding (0.3 §3) takes its transport sender only from
     an `Authorization` bearer, which `send_rest` never sends, so there the
     document's proof (VTI-OPS-020/021) is the whole authentication. A
     messaging transport is now in the set only when the DID it authenticates
     this VTA as is the document's `issuer`; a persona-signed document rides
     HTTPS, and a peer offering nothing usable gets the existing refusal
     naming both sets, with the reason. This also keeps the VTA's DID from
     reaching the host, as the rooms tasks intend.

  The VTC's `identityMismatch` check is unchanged. Every caller of
  `Outbound::send` (rooms owner register, group add/remove/renew, keys
  read/browse/backfill, webvh host) gets the same selection.

  Also removes the quickstart's "What does not work yet" bullet for it.

- **store**: Make VTA/VTC multi-step store writes atomic ([#2109](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2109))

* test(store): expose the local journal sequence number to atomicity tests

- **vta**: Room group state is per member (room, persona), so two personas on one VTA can share a room ([#2096](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2096))

One VTA serves several principals, and a person may hold several personas.
  Group state was keyed by room alone, so a VTA could hold only one member's
  group per room: with Alice (context alice) owning room R and Bob (context bob)
  admitted, Bob's rooms/keys/welcome failed with "this VTA already holds group
  state for room R". A family on one VTA, or a team on a company VTA, could not
  be in the same room.

  Everything the VTA keeps per room in `room_groups` is now keyed per member:
  `room-group/<roomId>/<persona>`, `room-kp/…`, `room-advance/…` and
  `room-roots/…` (DIDs carry no `/`, so the key is unambiguous; `Member::new`
  refuses anything that does). Consumed invitations stay keyed by credential id,
  which already names one subject.

  Which member a task acts as (`operations::room_member`):
  - key-package / welcome: the invitation's subject;
  - read / browse / backfill / owner anchor: the persona whose credentials are
    presented (`room_oracle::principal`), one resolution for both;
  - rooms/owner/group/*: the owner persona (`HostCall`), with noGroup / ownLeaf
    answered against the persona the caller holds the group as;
  - open / seal / file-key / commit / chain: exactly one persona the caller may
    act as holding the room, else Conflict "act from the context of the one you
    mean"; never the client DID;
  - list: every room held by a persona the caller may act as.
  A persona in a context the caller cannot act in is invisible: its group answers
  like a room nobody holds, and nothing of it is read, advanced or listed. Root
  memory is per member for the same reason. rooms/keys/commit now resolves its
  group this way (before, any authenticated caller reached the one group).

  rooms/keys/welcome answers the declared `rooms/keys/welcome:alreadyJoined` when
  the invitation's persona already holds the room's group; another persona on
  the VTA is no obstacle.

- **messaging**: Drop a `#response` no waiter took instead of answering it ([#1949](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1949)) ([#2095](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2095))

A reply that outlives its waiter (the messaging SDK fails pending requests
  when it reconnects at 80% of the token TTL, every 12 minutes for a 15-minute
  token) reached the VTC's DIDComm dispatcher as an ordinary request. The spine
  answered the `#response` with `unsupportedType`, the mediator refused to
  deliver that, and the pair repeated in the log every 12 minutes.

- **auth**: Logins complete behind a shared IP — per-step auth buckets, serialized challenge cap that evicts instead of refusing ([#2083](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2083))

* fix(auth)!: logins complete behind a shared IP — per-step auth buckets, serialized challenge cap that evicts instead of refusing

  Behind one address (a NAT gateway, an app host running many agents) logins
  could stop completing. A login is a challenge then an authenticate, both
  charged to one per-IP bucket: every token that refilled went to a new
  challenge, every authenticate was refused, and a client that started over
  added another pending challenge. At ten pending challenges the DID was
  refused until the cleanup sweep removed them, up to challenge_ttl plus
  session_cleanup_interval later, with a 400 a caller could not tell from a
  validation error.

  - vta-service: anonymous POST /trust-tasks is charged per step, chosen from
    the document's `type` (not the client-chosen header): auth/authenticate
    and auth/refresh each get their own per-IP bucket at the auth quota.
    `Limiter` gains `AuthAuthenticate` and `AuthRefresh` and becomes
    #[non_exhaustive] (breaking); 429s carry the new scopes
    `auth-authenticate` and `auth-refresh`.
  - vti-common: the per-DID cap counts only unexpired challenges
    (VTI-SES-003/005) and, at the cap, evicts the oldest outstanding challenge
    instead of refusing — the refusal only ever reached enrolled subjects, so
    it disclosed enrolment (VTI-SES-007). Listing, evicting and storing are
    serialized per DID. Pending challenges are indexed per DID instead of
    scanning every session. New `SessionStore::pending_challenges` (default
    `None`: a store that does not implement it keeps the count-and-refuse
    behaviour).
  - vta-sdk: auth_light retries a rate-limited authenticate with the challenge
    it already holds, until that challenge expires (at most 10 minutes), with
    jitter. Only the VTA's or VTC's own 429 is retried.

- **vta**: Rooms/owner/register signs rooms/create as the owner, so a VTC host accepts it ([#2086](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2086))

* fix(vta): rooms/owner/register signs rooms/create as the owner, so a VTC host accepts it

  `rooms/owner/register/0.1` had the VTA send `rooms/create` signed with its own
  DID (`{vta_did}#key-0`) while naming the caller as `ownerDid`. `rooms/create`
  is issued by its Owner, and every host — the VTC and room-host alike, through
  `vti_rooms::authz::authorize_create` — records as owner only the party whose
  proof is on the request. So every registration through the VTA was refused
  unless the owner was the VTA itself, and a VTC's rooms policy then judges
  creation against that signer, who must be a member of the community.

  The register specification says the key holder "speaks to the host as its
  principal" (actsAsSubject). It now does: the outbound `rooms/create` is
  issued and signed by the owner — `ownerDid`, or the caller when absent —
  through the gated key oracle as before.

  The owner must be a DID this agent holds the signing key for, in a context
  the caller acts in (`room_host::owner_signing_key`):

  - this agent's own DID: its `#key-0`, as before;
  - a did:webvh it minted: the caller must act in the DID's context; the
    method is the first `assertionMethod` entry of the DID's own stored log
    (no resolution) whose public key is an active Ed25519 record of that same
    context — matched by key bytes, so template DIDs that number their
    methods from #key-1 over records named #key-0 sign under the published id;
  - a did:key: an active record with that key in a context the caller acts in.

  Anything else is `permissionDenied`, worded the same whether the DID is
  unknown or held for another context, and saying to name an `ownerDid` this
  agent holds (a `pnm` session's did:key, held client-side, is not one). The
  oracle still re-checks the key when signing. A VTA with no DID of its own can
  now register rooms for owners it holds keys for.



## [0.60.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.59.0...vta-service-v0.60.0) — 2026-10-13


### Added

- **keys**: Serve keys/sign-jws and keys/sign-csr — a verifier key that never leaves the VTA ([#1988](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1988)) ([#2057](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2057))

Custody B for the OpenID4VP verifier, VTA side. A VTC signing request objects
  with a VTA-held key, or obtaining an EUDI access certificate for one, needs the
  VTA to produce a JWS or a PKCS#10 request; keys/sign cannot, since it frames
  caller bytes under the opaque signing domain.

  keys/sign-jws/0.1 (tt-tf #749): the VTA sets alg from the key (ES256 for P-256,
  EdDSA for Ed25519), refuses alg/crit/b64/jwk/jku/x5u, checks the registered
  header members' types and that an x5c's first certificate carries the named
  key, and builds the signing input itself (RFC 8785 header and payload;
  payloadBase64Url checked canonical; integers beyond 2^53 refused). The
  specification's example signing input and its digest are reproduced in a test.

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



## [0.59.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.58.0...vta-service-v0.59.0) — 2026-10-12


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



### Build & CI

- Trust-tasks-rs 0.30, affinidi-messaging-sdk 0.35 and affinidi-tdk 0.25 ([#2049](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2049))

Moves the Trust Task stack to trust-tasks-rs 0.30 (capability-client,
  https, didcomm, tsp and proof with it) and the Affinidi crates that move in
  lockstep with it (affinidi-tdk-rs #940): affinidi-messaging-sdk 0.35,
  affinidi-tdk 0.25, mediator-admin/tui 0.10 and test-mediator 0.21. One copy
  of each resolves; trust-tasks-rs 0.28 no longer appears in the graph.

  0.30 carries dtgwg-trust-tasks-tf #750, which makes the rooms/info and
  rooms/usage proofs REQUIRED. The interim DISPATCHED_WITHOUT_PROOF entry for
  rooms/info ([#2040](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2040)) and its skip in
  every_rooms_task_declares_the_proof_its_arm_requires are removed: the
  census now holds the VTC's rooms/info arm to the specification.



### Security

- **config**: Runtime config write-backs never write the boot-injected JWT key ([#2046](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2046))

Every runtime operation that persists configuration — `config/patch`, audit
  retention, `services {didcomm,webauthn} {enable,update,disable}` — wrote it
  back by serialising the whole in-memory `AppConfig`. On a hardened or
  KMS-backed VTA that includes `auth.jwt_signing_key`, which boot injects into
  memory precisely so it never reaches `config.toml`; the first such operation
  put it on disk. `VTA_AUTH_JWT_SIGNING_KEY` leaked the same way, replacing the
  file's own key with the environment's.



## [0.58.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.57.0...vta-service-v0.58.0) — 2026-10-11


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



### Fixed

- **tsp**: A relationship accept beaten by a concurrent one was answered, not lost ([#2041](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2041))

Two invites from one peer that arrive together are both recorded first, each
  leaving the pair InviteReceived. The first accept moves it to Bidirectional
  and the second is refused (invalid transition: SendAccept in state
  Bidirectional), which both the VTA and the VTC logged as "could not send a
  TSP relationship accept ... the peer sees no answer". The peer did get an
  answer: an accept for the same pair went out a moment earlier, and receiving
  any accept completes its side.

  Seen at gt-vta on 2026-10-11 against the browser wallet, whose mediator
  socket was being replaced in a loop (fixed in vta-browser-plugin #319), so
  its invites arrived in pairs.

  accept_refusal_is_benign (vti_common::relationship_store) decides it the way
  the SDK's invite_refusal_is_benign does: re-read the relationship state after
  the refusal rather than match the error text (R3.7). Bidirectional means the
  invite was answered and is logged at debug; anything else is a real failure
  and keeps the warning. Both services use the one helper.



## [0.57.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.56.0...vta-service-v0.57.0) — 2026-10-11


### Added

- **rooms**: Room files — file keys, STREAM sealing and rooms/keys/file-key ([#2017](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2017))

* feat(rooms): file keys, STREAM sealing and blob manifests in vti-rooms

  Adds vti_rooms::files, the construction rooms/_shared/0.1/blobs.schema.json FileManifest specifies (trust-tasks-tf #739): a per-file key, HKDF-SHA256 over the epoch storage key salted with the fileId and bound to the room and epoch; ChaCha20-Poly1305 STREAM segments whose nonce counts and whose associated data carries the final flag, so truncation, reordering and splicing fail to authenticate; one sealed segment per transfer chunk; the blob manifest and its BlobRef (sha2-256 over JCS); Padmé padding; and streaming sealer and opener that refuse a file whose plaintext digest is not the one its author signed. The manifest and digests build without the mls feature so a host can check them; the keyed half is behind mls with the rest of the member half. SealedRoom gains file_key_for_seal and file_key_for_open, walking the epoch chain as open_record does. Test vectors in vti-rooms/tests/fixtures/file-vectors.json.

- **vta**: External accounts — short-lived provider credentials with no inbound surface ([#2016](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2016))

* feat(vta): external-accounts capabilities and keyspaces

  Adds the two capabilities the external/* family (trust-tasks-tf #740) gates on: external-accounts-manage, derived by admin alone, and external-auth-use, derived by every role that holds sign (the account's binding, not the role, bounds a consumer). Both are non-additive members of the non-exhaustive Capability enum.

  Registers two keyspaces: external_accounts (settings, bindings, state) in BACKED_UP, and external_secrets (wrapped provider secrets) in EXCLUDED_FROM_BACKUP, so a portable password-protected backup is never a way to take a provider secret away. DID deletion: an account's binding names its consumer, so external_accounts blocks; external_secrets is unrelated.

  The device-binding Capability registry (device/_shared 0.2) does not list the two yet, so device listings carry them under ext until it does.

- Verify ES256 / ES256K SD-JWT-VCs from did:web and did:webvh issuers ([#1988](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1988)) ([#2010](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2010))

Credentials issued on the swiyu stack and the EUDI profiles could not be
  received or verified: the vault and the VTC verifier accepted only EdDSA,
  the vault only a `did:key` issuer, the shared resolver only a
  `publicKeyMultibase` key, and holder binding only an Ed25519 `cnf.jwk`.

  - `vta_sdk::jws` (new): compact-JWS verification over a resolved key —
    EdDSA, ES256 (P-256) and ES256K (secp256k1). The header's `alg` must be
    the one the resolved key's curve signs with, checked before the
    signature; `crit` is refused. `JwsKey::from_jwk` reads a `cnf.jwk`
    (refusing one that carries `d`), `did_key()` names a P-256 holder
    `did:key:zDn…` and a secp256k1 one `did:key:zQ3s…`.
    `sd_jwt_issuer_method` binds the issuer JWS `kid` to `iss`: a `did:key`
    issuer's own key whatever the fragment, any other DID must name its
    method with a DID-URL `kid` (VTI-CRD-002: the issuer is resolved, not
    guessed).
  - `TrustTaskVmResolver` reads a `publicKeyJwk` method (Ed25519, X25519,
    P-256, secp256k1) and a secp256k1 Multikey; PQC keys stay Multikey-only.
  - `vta-vault`: `receive_sd_jwt_vc` and `stored_claims` take the issuer
    resolver, so a `did:web` / `did:webvh` issuer resolves for
    `assertionMethod`. `receive` with `IssuerKey::None` resolves locally
    (`did:key` / `did:peer`); the VTA's issued-credential path passes its DID
    cache. A credential carrying an IETF `status.status_list` reference is
    stored `Unknown`, not `Valid`: no `statuslist+jwt` resolver exists yet, so
    its status cannot be read (VTI-CRD-012).
  - `vtc-service`: the SD-JWT-VC presentation verifier takes ES256 / ES256K
    issuers and P-256 / secp256k1 `cnf.jwk` holders.

- **vta-sdk**: Wallet sign-in with a trigger link: sign auth/oob grants, enrol UV keys, advertise TrustTaskHTTPS and SignInPortal ([#1997](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1997))

* feat(vta-sdk)!: sign auth/oob/grant for assertionMethod (VTI-KEY-106)

  Adds `auth/oob/grant` to `ATTESTATION_SLUGS`, so `vault/sign-trust-task`
  signs a wallet sign-in grant for `assertionMethod`: the grant ("let this
  browser key act as me at this origin until notAfter") is the approving
  DID's attestation, which the service relies on to open a session, and it
  verifies the grant against `assertionMethod` (sign-in trigger-link
  contract C5, base design §10).

  `auth/oob/identify` stays operational and is signed for `authentication`,
  as the service verifies it; the other `auth/oob` documents are not
  attestations either. Both are pinned in the classifier tests.



### Build & CI

- Trust-tasks-rs 0.28, affinidi-messaging-sdk 0.34 and affinidi-tdk 0.24 ([#2028](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2028))

Moves the workspace to trust-tasks-rs 0.28 (with capability-client, https,
  didcomm, tsp and proof) in lockstep with the Affinidi messaging crates built
  against it (affinidi-tdk-rs #933): affinidi-messaging-sdk 0.34, affinidi-tdk
  0.24, mediator-admin / mediator-tui 0.9 (pnm messaging console) and
  test-mediator 0.20. The lock holds one trust-tasks-rs, one trust-tasks-proof,
  one SDK and one tdk: `MediatorAcl` crosses the SDK's API, so a graph holding
  two trust-tasks-rs does not compile.

  0.28's one break, the rooms 0.1 `NOT_AUTHORIZED` constants withdrawn for the
  standard `permissionDenied` (trust-tasks-tf #743), touches nothing here: the
  room host already answers `permissionDenied`.

  It carries `DeclaredErrorCode::details_schema` / `check_details`
  (trust-tasks-tf #742), so the rooms/keys/file-key handler tests check
  `unknownEpoch` details against the schema the specification declares rather
  than a hand copy, and vta-service's jsonschema dev-dependency, which existed
  only for that copy, is dropped.

  Publishing a vta-sdk on SDK 0.34 / tdk 0.24 is step 2 of the crossing
  affinidi-tdk-rs's workspace-duplicates-allow.txt records; step 3 moves the
  mediator's vta-sdk requirement to it there.

- Trust-tasks-rs 0.27.8, with auth/oob on its generated types ([#2011](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2011))

* build: trust-tasks-rs 0.27.8 — auth/oob, room files and external accounts



### Fixed

- **auth**: Bound wallet sign-in sessions by the grant's notAfter across refresh ([#2026](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2026))

A wallet sign-in (`auth/oob/*`) grant carries `notAfter`, the latest
  moment the member approved the session for, and redeem reports it. The
  member-portal mint clamped only the first window to it — the comment
  "refreshing cannot extend it" was false: `handle_refresh` reset both
  expiries to now + the full TTL on every rotation, so a session approved
  for an hour could be renewed indefinitely. The console session minted by
  wallet sign-in (`mint_admin_cookie_session`, #2014) ignored `notAfter`
  entirely, and reported the refresh deadline as `notAfter`.

- **vta**: Check an extension passkey's rpIdHash against its chrome-extension:// origin ([#2020](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2020))

Chrome requires an extension to pass its bare runtime id as rp.id but
  signs the assertion over SHA-256("chrome-extension://<id>"), so every
  browser-plugin grant was refused with oobUvInvalid ("authenticatorData.rpIdHash
  does not match expected rp_id"). Verify an extension passkey against its
  origin; web passkeys and stored enrolments are unchanged.



### Performance

- **vta-service**: Multi-core REST and direct vsock inbound, failing closed ([#2005](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2005))

* perf(vta-service): serve REST on one worker per CPU

  The REST server ran on its own current-thread tokio runtime, so every REST
  handler shared one thread and the VTA could use at most one CPU however
  many it had. In a Nitro enclave this showed as a 2-vCPU enclave half idle at
  its ceiling (47%/62% per vCPU), with storage replies waiting for that one
  thread to poll them.

  With more than one CPU the REST runtime is now multi-threaded, one worker
  per CPU. With one CPU it stays current-thread: a multi-threaded runtime was
  measurably worse there (1-vCPU enclave at 220 keys/sign per second: 463
  errors against 2).

  Measured alone on c6g.4xlarge with a 2-vCPU enclave, in builds with extra
  timing logging and an audit-key cache not in this series: at 320/s p95
  840 -> 71 ms. With this series as it stands, c6g.4xlarge saturates at about
  345/s with a 2-vCPU enclave and about 380 to 400/s with a 4-vCPU enclave.

  Review note: handlers that interleaved only at await points now also run in
  parallel. Existing non-atomic read-modify-write sequences were already racy
  across await points; this makes those races more likely.

- **vta-service**: Fewer storage reads per keys/sign without widening key custody ([#2001](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2001))

* perf(vta-service): read the caller's ACL entry once per keys/sign

  sign_payload read the caller's ACL entry twice: once for the sign
  capability (gate 0) and again for the allowed-keys filter (gate 4). The
  entry from gate 0 is now passed to gate 4, which reads it itself only when
  gate 0 did not run (protocol-defined signing input). Both gates still run,
  in the same order, and now see the same version of the entry.

  One storage round trip fewer per keys/sign.



## [0.56.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.55.0...vta-service-v0.56.0) — 2026-10-06


### Fixed

- **messaging**: A receive leg that stops delivering is reconnected, and the SDK alone deletes frames we cannot unpack ([#1979](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1979))

Adopt affinidi-messaging-sdk 0.33.2 and affinidi-messaging-delivery 0.1.20
  (affinidi-tdk-rs #927).



## [0.55.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.54.0...vta-service-v0.55.0) — 2026-10-06


### Fixed

- **messaging**: A node that stops collecting its inbox is noticed, and its peers stop paying for it ([#1978](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1978))

* fix(messaging)!: a node that stops collecting its inbox is noticed, and its peers stop paying for it

  A message waits in its recipient's mediator inbox until the recipient deletes
  it, and while it waits it counts against its sender's per-peer quota
  (`limits.queue.peer`, 50). On 2026-10-05 two OpenVTC admin sessions stopped
  collecting: 49 VTA replies queued for each, and every further reply was refused
  `503 e.p.limits.queue.peer` while the VTA logged a bare "failed to send TSP
  reply" every 30 s. Sends worked; nothing came back. This makes that state
  visible from both ends and stops the stack making it worse. It needs nothing
  from an unreleased affinidi-tdk-rs.

- **vtc**: Handle inbound messages concurrently, so a bind's bridge reply is read ([#1973](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1973))

The VTC's messaging loop awaited each inbound frame's handler before
  reading the next. An operation that arrives by messaging and then waits
  on a messaging reply therefore waited on itself: `cnm git namespace
  bind` over TSP sends the bridge a beginBind job and waits up to 30 s for
  the answer, which arrives on the same stream and is not read until the
  handler gives up. Observed live: the bridge answered in ~20 ms, the
  mediator relayed it in 0-1 ms, and the VTC read it 30.1 s after the
  request — "TSP reply had no waiter" — while cnm reported "the bridge did
  not answer". Any inline bridge job reached over DIDComm or TSP is hit the
  same way.

  The loop now spawns each frame's handler, bounded at 32 in flight, as
  the VTA's inbound loop has since the same defect was fixed there. Per-
  sender ordering is kept where TSP needs it (a relationship-control frame
  is a barrier for its sender's later traffic, Keyring VTI-43): SenderOrder
  moves from vta-service to vti-common so both nodes share it, and
  vta-service re-exports it at its old path.

  The reader is factored into run_inbound_loop so it can be tested: a
  handler that waits on a later frame completes (it hangs, and the test
  fails at its 5 s bound, with the loop made serial again), and an invite
  is still handled before its sender's following task.



## [0.54.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.53.1...vta-service-v0.54.0) — 2026-10-05


### Added

- **keys**: Serve keys/sign-sshsig — git commit signing without key export ([#1957](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1957))

did-git-sign exported its persona's key with keys/export-secret on every
  commit, because keys/sign cannot produce an SSHSIG signature: it frames
  caller bytes under the opaque-signing domain tag (VTI-VTA-003/007), which
  is the point of that hardening.

  keys/sign-sshsig/0.1 (trust-tasks-tf #732, trust-tasks-rs 0.27.6) takes a
  digest, a namespace and a hash algorithm. The VTA builds the
  PROTOCOL.sshsig signed data itself and signs it as ProtocolDefined, so the
  signature verifies as an SSHSIG statement in that namespace and as nothing
  else. It is gated on a new constrained capability under VTI-VTA-007,
  `sign-sshsig` (registered upstream as signSshsig), derived wherever `sign`
  is; `sign` is accepted in its place, and an entry narrowed to sign-sshsig
  alone cannot reach the generic oracle. Scope, the context signing policy
  and its daily quota apply through the same chokepoint as keys/sign, and
  the success is audited once as keys.sign-sshsig with the namespace and
  digest. The spec's declared codes are rendered: keys:invalidArgument for a
  digest of the wrong length or an algorithm the key cannot perform,
  keys/sign-sshsig:failedPrecondition for an inactive key.



## [0.53.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.53.0...vta-service-v0.53.1) — 2026-10-04


## [0.53.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.52.0...vta-service-v0.53.0) — 2026-10-04


### Added

- **vtc**: Trust-tasks 0.27 — cooling-off actions, the reduction-pending notice, offline-write records, and approver-device approvals ([#1922](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1922))

trust-tasks-rs 0.27.1 (trust-tasks-tf #719) specifies what the action list's
  A2 phase had to express by workaround. This adopts it.

  - trust-tasks-rs and its sibling crates move to 0.27.1, in lockstep with the
    TDK release built on it: affinidi-tdk 0.23, affinidi-messaging-sdk 0.33,
    affinidi-messaging-test-mediator 0.18 (mediator 0.37), and
    affinidi-messaging-mediator-{admin,tui} 0.8. The graph holds one
    trust-tasks-rs (and one trust-tasks-proof), so the mediator `MediatorAcl` is
    one type and no bridge is needed. 0.27.0's typed git-ns
    `ActivityItem.source` needed no change: the VTC builds that response from
    JSON, and its wire is unchanged.
  - `vtc/admin/actions/{list,show,cancel,acknowledge}/0.2` are served beside 0.1.
    At 0.2 a cooling-off (VTI-APV-019) is category `coolingOff` with `landsAt`
    and `cancellableBy: requester`, no threshold, expiry or approvers remaining,
    closes `landedAfterCoolingOff`, and its subject sees it as `callerRole:
    subject` in `all` and `history`, never `waitingForMe`. 0.1 keeps answering
    as before (`ext["org.openvtc"].coolingOff`, `thresholdMet`). A parked
    operation's next step expects show/0.2. vtc-client, cnm and the console use
    0.2; cnm and the console count down to `landsAt`.
  - A reduction parked for its cooling-off sends the subject
    `vtc/members/authority-reduction-pending-notice/0.1` (durable push). The
    landing still sends the authority-reduced notice (`unopposed`); a cancelled
    one reduces and sends nothing more. Landing never waits on delivery.
  - An operator's offline write (VTI-VTC-023), the emergency bootstrap
    included, is raised with `typeUri` the record type
    `vtc/operator/offline-write/0.1` and the record `{command, dids, host, at}`
    as payload, replacing the URN placeholder and four per-command templates
    with one pinned template. The emergency marker now records the recovery DID
    and the administrators it wiped. A document of the record type answers
    `unsupportedType`; the manifest census lists it as embedded-only.
  - The console approves with the admin's approver device through the plugin's
    `approveDecision` (vta-browser-plugin #293): the device signs a
    decision-purpose statement over the per-approver salted wire digest, and
    the wallet signs `task-consent/decision/0.2` carrying it as `approverSigned`
    evidence. Precedence: approver device, passkey, wallet signature alone,
    then the `cnm consent approve` guidance.
  - A crash between a `policy/upsert` revision write and its effect marker was
    reconciled `failed` although the revision existed, because the upsert moves
    no state pin (CLAUDE.md R2.1). An executing action's revision is now stored
    under an id derived from the action and execution
    (`admin_actions::policy_revision_id`), so the row is its own evidence.



## [0.52.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.51.1...vta-service-v0.52.0) — 2026-10-02


## [0.51.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.51.0...vta-service-v0.51.1) — 2026-10-02


## [0.51.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.50.0...vta-service-v0.51.0) — 2026-10-02


## [0.50.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.49.0...vta-service-v0.50.0) — 2026-10-02


### Fixed

- A TSP reply reaches a sender on another mediator ([#1894](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1894))

Both the VTC (`handle_tsp`) and the VTA (`handle_tsp` → `send_to`) answered
  an inbound TSP Trust Task by routing `[own_mediator, sender]`. That ends at a
  mediator that does not host a sender on another one, which refuses it. The
  request arrived and the answer never did. In the field: an OpenVTC persona
  on ic3-mediator joined a VTC on cpunks-mediator, the admin approved it, and
  the persona stayed Pending. Its submit receipt and every
  `join-requests/status` poll reply were refused at the VTC's mediator. #405
  fixed the same failure in the other direction.



### Chore

- **deps**: Affinidi-messaging-test-mediator 0.17 ([#1896](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1896))

test-mediator 0.17 / mediator 0.36 (affinidi-tdk-rs #920) are the releases on
  vta-sdk ^0.61, the line this workspace publishes. vta-service and vtc-service
  expose the test mediator to external consumers behind an optional feature, so
  the requirement is part of what they publish: breaking for those crates.



## [0.49.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.48.0...vta-service-v0.49.0) — 2026-10-01


## [0.48.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.47.1...vta-service-v0.48.0) — 2026-10-01


### Fixed

- Take affinidi-messaging-sdk 0.31.1; the SDK routes a cross-mediator invite itself ([#1880](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1880))

affinidi-messaging-sdk 0.31.1 (affinidi-tdk-rs #913) routes a TSP
  relationship invite to a peer on another mediator through the mediator the
  peer's DID document names, and keeps a Delivery-Request-collected message's
  own id so a reply threads to it (VTI-49). The workspace floor moves to
  0.31.1, because ^0.31 resolving 0.31.0 would bring the cross-mediator
  refusal back.

  So the set_peer_mediator half of vti_common::tsp_route ([#1873](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1873)) is gone. It
  recorded the same DID-document mediator the SDK now reads.
  tsp_route::send_reestablishing stays: the SDK's own sends the payload along
  the route it is given, and [our_mediator, peer] cannot reach a peer on
  another mediator. vti_56_a_cold_relationship_with_a_cross_mediator_peer_forms
  now uses peers that name their mediator by DID, as a VTI-provisioned DID
  does, and holds both halves.

- **vta**: Mnemonic export on a DID-less VTA, and a CLI to open the bundle ([#1878](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1878))

* fix(vta-service,pnm-cli): mnemonic export on a DID-less VTA, and a CLI to open the bundle

  A TEE VTA can hold first-boot entropy (the export window active) before it
  has a DID: tee.kms.vta_did_template unset, or auto-generation still
  pending/failed-non-fatally. signed_by_the_caller already refuses the
  export then (no DID to bind the request's `recipient` to, and the spec
  requires `recipient` present and naming the recipient's own DID on both
  channel paths) — but the refusal pointed operators at `vta setup`, which
  doesn't apply to vta-enclave (built without the `setup` feature, the only
  binary with a mnemonic guard). Point at the real remedy instead, and add
  tests proving the refusal on either path leaves the window unspent.

  Add `pnm vta mnemonic open <bundle>` to decrypt a sealed
  mnemonic-export bundle locally: refuses any non-SeedMnemonic payload,
  prints the words to the terminal only, consumes the local request
  secret on success, and writes to a file only when `--out` is passed
  explicitly (0600, via the existing write_secret_export helper).

- Build clean on rustc 1.99 (CI) without raising the 1.95 MSRV ([#1877](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1877))

CI picked up rustc 1.99.0 (2026-09-28) and builds with -D warnings, so two
  new lints failed Clippy and Test (VTC) on every PR:

  - Atomic*::fetch_update is deprecated in favour of try_update, which is
    newer than the workspace rust-version (1.95.0). The two call sites
    (vta-service test_support, vtc-service member_count_dec) keep
    fetch_update under a statement-level #[allow(deprecated)].
  - clippy needless_borrows_for_generic_args in vtc-service messaging:
    .map(&absolutize) -> .map(absolutize).

  cargo +1.99.0 clippy --workspace --all-targets -D warnings is clean.

- A TSP relationship can be started with a peer on another mediator (VTI-56) ([#1873](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1873))

A node that starts a TSP relationship with a peer on another mediator had
  its invite refused by its own mediator (403 e.p.direct_delivery.denied,
  "must be relayed through a routing envelope"), every attempt. The SDK
  routes a control message across mediators only when it already knows the
  peer's mediator, learned from a routed invite from the peer or set with
  set_peer_mediator. An initiator has neither, and nothing here set it. That
  is why the Farm VTC's TSP push to a member on the other mediator never left
  its own mediator and fell back to DIDComm an hour later. The existing
  cross-mediator tests pre-form the relationship (relate_directly), so they
  never sent an invite.

- Keyring findings round — proof sets, verify-as-received, VTC delivery (VTI-44, VTI-45, VTI-50, VTI-56) ([#1868](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1868))

* fix(vta-cli-common): opening a bundle to inspect it keeps the request seed

  pnm, cnm and vta `bootstrap open` consumed the single-use request seed
  right after decrypting, even when they wrote nothing. The seed is the only
  key that opens the bundle, so inspecting a template bundle destroyed the
  integration's keys, and cnm's own follow-up hint (`cnm auth login
  --credential-bundle`) could never succeed (VTI-53).

  Inspection now opens with the seed kept and says where it is. pnm consumes
  it only after a successful --out write, so a refused bundle no longer costs
  a fresh request cycle either. open_armored_bundle_keeping_secret and
  consume_request_secret are now public.



## [0.47.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.47.0...vta-service-v0.47.1) — 2026-10-01


## [0.47.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.46.0...vta-service-v0.47.0) — 2026-09-30


### Added

- **vta-service**: Retire superseded REST routes; pre-session auth moves to Trust Tasks ([#1858](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1858))

* feat(vta-service)!: retire superseded REST routes; auth family moves to Trust Tasks

  Deletes the ~56 REST routes `deprecation::SUPERSEDED` marked as superseded
  by a Trust Task (acl, audit, config, contexts, did_templates, keys, webvh
  servers/dids, POST /vta/restart, the /api/trust-tasks alt spelling) and the
  always-403 POST /attestation/mnemonic stub. The REST-route half of
  `deprecation.rs` (the SUPERSEDED table, mark_superseded middleware) is
  removed now that it's empty; the unrelated SUPERSEDED_TASKS (Trust-Task URI
  supersession) table is untouched.

  Pre-session auth (auth/challenge/0.1, auth/authenticate/{0.2,0.3},
  auth/refresh/0.2) moves onto `/trust-tasks`, dispatched by a new
  family-owned bypass (`trust_tasks::auth::owns`/`dispatch_pre_session`) that
  runs ahead of the ACL-gated pipeline on all three transports (REST,
  DIDComm, TSP) — mirroring affinidi-webvh-service's `trust_tasks_auth`
  pattern. The document's own proof (required on authenticate, absent on
  challenge/refresh) is the whole of the authority these four carry, so
  there is no session and no ACL pre-filter to apply. authenticate/refresh
  0.1 are retired outright (this is a test deployment); 0.2/0.3 add
  sessionKey and delegation fields this VTA declines with a typed refusal
  rather than silently ignoring.

  Kept as tested REST_EXCEPTIONS: POST /bootstrap/request, GET+POST
  /backup/blob/{bundle_id}, GET /openapi.json, GET /attestation/mnemonic,
  GET /metrics.

  Client-side (vta-sdk, vta-mobile-core) callers move onto the Trust-Task
  form; cnm-cli/pnm-cli/vta-mcp needed no changes (already Trust-Task only).

- DTG Credentials v1 — role VACs, vetted/1 and witnessed/1 statements, IDVCs, issuerScope ([#1859](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1859))

* feat(vta-sdk)!: vetting statements are vetted/1 VSCs; role credentials are VACs

  Conform the SDK's vetting artifacts to the DTG Credentials Core
  Specification (v1 context, `issuerScope`) and the DTG VSC predicate
  registry, following the regenerated vetting specifications
  (dtgwg-trust-tasks-tf feat/dtg-vsc-conformance).

  Vetting Statement (vetting/session/0.1): no longer an
  EndorsementCredential. `sign_statement` builds a StatementCredential with
  `new_vetted_vsc` under `https://registry.trustoverip.org/dtg/vsc/vetted/1`;
  the body is `credentialSubject.object.value`, with no `type` member.
  `taskContext` and `taskDigestMultibase` are both read from the
  `vetting/session` document, which `StatementDraft::session` now carries
  in place of `task_context`, and `StatementDraft::issuer_scope` is
  `directed` or `public` (pairwise is refused by the profile).
  `verify_statement` parses through `dtg-credentials`, so the v1 context,
  the one-subtype rule and the profile are checked by the code that issues
  them; `VerifiedVettingStatement::check_against_session` binds a statement
  to the session document by id and task digest.

  - `IdentityVettingEndorsement` -> `VettedObjectValue` (no `type`; digests
    and commitment must be base58btc, as the registry schema requires).
  - `IDENTITY_VETTING_ENDORSEMENT_TYPE` -> `VETTED_PREDICATE`.
  - `VerifiedVettingStatement::endorsement()` -> `value()`; new
    `issuer_scope()`, `task_digest_multibase()`.

  Vetter role credential (vtc/vetting/vetters/grant/0.1, vetting/request/0.1):
  a community-issued VAC, `issuerScope` public, `authority` { scope:
  <community DID>, actions: ["role:vetter"], maxAttenuation: 0 }.
  `eligibility::community_role` -> `community_roles`, returning every
  `role:<name>` of a VAC the community issued in its own scope with no
  parent; `verify_eligibility_vp` parses the VAC strictly and refuses a
  non-public scope or an attenuation.

  - `COMMUNITY_ROLE_ENDORSEMENT_TYPE` removed; new `ROLE_ACTION_PREFIX`,
    `VETTER_ROLE_ACTION`, `role_action`, `role_of_action`.
  - `protocols::members::ENDORSEMENT_CREDENTIAL_TYPE` removed; new
    `AUTHORITY_CREDENTIAL_TYPE` and `STATEMENT_CREDENTIAL_TYPE`.
  - `VerdictWith::role_vec` -> `role_vac` (wire `roleVac`).



### Fixed

- **vta-service**: Passkey-only step-up once a subject has enrolled one ([#1854](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1854))

A subject with an enrolled passkey verification method must complete
  step-up with a WebAuthn assertion only: mint no longer offers the
  did-signed gate for such an approver, and handle_approve_response
  refuses a did-signed (or evidence-absent) approve-response for one
  with noGate, even if a stale client sends it anyway. A subject with no
  passkey keeps the original did-signed-or-webauthn offer.

  Passkey enrolment also clears any elevation the subject reached
  without a passkey, so a stepped-up session from before enrolment can't
  outlive the switch to passkey-only.

  Along the way, wires the webauthn step-up gate's credential-id lookup
  to the enrolled DID's local WebVH document instead of the
  still-stubbed generic resolver enumeration, which otherwise made every
  webauthn step-up approve-response fail closed.

- **vta-service, vta-backup**: Build when vta-config's tee feature is unified in ([#1853](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1853))

AppConfig.tee exists whenever vta-config/tee is on, which vta-tee turns
  on. vta-service and vta-backup gated their AppConfig literals on their
  own tee feature, so any build that unified vta-tee with a non-tee
  vta-service or vta-backup failed with a missing field. Always enable
  vta-config/tee in both (it only adds the field and its types) and set
  the field unconditionally; TEE behaviour stays behind each crate's own
  tee feature.



## [0.46.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.45.1...vta-service-v0.46.0) — 2026-09-30


### Added

- **vta**: Vta contexts update --clear-did, offline ([#1830](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1830))

The offline binary's `contexts update` could set a DID but not clear one,
  the one CLI left behind by #1828. `--clear-did` conflicts with `--did`
  and clears through update_context_did(None), as pnm's does.

- **vta**: Clear a context's DID with vta/contexts/update-did/1.1 ([#1828](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1828))

* feat(vta): clear a context's DID with vta/contexts/update-did/1.1

  Once a context had a DID it could be replaced but never removed:
  update-did/1.0 requires a non-empty `did`, and contexts/update only sets
  one. `webvh/dids/delete` refuses a DID a context still acts as and says
  "reassign it first", so a context's last DID could not be retired short
  of assigning another the operator did not want.

  Serve update-did/1.1 (trust-tasks `feat(vta/contexts/update-did): 1.1`)
  beside 1.0 through one handler. `did: null` clears — the record comes
  back with `did` absent, and clearing a context with no DID succeeds. A
  string `did` must be a DID; 1.1 is parsed into the generated
  `update_did::v1_1::Payload`, whose `PayloadDid` holds the pattern, and
  1.0 keeps its original body. 1.0 is listed as superseded by 1.1, and the
  legacy `PUT /contexts/{id}/did` now names 1.1 as its successor.

  - vta-sdk: `TASK_CONTEXTS_UPDATE_DID_1_1` (retry-safe);
    `update_context_did` sends 1.1; new `clear_context_did`.
  - pnm / cnm: `contexts update-did <id> --clear`, and
    `contexts update <id> --clear-did` (conflicts with `--did`), both on
    update-did so a context admin can do it.
  - The delete blocker offers both fixes and names update-did rather than
    contexts/update (super-admin only); its text also carried a run of
    literal spaces from an unjoined line wrap.

  Needs a trust-tasks-rs release carrying update_did::v1_1; see the TODO
  on the floor in Cargo.toml.

- **trust-tasks**: Advertise the acceptance window over trust-task-discovery 0.3 (VTI-TRN-047) ([#1817](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1817))

Both VTI node types refuse a document more than ten minutes (plus 60 s of
  skew) past its issuedAt (VTI-OPS-024). A sender holding a document before
  delivery has to know that window to decide when to issue a new attempt
  instead, and until now the only way to know it was to share the constant.
  trust-task-discovery/0.3 (trust-tasks #677, trust-tasks-rs 0.24.4) lets a
  responder state it.

  - Raise the trust-tasks-rs floor to 0.24.4, the first release carrying
    discovery 0.3, and trust-tasks-capability-client with it. Only those two
    lockfile entries move.
  - vti-common: `trust_task::acceptance::AcceptanceWindow` and
    `VTI_ACCEPTANCE_WINDOW` (ACCEPTANCE_WINDOW + DEFAULT_SKEW). This is the one
    value the consumers apply (`freshness_policy()`), the responders advertise
    (`advertised()`, rounded down so it is never wider, VTI-TRN-047), and the
    push engine judges staleness by (`past_max_age`, `refuses`).
    `trust_task::discovery` has the pattern grammar and the 0.1/0.3 response
    builders, so both nodes answer the same way.
  - VTA: serves trust-task-discovery/0.3 next to 0.1, answering each in the
    version it was asked. The window goes at response level, since the VTA
    applies one window to everything it dispatches. The 0.1 frameworkVersion was
    "0.2", a stale copy of the framework crate's default. It is now "0.6",
    the MAJOR.MINOR of the 0.6.0 that 0.3 writes, so one responder no longer
    names two framework releases.
  - VTC: serves trust-task-discovery/0.3 for the first time. It answers
    identified callers only, as the VTA does, and lists the routing table itself
    (DISPATCHED_URIS plus the rooms and git-ns registrations).
  - Registrations: TASK_TRUST_TASK_DISCOVERY_0_3 in vta_sdk::trust_tasks and
    its task list, ReadOnly in retry_safety, the VTA dispatch table and its
    conformance witness (built from the real builder, not a literal), and the
    VTC DISPATCHED_URIS and its declared-URI census.
  - Push engine (VTI-TRN-045): its two staleness predicates now read
    VTI_ACCEPTANCE_WINDOW, the same value the nodes advertise, where before
    they combined two separate constants. It still reads no advertised window.
    A lookup would be a request/reply exchange, and every push is one-way.
    None of the recipients (approvers' devices, wallets, requesters) serves
    discovery. The window only matters when the recipient cannot answer. The
    engine never sees an `expired` refusal, so 0.3's "re-ask after an
    unexpected refusal" would have no trigger. The module docs and
    docs/05-design-notes/retry-and-idempotency.md say so. What remains of the
    spec's divergence F.3 is the producer side only.



### Fixed

- **vta**: Provision mediator ACL during DIDComm enable and update ([#1843](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1843))


## [0.45.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.45.0...vta-service-v0.45.1) — 2026-09-28


### Added

- **vta**: Re-invite an idle TSP relationship alongside the request, and stamp activity on every reply ([#1816](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1816))

The sender only learns that a peer lost its half of a TSP relationship when its
  reply window expires (§7.2.2 drops silently, and design note C2 rules out a
  signal back), so the first request after such a loss always cost a full 30s
  before D6 recovered it. The browser wallet timed out a DID creation at 30s while
  the VTA's recovered answer arrived at 30.07s.

- **vta**: List, reset and delete TSP relationships offline ([#1812](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1812))

TSP relationship state is per endpoint and persisted in the encrypted
  `relationships` keyspace, so neither restarting the VTA nor wiping the mediator
  clears it, and there was no way to clear this VTA's half. Adds:

    vta tsp-relationships list
    vta tsp-relationships reset  --peer <did> [--our <vid>]
    vta tsp-relationships delete --peer <did> [--our <vid>] | --all [--yes]

  Reset is the D4 stale-half reset (`None` plus cleared thread digests; the
  capability cache is kept), so the next send re-invites. Delete is the D5
  eviction's `forget`. `--all` also removes half-formed records, which D9's
  enumeration cannot see, and only reports without `--yes`. The keyspace is
  opened through `CliStore`, so it decrypts under hardened configuration. `reset`
  and `delete` are refused on a sealed VTA; `list` is not. Built only with the
  `tsp` feature. All reads and writes go through the SDK's
  `PersistentRelationshipStore`.



### Fixed

- **provision**: A setup DID granted without a hand-off is told to re-grant, not to shorten an expiry ([#1813](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1813))

Online `vtc setup` (and any setup whose ephemeral is the authenticated
  caller) rolls the setup DID over to a permanent long-term admin. That rollover
  is allowed only through the granter's one-time hand-off marker (VTI-ACL-054,
  `--admin-handoff` / `--handoff`), and every printed setup command carries it.
  When the entry was granted without it, provision-integration fell through to
  an ordinary grant and #1738's VTI-ACL-053 bound refused it with "your entry
  expires at …, so you cannot write a permanent one — give it an expiry no later
  than yours". That points the operator at the wrong remedy: the successor must
  be permanent, and what is missing is the marker, which can only be set when
  the entry is created (VTI-ACL-055).

  The refusal is now specific: it names the missing hand-off and prints the
  re-grant (`pnm acl delete --did <setup-did>` then `pnm acl create … --expires
  1h --handoff`, with the entry's own scope derived through `act_scope`). It
  refuses exactly what VTI-ACL-053 already refused, before anything is minted;
  nothing is newly allowed.

- **pnm**: The persona-holder hint prints a pnm acl update that runs ([#1811](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1811))

The persona refusal and `pnm persona --help` both told operators to run
  `pnm acl update --did <did> --capabilities persona-holder`. `acl update`
  takes the entry's DID as a positional argument and has no `--did` flag, so
  the command offered as the fix failed to parse.

  Both now print `pnm acl update <did> --capabilities persona-holder`. A new
  test parses that form and checks that the `--did` form is rejected, so a
  change to the arguments fails in CI rather than for an operator.



## [0.45.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.44.0...vta-service-v0.45.0) — 2026-09-27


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

- **vta-service**: Remove the unused /cache and /acl/swap routes ([#1786](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1786))

* feat(vta-service)!: remove the unused /cache and /acl/swap routes

  Two REST routes with no client left, removed under the rule that every remote
  API is a transport-agnostic Trust Task.

  - `GET|PUT|DELETE /cache/{key}`: a per-DID key-value store nothing in the
    workspace, the CLIs or the browser clients called, and with no Trust Task.
    The route, `operations::cache`, `AppState::cache_ks` and the `cache`
    keyspace go with it (it was never backed up; no restore reads it).
  - `POST /acl/swap`: self-service key rotation is `acl/swap-key/0.1`, which
    the SDK already sends on every transport (`swap_acl_for`).

- **sdk**: Remove the last legacy backup and webvh surfaces; realign-keys is a Trust Task ([#1783](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1783))

* feat!: remove the last legacy backup and webvh surfaces; realign-keys is a Trust Task

  Every remote API is a spine-dispatched Trust Task over TSP, DIDComm and
  HTTPS. What was left off the spine on these two surfaces was deprecated,
  and most of it could no longer succeed anywhere. Test deployments carry no
  compat, so it is deleted rather than refused.

  Backup
  - SDK `backup_export`, `backup_import`, `backup_import_with` (deprecated
    since 0.21.3 / 0.49.0), the `backup-management/1.0` message constants, and
    `ExportRequest` / `ImportRequest`.
  - `pnm backup {export,import} --use-rest-legacy`. It could not work on any
    transport: the VTA answered 403 over REST (VTI-VTA-003), and the SDK's
    `rpc` refuses DIDComm and TSP. Its doc said "works only over DIDComm".
  - The VTA's `POST /backup/{export,import}` and the VTC's
    `POST /v1/backup/{export,import}`, which only ever answered 403. A backup
    is the `vta/backup/*` (VTA) or `vtc/backup/export` + `backup/*` (VTC) Trust
    Tasks, over an end-to-end transport only; that policy is unchanged.

  webvh
  - SDK `update_did_webvh` / `rotate_did_webvh_keys` (the `(context, scid)`
    forms, deprecated since 0.20.32) and their message constants. The by-DID
    `update_did_webvh_by_did` / `rotate_did_webvh_keys_by_did` are the only
    forms.
  - The VTA's `POST /contexts/{ctx}/dids/{scid}/{update,rotate-keys}` and
    `POST /webvh/dids/{did}/realign-keys`.
  - `realign_did_webvh_keys` was REST-only "deliberately". The reason was out of
    date: the VTA already dispatched `webvh/dids/realign-keys/1.0`. The SDK now
    sends the task, so `pnm did-mgmt dids realign-keys` works over TSP and
    DIDComm too.

  Tests
  - The REST behaviour tests for update and rotate (metadata-only update,
    document update, rotate, unknown DID, invalid document) are ported to
    `/trust-tasks`. The removed routes are held gone.
  - The webvh REST-parity consent test is dropped. The Trust Task consent path
    it compared against is covered by the rest of `delegated_consent_e2e`.
  - `mock_vta` drives the by-DID update.

- Provision-integration is one Trust Task over TSP, DIDComm or HTTPS ([#1785](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1785))
- **services**: Service management is Trust Tasks only, over any transport ([#1782](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1782))

* feat(services)!: service management is Trust Tasks only, over any transport

  `pnm services …` (and every SDK caller) reached the VTA's service management
  through bespoke REST routes — twenty `/services/*` plus `/mediators/*` — via
  `VtaClient::rpc`, whose DIDComm and TSP arms answered `UnsupportedTransport`.
  So the whole surface worked only over REST, although the VTA already served the
  `vta/services/*` Trust Tasks. Under the rule that every remote API is a
  spine-dispatched Trust Task reachable over TSP, DIDComm and HTTPS, the SDK now
  dispatches the tasks and the REST routes are removed.

  Spec gaps closed first (trustoverip/dtgwg-trust-tasks-tf#656, trust-tasks-rs
  0.23.3):
  - `vta/services/report/0.1` — the mediator-attribution report had no task.
    Operator-only, request proof REQUIRED: it is a contact log of other parties'
    DIDs. Served from the telemetry sink; `since` after `until` is the declared
    `invalidWindow`.
  - `vta/services/update/1.1` — adds `drainTtlSecs` for the mediated transports.
    The REST route and `pnm services didcomm update --drain-ttl` carried an
    operator-chosen drain; 1.0 could not, so moving to the task would have
    silently dropped it. The handler honours it for DIDComm, raising a value
    below the 1h floor to the floor over a request that arrived through the
    mediator being replaced (the spec's MUST), refuses it for rest/webauthn, and
    reports no `drainUntil` for tsp — this VTA has one mediator connection, which
    a TSP update does not tear down, so there is nothing to drain.

  SDK
  - Every `services` method keeps its signature and return type, builds the spec
    payload, dispatches over `rpc_tt`, and maps the generated response back.
    `enable_didcomm` is no longer REST-only: a REST-only VTA receives it over
    HTTPS on `/trust-tasks`. `didcomm_status` is `services/get`; the live
    websocket state is not published state (`GET /health/details` has it).
  - The producer census (`producer_payload_conformance`) now drives every
    services method through the loopback and validates each payload against the
    published schema; the wiremock REST-shape tests are gone with the routes.

  Removed (breaking)
  - `/services/*`, `/mediators/report`, `/mediators/drain/cancel` and their
    deprecation-registry entries; the REST-auth tests for them (the same
    super-admin gates are on the task handlers).
  - Responses lose two cosmetic fields the task does not carry (the mediator
    endpoint on enable/update); the CLI already printed them only when present.

  VTC
  - 0.23.3 publishes a generated `acl/revoke/0.1`, so the VTC's hand-written
    `RevokeRequest` / `AclRevokeResponse` (which the generated-wire-types census
    now names) are replaced by the generated payload on the spine and the
    generated response, wrapped as `vta_sdk::openapi::AclRevoke01Response`, on
    both the spine and `DELETE /v1/acl/{did}`. Behaviour is unchanged — the
    declared `subjectNotPresent` / `lastAuthorityProtected` codes and the session
    end on full removal. The console's `openapi.json` / `wire.ts` are regenerated
    for the schema's new name.

  Not closed here: `vta/services/rollback/1.0` has no drain member, so a DIDComm
  rollback that lands on a drain transition takes the default window; and
  per-transport mediators remain unbuilt, so advertising a TSP mediator the VTA is
  not connected to is still possible.



### Fixed

- **sdk**: Holder signing picks its proof purpose, and Trust Task endpoints must be https ([#1791](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1791))

* fix(vault): sign-trust-task picks the proof purpose from the document type

  vault/sign-trust-task signed every document for assertionMethod. Under
  VTI-KEY-022/106 an operational Trust Task is signed for authentication, and
  relying parties that enforce it (the DID hosting control plane since
  affinidi-webvh-service#218) refused every task a proxy-login wallet session
  had the VTA sign.

  The VTA now decides the purpose from the envelope's type alone:
  assertionMethod only for the registry's attestation types
  (auth/step-up/approve-response, task-consent/decision, confirm/response),
  authentication for everything else, including their #response variants and
  a private registry's reuse of those slugs. The requester cannot choose it;
  a type that is not a Type URI is refused as envelopeInvalid.

- **vault**: Sign-trust-task picks the proof purpose from the document type ([#1788](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1788))

* fix(vault): sign-trust-task picks the proof purpose from the document type

  vault/sign-trust-task signed every document for assertionMethod. Under
  VTI-KEY-022/106 an operational Trust Task is signed for authentication, and
  relying parties that enforce it (the DID hosting control plane since
  affinidi-webvh-service#218) refused every task a proxy-login wallet session
  had the VTA sign.

  The VTA now decides the purpose from the envelope's type alone:
  assertionMethod only for the registry's attestation types
  (auth/step-up/approve-response, task-consent/decision, confirm/response),
  authentication for everything else, including their #response variants and
  a private registry's reuse of those slugs. The requester cannot choose it;
  a type that is not a Type URI is refused as envelopeInvalid.

- **auth**: Split a resolver failure from an invalid proof in reply verification (FTL-29595) ([#1748](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1748))

* fix(auth)!: split a resolver failure from an invalid proof in reply verification (FTL-29595)

  The distinction already existed two layers down and was thrown away one layer
  up. affinidi-data-integrity's DataIntegrityError::Resolver(String) is already
  distinct from InvalidSignature, and TrustTaskVmResolver::resolve constructs it
  specifically on a DID-cache resolution failure — but
  verify_trust_task_proof_with collapsed every DataIntegrityError variant into
  one opaque DiProofError::VerifyFailed. A caller verifying a peer's reply
  therefore could not tell "I could not retrieve the verification key" (a
  retrieval failure — the peer's response may be entirely genuine) from "the
  signature does not verify" (an actual bad proof), and reported both as the
  same "proof does not verify" — which invites blind retries against a mutation
  that already committed.

  Adds DiProofError::ResolverFailed(String), rendering byte-identical to
  VerifyFailed on the wire ("proof verification failed"): DiProofError's
  Display is deliberately opaque because most of its ~15 callers are
  unauthenticated inbound routes, where telling a resolver failure apart from a
  bad signature is an oracle (whether a DID resolves at all). Every one of
  those routes still sees the same string; only the two caller-side sites where
  the audience already knows what it asked for now branch on the variant:

  - vta-sdk::client's reply-verification (a client checking its own outbound
    reply)
  - vta-service::operations::outbound's reply-verification (the VTA acting as
    an outbound caller to a peer/room-host)

  Both now report a resolver failure as a retrieval failure with a distinct
  message, instead of folding it into "is unsigned or its proof does not
  verify".

  One exhaustive match over DiProofError existed at vta-service's
  trust_tasks::step_up::verify_did_signed_gate — the one inbound call site with
  any per-variant branching at all, and so the one actual risk in this change.
  Folded the new variant into its existing VerifyFailed arm; no behavior
  change, since that gate is did:key-only and the resolver path never runs
  there.



## [0.44.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.43.0...vta-service-v0.44.0) — 2026-09-26


### Added

- **credential-exchange**: Every step is a signed Trust Task on the spine, over any transport ([#1771](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1771))

Every credential-exchange step — offer, request, issue, query, present — and
  the VTC's `vtc/members/request-vmc` and `join-requests/submit-receipt` pushes
  were bare DIDComm messages typed as their task URI, served beside the binding
  envelope. `bindings/didcomm/0.2` §2 requires a consumer to refuse that
  carriage; it skipped the spine's proof, freshness, recipient and replay checks;
  and no transport but DIDComm could carry it. They were never missing a TSP
  binding. Each is a signed Trust Task now.

  VTC
  - Pushes `offer`, `issue`, `query`, `request-vmc` and `submit-receipt` through
    the durable push engine (TSP > DIDComm > REST, escalating on no delivery
    evidence) as documents signed with its operational key under
    `authentication` — `credentials::delivery::push_document`, the one outbound
    funnel. `AppState::send_to_member` and `push_to_holder` are gone.
  - Serves `credential-exchange/request` and `present` on the dispatcher, from
    every transport. None of the five steps defines a response, so what goes
    back on the carrying transport is the SPEC §4.4.2 empty `#response`
    acknowledgement; the answer is the next step, pushed on the thread (`issue`
    after `request`, threaded on the offer; `submit-receipt` after `present`,
    threaded on the query, to whoever sent it).
  - The bare `request`/`present` arms are deleted; typed as themselves they are
    refused naming the envelope.
  - The git-ns break-glass notice ([#1745](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1745)) was the last caller of the removed
    DIDComm-only send; it now goes through the push engine too, signed with the
    operational key under `authentication` like the removal notice it copies.

  VTA (holder)
  - Serves `offer`, `issue` and `query` on the spine and pushes `request` and
    `present` back. They are counterparty tasks: an issuer or verifier holds no
    ACL entry here, so they dispatch on a zero-authority claim beside the
    ceremony carve-out (`is_counterparty_task`), and each handler acts with the
    VTA's own authority under the gate it always had — an offer only with a
    configured `credential_holder_did`, a presentation only to a trusted verifier
    or after operator approval.
  - This restores `query`, whose bare arm #1739 deleted, leaving a holder that
    could not answer a verifier. A deferred query is answered with silence (an
    acknowledgement would claim a task not yet performed); `pending-approve` now
    also pushes the `present` to the verifier on the query's thread.
  - The bare `offer`/`issue` arms are deleted. The helpers only the TEE
    attestation arms still use are gated on `tee` until those arms go.

  Breaking (wire): a holder or wallet must read the pushed documents and send
  `request`/`present` as signed documents with `threadId`. openvtc #392 is the
  companion and is merged.

  Not fixed here, found on the way: the push engine carries one signed document
  for the whole delivery window, while a receiving VTA refuses an `issuedAt`
  older than ten minutes, so a holder offline when its credential is pushed gets
  it `expired` (removal notices share this). And a counterparty's `issue` or
  deferred `query` still costs this VTA a durable write from any sender, as the
  bare handlers did; a floor like the ceremony one is a follow-up.

- **vta**: Device pushes go through the durable Trust Task push engine ([#1767](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1767))

* feat(vtc): push to a member over TSP once it has spoken TSP here, when its DID document says nothing

  A member whose DID document advertises no transport — a `did:key` wallet,
  which cannot carry services — was always pushed to over DIDComm, even when it
  was demonstrably listening on TSP. The VTA already solved this for device
  push by learning from inbound (`tsp_reach`): a verified TSP frame proves the
  sender is on TSP now. The VTC had no equivalent.

  - `TspReachability` moves from vta-service to `vti_common::tsp_reach` so both
    nodes share one. The VTA re-exports it at its old path, unchanged.
  - The shared push engine (`vti_common::trust_task_push`) takes it through
    `PushContext::learned_tsp`. A recipient whose document advertises nothing
    is tried over TSP first while fresh, with DIDComm behind it. A peer that
    switched back gives no error on TSP, only silence, and escalation on
    missing evidence is what recovers. What a document does advertise still
    wins: learning only fills in for one that says nothing.
  - The VTC records the verified sender of every inbound TSP frame
    (`handle_tsp`) in `AppState::tsp_reach`, and `member_push` passes it to the
    engine.



### Security

- **acl**: No principal widens its own entry, and no grant exceeds its granter (VTI-ACL-052, VTI-ACL-053) ([#1738](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1738))

* security(acl)!: no principal widens its own entry, and no grant exceeds its granter (VTI-ACL-052, VTI-ACL-053)

  A context-scoped admin, such as a companion service's credential
  (`--role admin --contexts vgi-bridge`), could raise its own authority.
  `update_acl` had no self check and no test either way. Tests written
  against main confirm every case below. Adding a foreign context or
  raising the role was already refused. What went through was clearing
  any narrowing on the caller's own entry, and minting a sibling entry
  that carried none of it:

  - Self-update to clear its capability narrowing, drop its key filter,
    or extend its expiry. All three succeeded.
  - A create for another DID it controls, in the same context, with none
    of its own narrowing: full capabilities, no key filter, no expiry.
  - An update that cleared another entry's narrowing past what the caller
    itself held.
  - Self role change (`acl/change-role`).
  - Rotation (`acl/swap-key`) rebuilt the entry field by field. It dropped
    `expires_at`, `allowed_keys`, `approve_scope` and the step-up fields,
    so a one-hour bootstrap grant became permanent. It also dropped
    `created_by`. This violated VTI-CLT-029.
  - An initiator could grant approve authority it did not hold
    (VTI-ACL-042).
  - A context admin could update or delete an entry that also acts in a
    context it does not administer, because overlap was enough.

  VTA (`operations/acl.rs`, the choke point for REST, DIDComm, TSP and the
  Trust Task spine):

  - update and change-role refuse the caller's own entry (VTI-ACL-052).
    Delete already did.
  - create, update and change-role measure the resulting entry against
    the caller's stored entry (`validate_within_caller`, VTI-ACL-053). The
    entry must not exceed the caller's effective capabilities (additive
    ones stay under VTI-ACL-033), key filter, expiry, or confer authority
    (VTI-ACL-042). A caller with no live entry writes nothing.
  - update, change-role and delete require the caller to cover every
    context the entry acts or approves in, not just overlap
    (VTI-ACL-050 as tightened).
  - update re-runs the role and act-scope checks on the patched entry, so
    a role change alone cannot turn "nowhere" into "everywhere".
  - swap-key copies the entry exactly and only moves the subject. It
    refuses an expired entry (VTI-CLT-029).

  VTC (`routes/acl.rs`, `routes/admin/invites.rs`,
  `routes/members/update.rs`):

  - An `acl/grant` rewrite of your own entry is refused. Before, a re-grant
    with no `expiresAt` made a time-boxed admin permanent.
  - `acl/change-role` refuses your own entry in either direction; the
    ceremony already refused self-promotion.
  - `vtc/members/update` refuses a role or label change on your own entry.
  - Rewrite, change-role and revoke (including scoped revoke) require
    full coverage for every role, not only admin targets.
  - A grant cannot outlive the granter's expiry, and a granter with no
    live entry is refused.
  - `vtc/admin/invites/create` requires an unrestricted admin. It writes
    a community-wide admin entry, and a context admin could previously
    invite a DID it controls into one.



## [0.43.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.42.0...vta-service-v0.43.0) — 2026-09-26


### Added

- **vta-service**: Sign operational documents with the operational key ([#1740](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1740))

* fix(vta-service)!: require a document proof bound to the sender on every DIDComm and TSP trust task

  A Trust Task that reaches the VTA or the VTC over an intrinsic-sender
  transport (DIDComm, TSP) is now accepted only when the document carries a
  Data Integrity proof that verifies as its `issuer`, and that issuer is the
  transport-reported sender. The transport's sender alone no longer
  authorizes anything (VTI-OPS-021/093).

- **pnm**: Answer this VTA's consent requests from the CLI ([#1761](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1761))

A task under a `requires: consent` rule waits for its approver set, and only
  a device enrolled for the task-consent push could answer. `pnm` showed the
  requester the code and waited.

  `pnm consent {show,approve,deny} <file|->` is the approver's side. It takes
  the refusal the requester relays (the body, its `details`, or a bare request
  document) and picks the request addressed to this profile. It checks that
  this VTA signed it, that it is addressed to this approver and that it has
  not expired. Approving requires typing the requester's match code, or
  `--match-code`. The decision is dispatched as a Trust Task, which the client
  signs with the profile's key under assertionMethod.

  The operator-facing half is now shared with `cnm consent`: reading the
  input, what is shown, the code comparison, the report and the refusal
  hints, all in `vta_cli_common::consent_approve`. `cnm consent` moves onto
  it, keeping its VTC-specific hint for `permissionDenied`.

  Tested end to end in `delegated_consent_e2e`: a real VTA-signed request
  verifies through `vta_sdk::task_consent`. It is refused when it is
  addressed to someone else or has been tampered with, and the decision
  built from it is granted.



### Fixed

- **vta-service**: Close the key-material follow-ups from the export audit ([#1743](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1743))

* fix(vta-service): apply the key-export and sign capability checks on every transport

  The KeyExport capability was checked only by the keys/export-secret
  Trust-Task handler, so GET /keys/{id}/secret and DIDComm get-key-secret
  released private keys to an admin whose entry was narrowed without
  key-export. Capability::Sign was checked nowhere.

  Both checks now live in the operation layer (VTI-VTA-003, VTI-VTA-007):

  - get_key_secret requires key-export before any lookup, refuses a
    hop-by-hop channel (keys/export-secret/0.1 requires a channel
    confidential to the two parties), keeps the internal-key and
    non-exportable refusals, and writes the key.secret_export audit row
    durably before releasing the material, refusing if it cannot.
  - The Trust-Task binding (https, didcomm, tsp) is recorded at the three
    entry points and named in the export's audit channel.
  - vta/contexts/secrets and provision-integration use the same gate.
  - sign_payload requires sign for opaque caller bytes; derive-and-sign
    and derive-and-sign-document require sign.
  - The legacy REST and DIDComm key routes now consult the policy gate
    with the matching Trust-Task URI.
  - The TEE mnemonic export writes a durable audit row before release.

- **vta-service**: Require a document proof bound to the sender on every DIDComm and TSP trust task ([#1739](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1739))
- **vta-service**: Apply the key-export and sign capability checks on every transport ([#1733](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1733))

* fix(vta-service): apply the key-export and sign capability checks on every transport

  The KeyExport capability was checked only by the keys/export-secret
  Trust-Task handler, so GET /keys/{id}/secret and DIDComm get-key-secret
  released private keys to an admin whose entry was narrowed without
  key-export. Capability::Sign was checked nowhere.

  Both checks now live in the operation layer (VTI-VTA-003, VTI-VTA-007):

  - get_key_secret requires key-export before any lookup, refuses a
    hop-by-hop channel (keys/export-secret/0.1 requires a channel
    confidential to the two parties), keeps the internal-key and
    non-exportable refusals, and writes the key.secret_export audit row
    durably before releasing the material, refusing if it cannot.
  - The Trust-Task binding (https, didcomm, tsp) is recorded at the three
    entry points and named in the export's audit channel.
  - vta/contexts/secrets and provision-integration use the same gate.
  - sign_payload requires sign for opaque caller bytes; derive-and-sign
    and derive-and-sign-document require sign.
  - The legacy REST and DIDComm key routes now consult the policy gate
    with the matching Trust-Task URI.
  - The TEE mnemonic export writes a durable audit row before release.

- **vta-service**: Rotate webvh method keys in place with their own algorithms ([#1734](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1734))

* fix(vta-service): rotate webvh method keys in place with their own algorithms

  rotate_did_webvh_keys derived every verification-method key with the
  Ed25519 webvh authorization-key derivation, so X25519 and ML-DSA methods
  were republished with Ed25519 keys (VTI-KEY-012); renumbered every
  method and remapped only three relationships, leaving
  capabilityInvocation and capabilityDelegation stale (VTI-KEY-020); and
  wrote no key records, so the new keys could not be signed with or
  exported.

  Rotation now keeps each method's id and type and replaces its key with
  one of the same algorithm, derived under the DID's context base
  (VTI-KEY-030). Methods embedded in relationship arrays are rotated too.
  Each new key gets an active record; the replaced record is retired as
  {id}@{versionId} with status revoked (VTI-KEY-042). Non-exportable keys
  stay non-exportable; internal keys are refused rather than downgraded.
  New paths are staged before the append and promoted after it, and the
  append pins the version it read.

  Update results also report the DID's SCID: webvh carries it only in the
  genesis entry, so newScid was always empty (rotate-keys/1.0, VTI-KEY-040).

- **vti-common**: Bind the authcrypt sender key id to the key used, before trusting a DIDComm sender ([#1732](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1732))

An authcrypt (ECDH-1PU) JWE names its sender key twice in the protected
  header: `skid` and `apu` (the PartyUInfo the key derivation is bound to). A
  conforming packer writes the same key id into both. The direct-unpack callers
  now require that the two agree, and that the key the unpack metadata reports is
  that same key, before a sender is trusted.

  - New `vti_common::auth::verify_authcrypt_header(raw_jwe)`: for an ECDH-1PU
    outer layer (JSON or compact serialization) requires `skid` to be a DID URL
    with a key fragment, `apu` to be present, and `BASE64URL-decode(apu)` to be
    exactly the `skid` bytes. Any other `alg` is refused, so authcrypt nested
    inside anoncrypt is not accepted on these paths.
  - `bind_authcrypt_sender(raw_jwe, message, metadata)` now takes the raw
    envelope and requires: the header check; an `authcrypt(plaintext)` or
    `authcrypt(sign(plaintext))` wrapping; `encrypted_from_kid == Some(skid)`;
    and `DID(from) == DID(skid)`.
  - Callers updated: VTA `/auth/`, `/auth/refresh`, vault unseal; VTC
    `/v1/auth/`, `/v1/wallet/auth/` and refresh.
  - New `vti-common` `test-support` feature with builders for authcrypt
    envelopes with a caller-chosen protected header; route tests on both
    services.



### Security

- **vta-sdk**: Verify a proof's key against its proofPurpose (VTI-KEY-022) ([#1752](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1752))

* security(vta-sdk)!: verify a proof's key against its proofPurpose (VTI-KEY-022)

  A verifier accepted any key the signer's DID document listed under
  verificationMethod, whatever the proof declared it was for. A key published
  only for keyAgreement, or authorised only to authenticate, could make an
  assertionMethod proof.

  vta-sdk adds ProofPurpose, PurposeVmResolver and PurposeBound.
  TrustTaskVmResolver now resolves a method only for one purpose, and only
  when all of these hold:
  - the resolved document is the DID's own;
  - the method is listed under the relationship the purpose names, by
    absolute DID URL, by relative fragment, or embedded. A reference resolves
    only against the top-level verificationMethod set;
  - the method's controller is the DID.

- **vta-service**: Require assertionMethod on an approver's decision ([#1757](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1757))

* fix(vta-service)!: require a document proof bound to the sender on every DIDComm and TSP trust task

  A Trust Task that reaches the VTA or the VTC over an intrinsic-sender
  transport (DIDComm, TSP) is now accepted only when the document carries a
  Data Integrity proof that verifies as its `issuer`, and that issuer is the
  transport-reported sender. The transport's sender alone no longer
  authorizes anything (VTI-OPS-021/093).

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

- **vta**: Step-up approval, audit verify, policy reads and device management are scoped ([#1720](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1720))

The last four findings of the scope sweep that followed FTL-29904 (#1715,
  #1717). Each checked the caller's role and never what the caller acted on.

  - step-up/approve-request signed an approval with the VTA's own #key-0 for any
    authcrypt sender. An RP reads it as "this VTA approved a step-up for sub",
    so any DID anywhere could get that statement signed. The holder must now be
    a principal of this VTA (a live ACL entry; the rule VTI-SES-006 applies to
    issuing an auth challenge), through the testable
    `operations::step_up_approval::authorize_holder`. Refusals and issued
    approvals are both audited (VTI-VTA-006). The always-approve stub stays as
    the placeholder for user verification and is documented as not being the
    authorization control.
  - audit/verify needed only the admin role, although it reads the whole log,
    which audit/list reserves for a super-admin. It is now super-admin, and a
    verification and a refusal each leave an audit row (VTI-AUD-006).
  - policy/list and policy/get showed any admin or initiator every context's
    policy. A scoped caller now reads the rows that govern it (global rows and
    those naming a context it may act in); a row outside its reach answers
    NotFound on get, so it cannot be probed (VTI-CTX-002).
  - device/list, device/disable and device/wipe checked context visibility but
    not privilege, so an initiator could see, disable or wipe the device of an
    admin in its context. They now apply `acl/delete`'s rule (visibility and
    validate_role_assignment).

  Breaking in behaviour: non-principals lose step-up approvals; context-scoped
  admins lose audit/verify and other contexts' policy rows; initiators lose
  sight and control of more-privileged principals' devices.

- **vta**: Session and consent operations are scoped to the caller's authority ([#1717](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1717))

Found by the scope sweep that followed FTL-29904 ([#1715](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1715)). Both surfaces
  checked the caller's role and never the subject or datum it acted on.

  Sessions (VTI-SES-043, VTI-ACL-050). Any admin could list every session on
  the VTA and end any of them, a super-admin's included, via
  `DELETE /auth/sessions?did=`, `DELETE /auth/sessions/{id}` and
  `auth/revoke-session`; initiators could list them all. Session management now
  follows ACL management: `operations::acl::may_manage_subject` answers "may
  this caller act on this subject" with the rule `acl/delete` applies (the
  caller itself, a super-admin, or a managing role that can see the subject's
  entry and is at least as privileged). A super-admin's entry names no context,
  so a scoped admin never reaches it; a subject with no entry belongs to no
  context and only a super-admin reaches it. `GET /auth/sessions` lists only
  the subjects the caller may manage. `auth/revoke-session` keeps its
  no-disclosure answer (revokedCount 0) and now also records a durable `denied`
  row when the session existed. `auth/sessions/list` was already self-only.

  Consent (VTI-CTX-001, VTI-CTX-002). Grants carried no context, so any admin
  could write a standing Allow for any subject (a decision with no challenge)
  or withdraw anyone's grant. `ConsentGrant` now records the context of the
  request it answers. `consent/revoke` needs authority over that context, or
  super-admin for a grant with none. A decision with no challenge writes a
  context-less grant and so needs a super-admin. A challenged decision with no
  bound approver and an empty request context now needs a super-admin, where it
  skipped the context check. `consent/request`'s `contextHint` must be a context
  the caller may act in.

  Every refusal is audited with outcome `denied` (VTI-AUD-003) and logged with
  `security_alert = true`.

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



### Chore

- **deps**: Take trust-tasks 0.23 ([#1764](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1764))

Bump trust-tasks-rs, -capability-client, -https, -didcomm, -tsp and
  -proof to 0.23 and adapt to what the release breaks. No new spec
  versions are adopted here.

  - vta-mobile-core: CachedDidResolver no longer implements
    VerificationMethodResolver (trust-tasks-proof #637). Verify the
    approval-request proof through PurposeBound bound to assertionMethod,
    the purpose the function already requires.
  - vta-service: device/_shared now registers keyExport ([#643](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/643)), so it is
    published under `capabilities` rather than carried in `ext`. Tests
    updated to the new registry.
  - vtc-service: vetters/profile, vetters/resend and
    members/personhood/challenge now declare proof REQUIRED ([#642](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/642)). The
    proof census moves 41 -> 44 and the personhood challenge tests send
    signed documents from a real did:key member.



## [0.42.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.41.0...vta-service-v0.42.0) — 2026-09-24


### Fixed

- **vtc**: OpenAPI schema names are unique, so each endpoint documents its own shape ([#1697](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1697)) ([#1701](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1701))

utoipa keys `components.schemas` by bare type name, and
  `OpenApiRouter::routes` merges each route's schemas with a plain map
  `extend`, so two `ToSchema` types with one name fail nothing: the last
  registered wins and every `$ref` to the name describes that one. The VTC
  document had 18 such names across vtc-service and vta-sdk, and six were
  wrong in the published document — `GET /v1/admin/passkeys` was described
  as the console-key list, `/v1/auth/challenge` as the personhood challenge,
  and five revoke endpoints as the endorsement revoke response.

  - vtc-service: the service-side types get distinct names with
    `#[schema(as = …)]`. Rust type names are unchanged, so no handler moves
    and `openapi_response_census` still compares like with like.
  - vta-service: `RollbackResponse` and `EnrollPasskeyChallengeBody` were
    field-for-field copies of vta-sdk's types registered under the same
    names. The shapes matched, so the document happened to be right; the
    copies are deleted in favour of the vta-sdk types.
  - `openapi_schema_names.rs` in both services: a source-scan census that
    fails when two `ToSchema` definitions in the crate or its path
    dependencies share a schema name, and when the scan finds too few names
    to prove anything.
  - admin-ui: `openapi.json` and `wire.ts` regenerated; `PasskeyListResponse`
    restored as a generated alias and used by `myPasskeys.tsx` in place of
    the local interface that let the drift go unnoticed.



### Chore

- **deps**: Messaging-sdk 0.27.1 + trust-tasks-rs 0.22.3; answer a mutual TSP cancel the SDK could not (Keyring VTI-38) ([#1693](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1693))

Raises the floors on top of #1690's 0.22.1 / 0.27.0 move: trust-tasks-rs and
  -proof to 0.22.3 (the git-ns family, enabled by all-specs; the rest of the
  trust-tasks-* line resolves to 0.22.3 too), affinidi-messaging-sdk to 0.27.1.
  The graph holds exactly one copy of each.

  `affinidi-messaging-sdk` becomes a workspace dependency (floor 0.27.1) in
  place of five hand-kept per-crate literals.

  SDK 0.27.1 answers a peer's §7.3 cancellation of a mutual relationship
  itself, and `reply_expected` now means "the answer is still owed", which is
  true only when that send failed. The VTA's and VTC's `handle_tsp_control`
  retried with `cancel_relationship`, which refuses `SendCancel` out of `None`
  (the relationship is already forgotten). That is the exact VTI-38 failure.
  They now use `TspOps::answer_cancellation`.



## [0.41.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.40.0...vta-service-v0.41.0) — 2026-09-23


### Added

- **persona**: Worlds on the wire, and a narrow read of one attribute ([#1690](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1690))

Takes trust-tasks-rs 0.22, which has been unreachable since 0.21.21:
  affinidi-messaging-sdk required ^0.21.20 and `MediatorAcl` crosses that
  SDK's API, so a graph holding both versions failed to compile rather than
  merely carrying a duplicate. affinidi/affinidi-tdk-rs#885 moved the
  messaging crates; this takes the line they are now on. One
  `trust-tasks-rs`, one `affinidi-messaging-sdk`, one `affinidi-tdk`.

  **Worlds.** `persona/facet/*` is `persona/world/*`, `facetId` is
  `worldId`, and `correlation/analyze` takes a 1.1 for its three renamed
  members. `face` and `facet` shared a stem while naming different things —
  a projection of the pool, and an arrangement of those projections — and
  every UI had already resolved it by saying "world" on screen, which left
  the collision live for anyone reading both.

  The retired spellings stay routable for a release and answer in their own
  words: `facetId` for `worldId`, `facets` for `worlds`, `crossesFacets`
  for `crossesWorlds`. A document already issued against one still
  validates, and refusing it would break a caller for a rename that costs
  it nothing. The whole alias is marked for deletion in one commit.

  **`persona/attribute/get`.** Reading one value meant
  `persona/attribute/list` with a type prefix, filtered by the caller — so
  revealing one email address decrypted every email address the holder has,
  and the audit row recorded a listing of the pool rather than a decision
  about one fact. `PersonaStore::get_attribute` applies exactly what a
  listing applies: visibility, retention, credential re-derivation.
  `versionPurged` is distinct from `notFound` because the attribute is
  still there, and `retainedVersions` lets a holder see what purging would
  take away rather than deciding blind.

  Two latent defects, both found by the new tests:

  - `correlation/analyze/1.0` was already answering with 1.1's member
    names. Nothing noticed because 1.1 did not exist.
  - A world with no faces and no attributes serialised without `faceIds`
    and `attributeIds`, which its own response schema requires, so listing
    an empty one returned a 500. `skip_serializing_if` on a required
    member; no test had made an empty one.

  The `pf:` storage prefix is unchanged — it is an opaque key prefix, not
  the noun, and renaming it would orphan every world already stored.



### Fixed

- **vtc**: A Trust Task over DIDComm rides the binding envelope only (Keyring VTI-42) ([#1687](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1687))

The DIDComm binding (bindings/didcomm/0.2 §2-§5) makes the envelope
  https://trusttasks.org/binding/didcomm/0.1/envelope the only carriage for a
  Trust Task, and requires a consumer to refuse any other type at the DIDComm
  layer with no trust-task-error.

  The VTC router still carried twelve task-typed arms beside the envelope arm
  (join-requests submit/manifest 0.1+0.2/status, members/self-remove,
  members/vmc, six vtc/vetting URIs). Every other served verb answered
  'unsupported message type' when typed as itself. Two of the arms
  (self-remove, vmc) parsed bespoke bodies and bypassed
  dispatch_trust_task_core, so they skipped freshness, recipient and proof
  checks. All twelve are removed. Every one of these URIs is dispatched by the
  spine via the envelope.

  The VTC and VTA fallbacks now answer a https://trusttasks.org/spec/ type
  with a threaded problem-report that names the envelope type.

  Parity tests walk each dispatcher's own list (VTC DISPATCHED_URIS +
  ROOMS_DISPATCHED_URIS; VTA dispatched_uris()). An enveloped request is never
  answered 'unsupported message type'. A task-typed one gets the
  envelope-naming problem-report. The VTA's two remaining task-typed arms
  (acl/swap-key/0.1, provision/integration/0.3) are pinned in a shrink-only
  list.



## [0.40.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.39.0...vta-service-v0.40.0) — 2026-09-23


### Added

- **vta**: Advertise TSP on a minted DID when the mediator carries it ([#1665](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1665))

A persona minted by a TSP-capable VTA advertised only `DIDCommMessaging`,
  so a Rev 3 peer reading its document kept the leg on DIDComm (Keyring
  VTI-Q11). The cause: `addTspService` defaulted to `false` at the mint, and a
  persona is minted by a caller that sends no such field — the SDK skips it
  when false — so the answer was always "no" however TSP-capable the stack was.

  `addTspService` becomes three-state. An explicit `true` or `false` is
  honoured exactly as before. Absent now means "decide from what this VTA and
  its mediator can actually carry": `services.tsp` on, a mediator configured,
  and that mediator's own document advertising `TSPTransport` — the same check
  VTA setup makes before advertising `#tsp` for the VTA itself.

  A mediator that does not resolve answers no, which is deliberately stricter
  than setup's warn-and-proceed. There the operator named the mediator and is
  told; here nobody asked for `#tsp` at all, so the quiet default must not
  publish a transport peers cannot reach.

  Every internal caller passes `Some(false)`, so no existing path changes.



### Fixed

- **vta-service**: Answer a TSP relationship request before its sender's later traffic ([#1675](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1675))

Keyring VTI-43. A phone sent a TSP relationship invite (XRFI) and, 16 ms
  later, a Trust Task. The VTA's inbound loop reads frames in order but spawns
  each onto its own task, so the two raced: the task's ~2 ms reply (a
  permissionDenied) was sent ~328 ms before the VTA finished answering the
  invite with XRFA (accept_relationship resolves the peer VID and POSTs; only
  then is the relationship Bidirectional). The phone admits application
  messages only on a bidirectional relationship, so it dropped the reply. When
  the accept happened to win, it worked.

  The fix orders inbound frames per authenticated sender, taken on the reader
  task (the only place that sees arrival order) before spawning:

  - a TSP relationship-control frame is a barrier: it runs after every earlier
    barrier from the same sender;
  - TSP application frames run after every earlier barrier from their sender,
    but not after each other, and a barrier does not wait for earlier
    application frames — so a Trust Task awaiting a later message from the same
    peer (a step-up approval) cannot deadlock on it, which a per-sender FIFO
    would;
  - different senders never wait for each other; DIDComm stays unordered.

  The bookkeeping map holds only senders with a barrier in flight (bounded by
  the loop's concurrency cap) and a wait is bounded at 15 s (R1.3): a hung
  accept degrades the frames behind it to the old unordered behaviour rather
  than stranding the peer. A barrier's handler releases its followers on drop,
  so a failure or panic releases them too.

  vtc-service needs no change: its inbound loop awaits each frame inline, so
  it already processes one sender's frames in arrival order.



### Security

- **persona**: The correlation answer on a local write is the holder's ([#1676](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1676))

Two defects in one task, found while writing a test for the first.

  **The oracle.** `persona/local/profile/put` is context-scoped, and its
  response carried `correlation.matchesPoolValue` — a yes/no on "does the
  holder hold this exact value anywhere", computed from the agent-wide
  index. A caller that can write is a caller that can guess, so any
  application authorized in one context had an unbounded oracle over the
  whole pool: one guess per write, each answer confirming or eliminating
  one. No value crosses the boundary and none needs to — for a name, an
  address or a date of birth, confirmation is disclosure.

  The member is now told only to a caller that passes the holder test, and
  omitted rather than softened: a coarser signal is still an oracle, only a
  slower one. The holder still learns it, through the audit row (which
  records it whoever asked) and `persona/correlation/analyze`. Conditional
  by the specification too, as of dtgwg-trust-tasks-tf#609.

  **The unsendable payload.** Writing that test showed the agent refusing
  its own SDK's request: `LocalProfileEntry` reused the pool's
  `InlineValue`, whose `provenance` is required, and the schema has no such
  member for a context-local entry and sets `additionalProperties: false`.
  So every local-profile write this SDK could build was rejected —
  `persona_local_profile_put` could not express a conforming payload at
  all. `LocalInlineValue` is that type without the member, which is the
  boundary rather than an omission: a credentialBacked provenance names a
  credentialId and a claimPath, and a context has nowhere to put either.

  The rule against hand-writing a payload type for a task that has a
  generated module exists for exactly this; the generated type never had
  the member.

- **persona**: Holder authority is granted, never inherited from a role ([#1673](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1673))

`persona-holder` exists because no role carries authority over the
  holder's pool — and super-admin carried it anyway. That left the premise
  true only of the roles nobody automates with: the unrestricted admin
  credential is the one most likely to be sitting in a script, and it read
  the attribute pool, the faces over it and the disclosure history without
  an ACL entry saying so.

  Now the grant is the only way in. A super-admin can still grant itself
  the capability, so this is not a boundary it cannot cross; it is the
  difference between crossing it and crossing it deliberately. The grant is
  an ACL write — audited, reviewable, revocable on its own — where the
  inherited form left no trace that the pool had been read by something
  that never asked for it.

  The refusal names the command that fixes it, because an operator refused
  against their own agent's own pool cannot guess at a capability they have
  never heard of.

  Operators upgrading: `pnm acl update --did <did> --capabilities
  persona-holder`, or `pnm contexts create --admin-holder` when
  provisioning a client that is the holder's own.

  §7 of the persona design note records this and the three other questions
  it left open, with the reasoning rather than only the outcome.



## [0.39.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.38.0...vta-service-v0.39.0) — 2026-09-22


### Added

- **backup**: A backup is the whole agent, and restores between plain, hardened and TEE VTAs ([#1655](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1655))

A backup now carries every row of every keyspace in vta_keyspaces::BACKED_UP
  (format vta-backup-v2) and restores into a plain, hardened or Nitro-enclave
  VTA from any of them. VTI-VTA-001, VTI-VTA-050, VTI-VTA-051, VTI-KEY-033.

- **persona**: Wear a face here without naming a persona DID ([#1654](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1654))

Implements trustoverip/dtgwg-trust-tasks-tf#589 (design note
  persona-context-first.md §9.7).

  binding/set takes an omitted `personaDid`, and profile/compose takes
  `wear: true`: the agent uses the persona the holder already uses in the
  context — the one DID with a binding record there, current or cleared —
  and names it in the response. None is refused (`noPersonaHere`),
  several are refused (`personaAmbiguous`, naming them), and compose
  refuses `wear` beside a `personaDid` (`wearAndPersona`). Neither task
  mints a persona: a DID has a lifecycle of its own, and a write that could
  half-create one would leave a published identity nobody holds.



### Fixed

- **persona**: A credential-backed value follows its credential, and fails closed ([#1653](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1653))

Credential-backed attributes were never resolved against their
  credential: not at write (persona/attribute/put rule 3,
  `credentialNotFound`) and, worse, not on read, where the Provenance
  contract requires the maintainer to re-derive the value and fail closed
  once the credential is revoked, expired, archived or deleted. A revoked
  credential's value went on being presented.

  vta-persona gains `derive`: a `CredentialSource` hook the service
  implements over the vault, so the persona crate still does not depend
  on it. The store asks it wherever a credential-backed value is about to
  be believed:
  - put: resolves the credential and takes its value (the supplied one is
    a display cache the spec lets the maintainer overwrite); one it cannot
    back is refused. `credential_refusal` gives the dispatcher the code.
  - resolving a face (and so materialising a binding): the credential's
    current value, or nothing and `stale`.
  - listing the pool: `stale` with `staleReason`, no value; a withheld
    value stays withheld.
  - building a preview: re-derived from the context's copy, which carries
    the provenance; a withdrawn credential shows stale before approval.
  - presenting: checked again, so a credential revoked between preview
    and present is not presented.
  A pinned kept value is withheld too once its credential is withdrawn.

  vta-vault `receive::stored_claims`: the claims a stored credential
  carries — SD-JWT-VC re-verified against its issuer and reconstructed,
  Data-Integrity read as stored, mdoc refused. vta-service's
  `VaultCredentials` maps held/lifecycle/status/validity window/path to a
  value or a StaleReason; attribute/put maps a refusal to
  `persona/attribute/put:credentialNotFound`, and reads the stored value
  back for its correlation count.

- **auth**: A signed REST sign-in must be addressed to the service that receives it ([#1646](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1646))


## [0.38.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.37.1...vta-service-v0.38.0) — 2026-09-22


### Added

- **persona**: Derived provenance, and endorsements as inventory ([#1639](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1639))

* feat(persona)!: derived provenance, and endorsements as inventory

  Implements trustoverip/dtgwg-trust-tasks-tf#582 (design note
  docs/05-design-notes/persona-context-first.md §5.7).

- **persona**: Where a face may be worn, where it is, and what it has done ([#1635](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1635))

Implements trustoverip/dtgwg-trust-tasks-tf#577 (design note
  docs/05-design-notes/persona-context-first.md §5.4, §9.6).

  Face reach. A pool face carries `reach` — FaceReach::Anywhere (default)
  or Only { context_ids } — an enum rather than a context list, so
  unrestricted and nowhere cannot be confused (#746/#769/#770).
  binding/set refuses a face outside its reach (`outsideReach`);
  profile/put refuses to narrow it past a context the face is worn in
  (`boundOutsideReach`, naming them). An omitted reach on profile/put keeps
  the face's current one: a client written before reach existed must not
  lift a restriction by saving an edit.

  persona/profile/usage — where a face is worn now, each binding's
  `until`, and the reach beside them.

  persona/profile/timeline — one face's history, oldest first: composed,
  worn, unworn, expired, disclosed, valueChanged, promoted, retired,
  reinstated. A binding taken off left no trace, so each face now has an
  append-only event log (`pft:`, agent-scoped, ULID-keyed so recording
  never takes the write lock), written after the change it describes and
  never failing it; the timeline joins it with the disclosure records. A
  face from before the log reports its composition from createdAt. A
  promoted face keeps its log; a deleted one loses it. FaceEvent has no
  member a value or label could go in, and a test holds that none reaches
  the wire.

  profile/compose takes `until` (`untilNotFuture`).

  `pnm persona profile usage|timeline`, `put --reach-only/--reach-anywhere`,
  `compose --until`. Takes trust-tasks-rs 0.21.14.

- **persona**: Retire a face, warn before deleting one, and let a binding end on its own ([#1628](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1628))

Implements trustoverip/dtgwg-trust-tasks-tf#570 (design note
  docs/05-design-notes/persona-context-first.md §9.4, §9.5).

  persona/profile/retire and persona/profile/reinstate, for pool and
  context-local faces. Retire marks the face before clearing its bindings,
  so an interrupted retire leaves a face that cannot be newly worn and a
  repeat finishes the clearing; the cleared bindings come back in
  `unbound`. binding/set and local/binding/set refuse a retired face
  (`profileRetired`), profile/list leaves retired faces out unless
  `includeRetired`. Reinstate binds nothing. Profile gains `status` and
  `retiredAt`.

  Binding `until` on binding/set and local/binding/set, returned by
  binding/get and binding/list; `untilNotFuture` refuses one in the past or
  on a cleared binding. A lapsed binding reads as cleared at once — every
  binding read decodes through BindingRecord::into_read, and present
  refuses a preview whose persona no longer wears a face — whether or not
  the sweeper has run. The storage-thread sweeper (expire_bindings,
  audited as persona.binding.expire) makes the clear durable and retires a
  face the expiry left worn nowhere; never one still worn elsewhere, and
  never deletes.

  profile/get and profile/delete return `disclosedTo` {partyCount,
  contextCount}; `pnm persona profile delete` says "deleting does not
  un-tell them". Disclosure records now carry the face they were made
  through; an older record is attributed through its binding where that
  still wears the face.

  `pnm persona profile retire|reinstate`, `list --include-retired`,
  `binding set --until`, `local binding set --until`. Retire is
  Destructive for the MCP guard (it withdraws access everywhere at once),
  reinstate Mutating; both RetrySafe.

  Takes trust-tasks-rs 0.21.12.

- **persona**: Compose a face where it is asked for, and promote a local value ([#1623](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1623))

* feat(persona)!: compose a face where it is asked for, and promote a local value

  Implements persona/profile/compose/1.0 and persona/attribute/promote/1.0
  (trustoverip/dtgwg-trust-tasks-tf#569; design note
  docs/05-design-notes/persona-context-first.md §2.1, §5.3).

  compose — a face for one context, from values typed now and attributes
  already held, optionally worn there in the same act. Local by default: a
  typed value is carried inline and enters no pool unless the claim says
  `share: pool`, when a self-asserted pool attribute holding exactly that
  type and value is referenced, and created only if none exists. Where the
  face lives follows from its claims — all local makes a context-local
  face, anything pooled or held a pool face. Everything is validated before
  anything is written (unresolvedReference, duplicateSlot,
  labelWithoutPersona), and a later failure removes the attributes the
  compose created.

  promote — named entries of a context-local face become pool attributes
  and the face moves into the pool with its id, name, order, slots and
  wearers unchanged. One-way. The pool face is written and the bindings
  moved before the local face is removed, so an interrupted promote leaves
  the local face worn and a retry finishes it, reusing what it made.
  versionConflict and entryOutOfRange refuse a stale or out-of-range read.

  Both holder-only (Reach::Holder), classified Keyed for retry, Mutating
  for the MCP guard. `pnm persona profile compose` and `pnm persona
  attribute promote`. The design note records what the built form changed:
  the `profile` noun, no inline findings (analyze with `candidate` is the
  pre-write warning), no facetId, self-asserted-only reuse, and §9.7's
  DID minting left for its own design.

- **vta**: TSP is on by default, and setup checks the mediator carries it ([#1622](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1622))

Keyring VTI-33. TSP is the preferred transport across the stack, but a
  default VTA build could not receive it. `tsp` joins vta-service's and
  vta-enclave's default features; the setup wizard pre-ticks TSP, and a setup
  file enables it unless it says `tsp = false` — including a `[services]`
  block given without a `tsp` key, which gets its own deserializer so the
  runtime `ServicesConfig` can keep its `false` default (a hand-written config
  that never mentions TSP must not start claiming it).

  On-by-default is only safe if the mediator `#tsp` names routes TSP, so setup
  now checks: a mediator it creates is created with `#tsp`; an existing one is
  resolved and its DID document read for a `TSPTransport` service (by type).
  Without one the wizard drops TSP and says so, and `--from` refuses, both
  before anything is minted. An unresolvable mediator gets a warning.

  Existing VTAs are unchanged; `pnm services tsp enable` adds TSP. CI's
  `tsp transport` step duplicated the default build and now builds without
  `tsp` instead.

  Behaviour change: a `--from` file whose existing mediator advertises no
  `TSPTransport` now fails setup unless it sets `services.tsp = false`.

- **acl**: `key-export` is its own capability, and minting a DID needs `KeyMint`, not admin ([#1619](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1619))

Keyring finding VTI-23: `webvh/dids/create` and `keys/export-secret` both checked
  for the admin role, so a least-privilege manager was impossible for the persona
  lifecycle — an `initiator` holds `KeyMint` and `Sign` and was refused both.

  ## Minting a DID: `KeyMint`

  Minting a DID mints its keys, which `initiator` is already trusted to do. The
  gate in `create_did_webvh` is now `KeyMint`, so a manager on `initiator` can mint
  personas. The context check is unchanged and still bounds *where*.

  It reads the caller's **entry**, so a narrowing that removes `KeyMint` stops the
  next call — the rule every capability gate has followed since #1279. That needs
  the ACL keyspace in `CreateDidWebvhDeps`, as `acl_ks: Option<&KeyspaceHandle>`:
  `Some` from both live constructors and from provisioning; `None` only for the
  offline CLI and first-boot setup, whose claims are synthesized under a DID that is
  deliberately in no ACL — so reading the store would find no entry and fall back to
  the role anyway. The gate is extracted as `ensure_may_mint` so it can be tested as
  the code that runs, rather than by a test that mirrors it.

  ## Exporting a key: a new `KeyExport` capability

  VTI-VTA-003 is normative here:

  > Where a VTA supports exporting derived key material, that export MUST be gated
  > by a capability distinct from the capability to use the key, and MUST be
  > audited.

  The admin-role check was not that. It coupled export to being an admin, so export
  could neither be granted below admin nor narrowed away from one. `KeyExport` is
  now the gate; scope and auditing inside `get_key_secret` are unchanged.

  **Only `admin` derives it.** That is deliberate, and it is the answer to the half
  of VTI-23 this does not grant. An `initiator` holds `Sign`, which is the signing
  oracle — its whole guarantee is that the key never leaves — and VTI-VTA-002 makes
  performing the operation the norm and exporting it the exception, because an
  exported key stays with whoever holds it after their authority is withdrawn. A
  manager that needs to act as a persona signs through the oracle.

  `KeyExport` is role-derived, not additive, so naming it on an `initiator` grants
  nothing. Making it both admin-derived *and* grantable would need a change to
  `effective_capabilities`' invariant (a capability is either derived or additive,
  never both), which was considered and not taken.

  ## One behaviour change to know about

  An admin who was **narrowed** under #1279 could export until now, because the
  role check ignored narrowing. Their stored set could not name `key-export` — it
  did not exist — so after this they cannot. That is the narrowing working as
  intended, closing the one power it could not previously restrict. Un-narrowed
  admins keep everything.

  `KeyExport` is not in the published `device/_shared/0.2` enum, and
  `PUBLISHED_CAPABILITIES` lists that enum positively, so it lands in `ext` as an
  ecosystem-local capability rather than leaking into a closed schema.

  ## Follow-up outside this repository

  The TS console keeps a hand-maintained copy of the role table
  (`acl-capabilities.json`, synced from this repo's `origin/main`). It must be
  re-synced after this merges, or it will under-report an admin's authority.

  ## Tests

  - Role table: admin derives `KeyExport`; no other role does; it narrows away
    from an admin; naming it on an initiator grants nothing.
  - `keys/export-secret`: an initiator is refused at the gate; an admin passes it;
    a narrowed admin is refused. The last is the one the old role floor would have
    let through — verified by restoring it.
  - `ensure_may_mint`: an initiator may mint; a reader may not; a narrowing
    without `KeyMint` stops the next mint — verified to fail when the entry is
    ignored; offline callers fall back to the role.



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

- **vta**: Warn at boot when approval rules exist but policy enforcement is off ([#1633](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1633))

Keyring KR-22 (Refs #1608). `policy.enforcement` defaults to false and stays
  that way: flipping it would turn every written-but-not-intended policy into a
  gate across existing deployments on upgrade. The defect was the silence — a
  rule written with `pnm approvals require` is stored, listed and explained, and
  then gates nothing, with no signal anywhere that enforcement is off.

  - vta-policy: `unenforced_policies()` (+ `#[non_exhaustive]`
    `UnenforcedPolicies`) reports the approval rules on the enabled declarative
    row and the ids of enabled hand-authored rows. The boot-installed baseline,
    disabled rows and a declarative row carrying only approver sets are not
    counted — none would gate a task with enforcement on.
  - vta-service: on boot with enforcement off, log a WARN naming what is being
    ignored and the exact change (`[policy] enforcement = true` + restart).
    Advisory only: a failure to read the rows is logged and never stops boot.
    The enforcement flag is copied out so the config lock is not held across
    the keyspace read.
  - docs/02-vta/approvals.md: state up front that approvals are opt-in and off
    by default, show the config snippet, and document the boot warning.

- **cli**: A self-hosted VTA is not told to redeploy the log it serves ([#1624](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1624))

Keyring VTI-36. After a service mutation on a self-hosted ("serverless")
  VTA, the CLI said to fetch the log and "redeploy did.jsonl to your host".
  But the VTA serves its own did.jsonl from its store at the DID's canonical
  path, read per request, so the new entry is already published — the host
  the operator was told to redeploy to is the VTA. The hint now says so,
  names the URL, and notes the resolver cache window; only a copy published
  elsewhere needs replacing. The offline `vta services` surface says the
  entry is served once the daemon starts.

  `dids edit` on a self-hosted DID the VTA manages for someone else (a
  community's) still gets the redeploy advice, which is right there, now
  without calling it "this VTA's DID".

- **vta**: Refuse `services.tsp = true` on a build without the `tsp` feature ([#1620](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1620))

* fix(vta): refuse `services.tsp = true` on a build without the `tsp` feature

  Keyring VTI-34. `tsp` is not a default feature, and on a build without it
  `services.tsp = true` was accepted and did nothing: there was no TSP
  receive path, while anything that had published `#tsp` sent peers into it
  under the stack's TSP-first preference. Nothing reported it.

  Startup now refuses the combination with an `AppError::Config` naming both
  fixes, and `enable_tsp` refuses before publishing on such a build. One
  `server::TSP_BUILT` definition feeds both. REST and DIDComm keep their
  silent `cfg! && config` AND, which the reduced CI builds rely on; TSP
  defaults to false, so `tsp = true` is always an explicit choice.

  Behaviour change: a VTA configured with `services.tsp = true` but built
  without `--features tsp` no longer starts.



## [0.37.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.37.0...vta-service-v0.37.1) — 2026-09-21


### Fixed

- **trust-tasks**: Name an upstream failure as one, not as an internal error ([#1609](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1609))

A `ServiceError` at 502/504 — a DID-hosting server or other peer that did
  not answer or refused — fell into the catch-all arm and went out as an
  opaque `internalError`. An openvtc join that failed because the hosting
  server's replies were refused by its mediator (`e.p.limits.queue.sender`)
  showed the user "internal error: the consumer could not complete this
  task", pointing at their own VTA.

  It now goes out as `taskFailed` with `details.reason` =
  `upstream_unavailable` and fixed text. The cause (peer, URL, its body)
  stays in the operator's log, as the framework requires. The SDK recovers
  the reason as `VtaError::Server { status: 502 }`, the variant REST
  already produces for the same failure.



## [0.37.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.36.0...vta-service-v0.37.0) — 2026-09-21


### Added

- **persona**: Keep a pinned value through an edit, and let the holder purge it ([#1606](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1606))

Implements the retention half of trustoverip/dtgwg-trust-tasks-tf#538
  (design note docs/05-design-notes/persona-context-first.md §9.1).

  A pin ({ref, pinVersion}) is for the counterparty who verified a value
  and must keep being shown it -- after a name change, the bank that has
  not been told yet. The store did not keep the version an edit replaced,
  so a pin resolved stale from the first edit onward: pinning worked only
  until the one event it exists for.

  Retained by reference (new vta-persona `retention` module, `pav:` keys):
  - An edit keeps the version it replaces when a face pins it, and a pin
    is served from that copy.
  - A kept version is reaped the moment no face pins it (after profile put
    and delete); an edit nothing pins keeps nothing.
  - Deleting the attribute drops every kept version with it.
  - Attribute.retained_versions lists what is kept and the faces pinning
    it, on attribute/list; filled on read, never stored.
  - A face pinning a kept version still presents that value, so the
    correlation index counts it among what the face carries, and a face's
    own analysis treats such a pin as carried rather than as the live
    attribute.

  The holder's override: persona/attribute/purge-version/1.0 removes kept
  versions (named, or all), re-pushes and names every face that pinned one
  (stalePins). Those faces present the entry as stale -- never the current
  value, which the holder did not choose for that counterparty. The current
  version is refused (currentVersion); that is attribute/delete. New
  PersonaStore::purge_versions, VtaClient::persona_attribute_purge_version,
  `pnm persona attribute purge-version`.

  profile/put now refuses a pin to a version neither current nor kept with
  the spec's pinnedVersionUnavailable code, naming the pins, instead of
  storing a face that presents nothing for that entry.

- **persona**: Say which entry is a face's name — entry slots ([#1605](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1605))

* build: require trust-tasks-rs 0.21.8 for persona slots and kept versions

  0.21.8 publishes trustoverip/dtgwg-trust-tasks-tf#538: the optional
  ProfileEntry and ResolvedClaim `slot`, Attribute.retainedVersions, the
  duplicateSlot codes, and persona/attribute/purge-version/1.0.



### Fixed

- **did-webvh**: Serialize versionTime log updates ([#1599](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1599))

* fix(did-webvh): serialize versionTime log updates

  Use one current-time policy for TEE genesis and runtime did:webvh
  updates. Wait for the next valid whole-second boundary, rechecking
  after wall-clock rollback, instead of backdating entries.

  Serialize same-DID log appends within a VTA process and add regression
  coverage for rapid updates, concurrent appends, legacy timestamps, and
  TEE genesis followed by an immediate validated update.



## [0.36.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.35.0...vta-service-v0.36.0) — 2026-09-21


### Added

- **persona**: Say who holds an old value, where an edit landed, and what a context may call a face ([#1597](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1597))


### Fixed

- **persona**: Carry the holder's label into resolved claims ([#1596](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1596))
- **persona**: Correlate values faces carry, and honour profileId ([#1594](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1594))


## [0.35.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.34.1...vta-service-v0.35.0) — 2026-09-20


### Added

- **vta**: Report the subtree and the host copies a context delete could not remove ([#1577](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1577))

Takes trust-tasks 0.21.4, which added the two members the context-delete work
  needed and had nowhere to put (trustoverip/dtgwg-trust-tasks-tf#513).

  `subContexts` on `vta/contexts/preview-delete/1.0`. The preview already
  measured the subtree — #1576 made every array the union over it — but could
  not say which contexts those arrays covered, so both CLIs and the browser
  console each derived the list from `contexts/list` and matched paths
  themselves. Three copies of the agent's own cascade rule, none authoritative,
  in front of a destructive prompt. The agent decides what the cascade reaches;
  it now says so, and the consumers read it.

  `daemonCleanupErrors` on `vta/contexts/delete/1.0`. A DID whose hosting server
  would not confirm removing the published log left the deletion reported as a
  plain success, with the orphan visible only in the agent's own logs — which is
  the shape of the defect this whole change set started from. It is the
  subtree-wide form of the `daemonCleanupError` that `webvh/dids/delete/1.0`
  already reports for one DID, and both CLIs now print it after the deletion
  rather than letting a partial success read as a complete one.



### Fixed

- **tsp**: Take the SDK's re-establish fix and drop the local copy ([#1588](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1588))

#1582 worked around a race inside `TspOps::send_reestablishing`: its readiness
  read and its `SendInvite` are two separate awaits on the relationship store, and
  the peer can move our half between them — its own invite arrives, `None` +
  `ReceiveInvite` leaves us `InviteReceived`, and `SendInvite` is legal only from
  `None`. The refused invite took the payload down with it, and the D6 recovery
  reported a peer that "did not answer" a request it had never been sent.

  The workaround was a local copy of the SDK's three steps with the tolerance
  added. `affinidi-messaging-sdk` 0.26.12 (affinidi-tdk-rs#838) does that re-read
  itself, so `TspTransport::send_reestablishing` delegates again and the local
  `invite_refusal_is_benign` and its tests are gone — one owner for the decision
  rather than two that can drift.

  Two things this bump settles beyond the deletion:

  - **`vtc-service` is fixed by it.** Its registry client
    (`registry::messaging::send_tsp`) calls the SDK's form directly and never had
    the workaround. #1582 left it alone because the syncer's backoff — the one
    retry owner on that path — re-sent through the transient failure, so it
    self-healed on the next attempt. Now it does not fail in the first place.
  - **The requirement names the patch: `0.26.12`, not `0.26`.** Every
    `affinidi-messaging-sdk` requirement in the workspace moves, because on `^0.26`
    a lockfile resolving 0.26.11 would put the race back with nothing local left to
    catch it. A floor that is load-bearing rather than tidy.

  What stays from #1582 is the part the SDK cannot fix: `recover_send_tsp` telling
  `Timeout`, `Cancelled` and `SendFailed(reason)` apart instead of reporting all
  three as a silent peer, and the `AnsweringPeer` harness recording what it
  received and sent. That is what made the upstream defect readable in one CI run,
  and it is VTA-side either way.

  Design note `tsp-relationship-recovery.md` D6a updated to say where the fix now
  lives.

- **tsp**: A peer's invite landing mid-recovery must not lose the resend ([#1582](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1582))

The D6 reply-timeout recovery (`recover_send_tsp`) resets our half of the TSP
  relationship and re-establishes it with the payload riding behind the invite
  (§3.6). `TspOps::send_reestablishing` does that in three steps, and the first
  two are separate awaits on the relationship store: read the send readiness,
  then `SendInvite`. The peer can move our half in between — its own invite
  arrives, `None` + `ReceiveInvite` leaves us `InviteReceived`, and `SendInvite`
  is legal only from `None`. The invite is then refused with

      invalid transition: SendInvite in state InviteReceived

  and the payload is never sent.

  That is not a failed recovery. It is the outcome the invite existed to produce,
  reached from the other side: a relationship is on record again, and
  `admits_application_message()` is true for every state but `None`. And the
  collision is commonest exactly where recovery is — two endpoints repairing the
  same broken relationship at once is what a mediator restart or a VTA redeploy
  produces.

  So `TspTransport::send_reestablishing` spells the three steps out rather than
  calling the SDK's combined form, and answers a refused invite by re-reading the
  store rather than by matching on the error's text: our half no longer `None`
  means carry on to the payload; still `None` means the invite failed for its own
  reasons and that error stands. The payload is sent exactly once either way.
  `invite_refusal_is_benign` carries that decision as a pure function with its own
  tests — the race itself lives between two awaits inside the SDK and cannot be
  staged in a test, so the decision is what gets pinned.

  Found through `d6_recovers_a_reply_from_an_answering_peer`, which had failed six
  of the last ten `Test (workspace)` runs on main. The answering peer's
  spawn-time `relate` is the colliding invite and the window is two store reads,
  so it is a coin flip under load — and it never showed in the isolated
  `transport-harness` step, only in the full parallel suite.

  Two diagnosis defects made it unreadable, both fixed here:

  - `recover_send_tsp` collapsed `Timeout`, `Cancelled` and `SendFailed(reason)`
    into "`<peer>` did not answer over TSP after re-establishing the
    relationship", so a frame that never left this VTA was reported as a silent
    peer and sent every reader to the wrong endpoint. The steady-state `send_tsp`
    beside it already told the three apart.
  - The `AnsweringPeer` harness discarded every fault inside its loop — `Err(_) =>
    break` on the socket, `let _ = send_document(…)` on the reply. It now records
    what it received and sent, and the assertion prints it; `received 0
    document(s)` is what named the cause.

  The same race is open in `vtc-service`'s registry client, which calls the SDK's
  combined form. There it surfaces as a transient `Unreachable` and the syncer's
  backoff — the one retry owner on that path — re-sends into a store that by then
  reads `HandshakeInFlight`, so it self-heals on the next attempt. Left as is
  deliberately; a one-shot recovery has no such owner, which is why the VTA's arm
  could not.

  Design note: `docs/05-design-notes/tsp-relationship-recovery.md` D6a.

- **resolver**: Take the shared DID resolver instead of building one ([#1581](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1581))

* fix(resolver): take the shared DID resolver instead of building one

  Twelve call sites across `vta-service`, `cnm-cli` and `vtc-service` each
  constructed their own `DIDCacheClient`. A client owns its cache, so the
  same DID was fetched once per construction rather than once per process,
  and a `did:webvh` host saw a burst of requests for what is one logical
  operation — enough to earn a 429 from its own rate limiter.

  Every one of them built
  `DIDCacheConfigBuilder::default().with_host_policy(webvh_host_policy())`,
  which is byte-for-byte what `build_did_cache_config(None)` produces, so
  taking `shared_did_resolver_from_env()` preserves behaviour and collapses
  twelve caches into the one the SDK already keeps per runtime, sidecar URL
  and host policy.

  It also fixes a second problem those sites had: by calling
  `DIDCacheClient::new` directly they never read `PNM_RESOLVER_URL`, so an
  operator who had configured a resolver sidecar — the documented mitigation
  for exactly this load — did not get it on any of these paths. The env var
  existed to spare the SDK's public API, and these call sites went around
  it.

  Three sites are deliberately left alone, and each looks convertible:

  - `vtc-service/src/server.rs` and `room-host/src/main.rs` build a plain
    default with no host policy. Converting them would add
    `webvh_host_policy()` and change which hosts are permitted — a
    security-relevant change, not a caching one, and not one to make inside
    this change.
  - `pnm-cli/src/bootstrap.rs` passes `None` on purpose. Bootstrap resolves
    the DID locally so the operator verifies the SCID and signed log on
    their own machine rather than trusting a sidecar; that `None` is the
    trust boundary, not an oversight.

  Adds the test that was missing for the property all of this now rests on:
  that two callers on one runtime get one resolver. Sharing could have
  broken and every converted site would have quietly gone back to a private
  cache with nothing failing.

  Reported as VTI-19 by the Keyring wallet team, who saw one command fetch
  `/.well-known/did.jsonl` forty times in five minutes.

- **step-up**: Route delegated pushes to an approver's own mediator ([#1579](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1579))

* fix(step-up): route delegated pushes to an approver's own mediator

  `approver_mediator` returned `None` for any DID that was not `did:key`, so
  a `did:webvh` or `did:peer` approver was never pushed to. All four call
  sites give up at that point — `consent_request.rs` (approver and requester
  notices), `consent.rs` (wake) and `step_up.rs` (delegated step-up) — and
  each one sits upstream of everything that would otherwise reach the
  device: the TSP attempt, the DIDComm forward, and `trigger_gateway_wake`.
  One gate therefore starved three delivery paths at once, which is why the
  symptom presented from several directions: a consent request that stayed
  queued, an idle approver that was never roused, and a delegated step-up
  that fell back to the relay every time.

  The predicate now resolves the approver's DID document and reads the
  mediator from its `DIDCommMessaging` service, matching on service `type`
  per the workspace transport rules. `did:key` keeps its existing behaviour —
  it cannot advertise a service, so it routes through the VTA's configured
  mediator, where the holder registered it.

  A routable approver deliberately does **not** fall back to the configured
  mediator when its document names none. Forwarding to a mediator the
  approver is not registered with does not reach them, and spends a slot of
  this VTA's sender-queue allowance to do nothing; `None` (relay fallback)
  is the honest answer.

  Resolution is bounded by a 5s timeout. Every call site awaits this inline
  on a request path while the push it gates is documented as best-effort, so
  an approver whose DID host is slow must not hold the caller's response
  open. The shared `AppState::did_resolver` is used rather than a fresh
  resolver, so the cache absorbs repeat pushes to the same approver.

  The three call sites that read `[messaging] mediator_did` under the config
  read-lock now clone it and drop the lock first: the route decision is
  network I/O and holding the lock across it would stall config writers.

  Reported as VTI-26 and VTI-24 by the Keyring wallet team, who hit it with
  `did:webvh` phone approvers.

- **vta**: Answer the contexts family's declared error codes, and stop distinguishing "not yours" from "not there" ([#1580](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1580))

The `vta/contexts/*` specifications declare eight extended error codes. The
  VTA emitted none of them. Worse than the missing codes: the answers it gave
  instead leaked which context ids are real.

  ## The leak

  Every id-taking task checked scope and existence separately, and reported
  them separately:

      auth.require_context(id)?;                       // 403, names the id back
      get_context(..).ok_or(AppError::NotFound(..))?;  // 404

  So a caller scoped to one context learned, from the difference between the
  two refusals, exactly which other context ids exist. The captured refusal
  reads `permission denied: forbidden: no access to context: cov-real` — it
  confirms the id and hands it back. `create_context` had the same leak
  inverted: it looked the parent up *before* checking scope, so an
  unauthorised caller learned a parent was real before being told it could not
  use it.

  The specifications require the opposite, and say so. `vta/contexts/get`:
  "deliberately does not distinguish 'does not exist' from 'exists but not
  yours'". `update`, `update-did` and `delete` each repeat it as "whether or
  not it exists". `create` names its own code and ties it to `get`'s
  reasoning.

  ## What changed

  `reach_context` is the family's single answer to "does this caller get to
  act on this id" — scope, then existence, one `Unreachable` for both. Six
  operations go through it; `create` gets the same treatment for its parent.

  The operations return a typed `ContextError`, and one `reject_context_error`
  maps it to the code the calling task declares — the slug is read off the
  document, so `get:notFound`, `update:notFound`, `update-did:notFound`,
  `preview-delete:notFound`, `delete:notFound`, `delete:notEmpty` and
  `create:parentNotFound` are all the same match. `From`/`Into` keeps `?`
  working inside and converts back for the transports that carry a status
  rather than a Trust-Task code, so REST and DIDComm need no per-site changes.

- **vta**: Preview the whole subtree a context delete destroys ([#1576](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1576))

`preview_delete_context` collected the named context and nothing else, while
  `delete_context` cascades the whole subtree. Two functions answering
  different questions about the same act, and the preview's was the wrong one.

  A context whose own keyspaces were empty over children holding keys, DIDs
  and grants previewed as holding nothing. Every consumer decides from that
  preview whether the deletion needs `force`, so every consumer decided from
  the wrong set: send `force: false` and the agent refuses with nothing on
  screen explaining why, or — when the parent happens to hold one key — send
  `force: true` and destroy an entire unlisted subtree under a confirmation
  listing one key.

  `collect_subtree_resources` answers for the delete set, and is not a loop
  over the per-context collector. The difference is the ACL classification.
  The per-context question is "does this entry hold *only* this context?",
  which for a subtree gets it backwards: an entry scoped to both `acme` and
  `acme/eng` looks like it holds another context, so a loop reports it twice
  as merely narrowed — when deleting `acme` takes both scopes and the entry
  goes entirely. Asked once against the whole set it comes out as `removed`,
  which is also where the deletion's deepest-first cascade converges. Telling
  an operator that a subject keeps authority it is about to lose completely is
  the one error this preview must not make.

  Both CLI front-ends prompted off that preview and passed `force = true` to
  the deletion regardless, so `vta context delete acme` on a parent that held
  nothing itself took the subtree with no prompt at all. They now name the
  sub-contexts — derived locally, since the task has no member for them yet —
  and count them, and DID templates, toward "does this destroy anything".
  The renderer never printed `didTemplates` and never counted them, so a
  context whose only contents were templates skipped the prompt too.

  Both new tests were confirmed to fail against the old preview.

- **vta**: Delete a context's did:webvh DIDs off their hosting servers, not just locally

Deleting a context cascaded to its sub-contexts and dropped each DID's local record with webvh_store::delete_did plus its log key. That is not a smaller version of deleting the DID; it is a different outcome. The published log stayed on the hosting server, so the DID kept resolving for everyone except the agent that owned it. Credentials the VTA had issued naming it stayed valid, with the only records that could revoke them destroyed. Live sessions authenticated as it kept working. The operator was told the context was deleted, and nothing in the result distinguished the two outcomes.

  Every DID in the subtree now goes through delete_did_webvh_with — the same path pnm did-mgmt dids delete takes — so the host copy is removed, credentials revoked, sessions ended, and the full key-fragment range cleaned up. purge_context_resources no longer deletes DIDs at all: one path, not two, and the weaker one is gone.

  delete_context takes a ContextDidCleanup; None means the caller cannot reach a hosting server, and a context holding DIDs is then refused rather than having its records dropped behind their hosts' backs. DeleteDidOptions::contexts_being_deleted narrows the "a context acts as this DID" blocker to the contexts going away, so a DID some other context acts as is still refused. Blockers are collected across the whole subtree and refuse before anything is destroyed, rather than deleting three contexts' DIDs and refusing on the fourth.

  Ordering is remote-first (VTI R2.1): a local record removed before its host copy is the one state from which the host copy can never be removed.

  deleting_a_context_deletes_its_subtree_dids_on_the_hosting_server holds it, and was confirmed to fail against the old behaviour — webvh_host_deletes() is the only witness that separates the two outcomes, which is why an assertion on the local record let this survive.

- **vta**: Carry a holder grant through an admin rollover instead of deleting it ([#1573](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1573))

Onboarding a client tells the operator to grant `--admin-holder` on the
  ephemeral setup key. Provisioning then rolled that key over to a
  long-term admin DID, wrote the successor's ACL row from
  `CreateAclParams::default()`, and deleted the ephemeral's row in the same
  call. An empty capability list means "whatever the role implies", and
  `persona-holder` is implied by no role — that is the whole point of
  `ADDITIVE_CAPABILITIES` — so the grant the operator had just been told to
  make was destroyed by the operation meant to hand it over.

  Nothing said so. Everything context-scoped kept working, and the loss
  surfaced much later, on a different screen, as a refusal to read the
  holder's own attribute pool: "an administrator scoped to a context and
  holding neither is refused here exactly as an application would be." True,
  and no help at all in working out that a capability had gone missing at
  install time. There was no audit trace either, because nothing had decided
  to drop it.

  `retire_ephemeral_after_rollover` now carries the ephemeral's additive
  capabilities onto its successor before deleting the row. Both provisioning
  paths — `provision_integration` and `provision_admin_rotation` — already
  go through it.

  This is not a scoped admin conferring holder authority, and the guard that
  stops that (`a_scoped_admin_must_not_confer_holder_authority`) is
  untouched. That guard is about an operator *minting* authority over the
  holder's identity. Here the authority already exists, on a DID the same
  operator controls, and is being retired in this same call: the grant moves
  rather than multiplies, and the number of DIDs holding it does not grow.
  The self-service rotation that audits under the same `acl.swap` event
  already carries the whole capability list across (`swap_acl`); this path
  was the one that did not.

  Only additive capabilities are carried. A narrowing list is re-derivable
  from the role and is not lost by omission, and copying one would quietly
  reduce what existing deployments' successors can do — the same class of
  silent change, in the other direction.

  The move is audited as `acl.capabilities.carried` rather than folded into
  the `acl.swap` that follows: a capability moving between DIDs is the part
  a reviewer asks about, and it must be answerable without inferring it from
  two rows that no longer both exist.

- **rate-limit**: Key the per-IP limiter on trusted-proxy CIDRs, not a global XFF flag ([#1562](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1562))

* fix(rate-limit)!: key the per-IP limiter on trusted-proxy CIDRs, not a global XFF flag

  Replaces the boolean `trust_xff` flag with `trust_xff_cidrs: Vec<CIDR>` (VTA + VTC). The per-IP rate limiter now reads `X-Forwarded-For` only when the request's peer address falls inside an explicit trusted-proxy CIDR allowlist, keying on the rightmost entry.

  Fixes two issues with the old flag: an untrusted peer could forge a leading XFF entry to evade its own limit, and every request behind a trusted proxy shared one bucket — one client's burst could 429 unrelated clients.

  Breaking config change: replace `trust_xff = true/false` with `trust_xff_cidrs = ["<cidr>", ...]`.



## [0.34.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.34.0...vta-service-v0.34.1) — 2026-09-18


### Fixed

- **trust-tasks**: Let the spine decide what an inbound document is ([#1567](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1567))

* fix(trust-tasks): let the spine decide what an inbound document is

  Authorization happened in each transport, before the spine saw the
  document. That defeated the ordering the spine documents and relies on --
  'a reply carries no authority and asks for nothing' -- because a reply
  was already refused at the door by the time the spine could recognise it
  as one.

  Under DIDComm the transport's own thid correlation hid it. Under TSP,
  whose binding has no request/response of its own, a DID hosting server's
  answer to a task the VTA had itself sent came back and was ACL-refused as
  though it were unsolicited. From the outside that reads as a missing ACL
  entry, and granting one would hand a peer standing to send requests when
  all it ever needed was to answer.

  A second failure was the same missing idea: an error document was
  dispatched as a request, failed validation, and was answered with another
  error -- which the peer then did too. Neither side recognised the other's
  error as terminal, so one failure became a permanent exchange that
  stopped only when the mediator began rate-limiting.

  So a transport now hands over two things, the document and the VID it
  proved, and makes no policy decision at all. accept_from_proven_sender
  asks what the document is and only then decides: an error is terminal and
  answered with nothing; a threaded document goes to its waiter if one
  holds that thread; everything else reaches the ACL as a request.

  Threading alone deliberately does not make a reply. A step-up
  approve-response and a task-consent/decision both thread to the request
  that provoked them and are still requests -- they carry the approval --
  so the waiter decides, and with nobody waiting the document falls through
  to the normal pipeline. Treating threading as proof would have stranded
  every ceremony waiting on a human.

- **budget**: Derive a client's Trust Task budget from the VTA's own timeout ([#1566](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1566))

A client's budget and the VTA's were two unrelated literals in two crates,
  and they inverted. create_did_webvh allowed 60s; the VTA, relaying the mint
  to a DID hosting server, spends up to TSP_REPLY_TIMEOUT_SECS on the first
  send and the same again on the 7.2.2 self-repair resend. Observed live:
  60.27s and 60.58s. The caller stopped listening a few hundred milliseconds
  before the real error arrived, on every attempt, so the operator saw a bare
  timeout and never the diagnosis.

  Neither number was wrong alone. What was missing was anything relating them,
  so nothing could notice they had crossed.

  vta-sdk gains a budget module holding the shared TSP_REPLY_TIMEOUT_SECS --
  vta-service now reads it instead of keeping a second copy that can drift --
  plus the derived floor and the list of tasks the VTA answers by calling a
  third party. dispatch_trust_task raises a relaying task's budget to clear
  that floor, at the one point every transport and every caller passes
  through, including consumers outside this workspace.

  The list is conservative: a task that relays under any payload is listed,
  because a URI cannot tell that services/enable is didcomm-kind or that a
  webvh DID is server-managed. Over-listing costs a slower report of a peer
  that is gone; under-listing costs the silent timeout this exists to prevent.

  create was not alone -- every webvh verb shipped at 30s or 60s, all below
  the floor, so delete, update, rotate-keys, register-with-server and the
  agent-name ops all carried the same latent inversion.



## [0.34.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.33.0...vta-service-v0.34.0) — 2026-09-18


### Added

- **vta-service**: Route a cross-mediator TSP send nested for metadata privacy ([#1559](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1559))

TSP's metadata-privacy benefit is realised only across mediators: with a nested
  send each intermediary sees only the next hop, never the final recipient. Until
  now every VTA outbound TSP send used the single-intermediary
  `send_routed([our_mediator, recipient])`, which names the recipient as a visible
  route hop — so a peer on a different mediator was either unreachable or reached
  with no privacy gain.

  Add `TspTransport::send_metadata_private(recipient, peer_mediator, body)`, which
  mirrors the SDK's own `ATM::send_to` gate: when the peer's mediator differs from
  ours, seal the inner message end-to-end to the recipient, wrap it in a Nested
  envelope sealed to the peer's mediator, and route `[our_mediator, peer_mediator]`
  so our mediator (the only intermediary before the peer's) never learns the
  recipient; when they share a mediator — the reference single-mediator topology —
  fall back to the unchanged direct routed send, since there is no intermediary to
  hide the recipient from.

  The peer's mediator DID needs no extra resolution: it is the `#tsp` service
  endpoint the outbound path already read when selecting TSP, so `Outbound::send`
  threads that `endpoint` down through `send_tsp` -> `send_and_await` ->
  `send_metadata_private`. The recovery/re-establish path stays a direct routed send
  (the SDK has no nested re-establishing form, and a §7.2.2 drop recovery values
  getting the reply through over metadata privacy) — the steady-state send is the
  one that nests.

  Covered by two `transport-harness` tests over a two-mediator `TestTopology`: a
  cross-mediator send is received and unpacked by a peer on the other mediator
  (delivery proves nesting — a direct route could not cross), and a same-mediator
  send still delivers over the direct fallback.

- **sealed-transfer**: A template-bootstrap variant that can carry a second signing key ([#1556](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1556))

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

- **vta-service**: Re-form a dropped TSP relationship on the outbound send path (D6) ([#1549](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1549))

* feat(vta-service): re-form a dropped TSP relationship on the outbound send path (D6)

  Wires the upstream single-flight `RecoveryCoordinator` into the VTA's
  server-initiated TSP sends — the coordinator-grade counterpart to the client-side
  per-call self-repair ([#1544](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1544)), and design note `tsp-relationship-recovery.md`'s D6.

  Every VTA-initiated TSP send funnels through `operations::outbound::send_tsp`. On
  a reply-timeout — the §7.2.2 silent-drop signature — it now asks one shared
  `RecoveryCoordinator` (on `AppState`, keyed by `(our_vid, their_vid)`) whether to
  act: `Start` gives the call the single-flight token, so concurrent sends to one
  lost peer coalesce onto a single re-invite rather than storming it; `Backoff` /
  `GiveUp` cap a genuinely-down peer. On `Start` it resets our stale local half
  (safe against a false positive via D2's reconcile) and, for a task classified
  blind-retry-safe in `vta_sdk::retry_safety`, re-invites and resends once via
  `send_reestablishing`; a task that could double-execute is only healed
  (re-invited, no resend), matching the #1544 gate.

  New on `TspTransport`: `reset_relationship`, `send_reestablishing`, `relate`
  (re-invite only), `our_vid`. The reply timeout becomes a `TspSender` field
  (default the 30s const) only so a test can shorten it.

  Tests (`test_support::transport_harness_tests`): `d6_drives_recovery_on_a_reply_timeout`
  asserts the coordinator is consulted and one recovery runs against a
  routable-but-silent orphan peer; `d6_coalesces_concurrent_recoveries` asserts two
  concurrent recoveries for one peer record a single attempt (single-flight). Both
  are non-vacuous by construction — no coordinator call means zero attempts, no
  coalescing means two.

  Scope note: this is the coordinator wiring for the VTA outbound seam. The VTC
  registry seam is handled separately (reset-only) by feat/vtc-tsp-d4-reset. A full
  end-to-end success-path test (a responding peer that recovers a reply) needs a
  responding-peer harness and is a noted follow-up; the reply-success arm here is
  the trivial passthrough over the SDK-tested `send_reestablishing`.



### Fixed

- **sealed-transfer**: A V1 bundle must still open, whatever its keys decode to ([#1561](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1561))

#1556 made the V1 -> V2 key-material lift **refuse** any key whose multicodec it
  could not classify, and argued for it: a key this build cannot classify is one it
  should not install. #1557 then pointed every runner at the V2 path.

  Together those apply the strictness to **every V1 bundle from every existing
  VTA** — rejecting, at open time, what the V1 path had always accepted, over a
  field the V1 path did not even have:

      WorkflowFailed("could not open returned bundle: sealed reply could not be
      decoded: key material for 'did:key:z6MkAdminMediator' carries a public key
      whose multicodec names no algorithm this build knows")

  This blocks the open Release PR ([#1552](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1552)), which is the only thing standing between
  `main` and a published `vta-sdk`.

  ## The reversal

  Each key's type now comes from its multicodec prefix when that classifies — the
  bytes are the ground truth about the bytes — and from what the V1 format
  **defines** the slot to be when it does not.

  That is not a default. `DidKeyMaterial` documents its two slots as an Ed25519
  signing keypair and an X25519 key-agreement keypair, and the format admits
  nothing else; "V1" *means* that pair. Reading the multicodec was only ever a
  cross-check on a format that already states the answer, and failing closed on it
  bought nothing:

  - Nobody acts on `key_type` for the classical pair. The consumer decodes the
    private half with its own explicit codec check
    (`VtcKeyBundle::ed25519_private_bytes`), so a mislabelled pair cannot reach a
    signer.
  - Refusing, by contrast, could fail provisioning outright for a bundle that
    worked yesterday.

  **An additional signing key is still never inferred.** Those exist only in a V2
  bundle, where the producer stated the algorithm outright — and there `key_type`
  *is* load-bearing, because it selects the cryptosuite. The inference is confined
  to the one place the format fixes the answer.

  ## How it was missed, which is the more useful half

  `cargo test -p vta-sdk --all-features` is a Feature combos step. It was not in
  the CI command list I worked from, so it was never run: `cargo test --workspace`
  takes default features and never compiles `provision_client_e2e` at all.
  `--all-features` was run for *clippy* only, which compiles the tests but does not
  execute them — so the regression was invisible to everything that did run.

  This is the trap CLAUDE.md and the PQC plan both name — "a feature-gated module
  is silently not compiled" — reached from the one angle neither spells out: the
  gate hiding a *test*, not a module.

  All fourteen Feature combos commands now pass locally, not just the two that
  failed.

- **webvh**: Select a transport by the sender's live capability, not the build feature ([#1560](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1560))

VTC setup began failing after Dogwood with an opaque `internalError`
  ("the consumer could not complete this task; the request itself was
  accepted"). The real cause, in the VTA log:

      trust task failed with an internal error
      cause=TSP was selected but this node has no TSP transport;
            it should not have been offered

  During provisioning the VTA publishes the new DID to its did-hosting
  server. That server advertises TSP, so the transport seam selected TSP —
  but the request arrived over the DIDComm handler, whose `WebvhDeps::
  from_vta_state` constructs the seam with `tsp: None` (it holds no TSP
  socket). `send_tsp` then hit its "no TSP sender" guard and turned the
  whole provision into an internal error instead of falling to the DIDComm
  the two parties genuinely share.

  The defect: `pick_transport` decided selectability from the compile-time
  `OUTBOUND_SUPPORTED` const, which names TSP in any `tsp`-feature build,
  and never consulted the runtime `Outbound.tsp`. `TspSender::
  from_app_state`'s own doc comment promised "absence here removes TSP from
  selection rather than failing at send time" — but nothing implemented it.

  This is the tail of #1483, which unified onto the seam so a TSP did-host
  is reached over TSP, but left `from_vta_state` passing `tsp: None` while
  the seam kept reading the static const. Before #1483 the webvh selector
  ignored TSP, so `tsp: None` was harmless; after it, it is a live fault.



## [0.33.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.32.0...vta-service-v0.33.0) — 2026-09-17


### Added

- **vta-sdk**: A TSP client re-forms a dropped relationship and retries a safe task ([#1544](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1544))

TSP Rev 3 §7.2.2 is symmetric and silent: if the VTA loses its half of a
  relationship (idle eviction, key rotation, a fresh redeploy) it *drops* the
  peer's next frame with no reply. A fresh `pnm` process recovers on its own
  because it re-invites every run ([#1540](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1540)). A client whose relationship store still
  reads "related" — a long-lived process, or a durable store — never re-invites
  (`relate` short-circuits on the local state) and just times out, forever.

  This wires the client-side send-path self-repair — the first consumer of
  `affinidi-messaging-sdk`'s `reset_relationship` in this workspace, and design
  note `tsp-relationship-recovery.md`'s D4. `VtaClient::dispatch_trust_task` now
  treats a TSP reply-timeout as a possible §7.2.2 drop and, across all three leg
  shapes (pure, multiplexed, separate), re-forms the relationship — reset the
  local half to `None`, re-invite through the existing `relate` — leaning on D2's
  reconcile transition so the reset is safe even when the peer had not actually
  forgotten.

  The resend is gated on `vta_sdk::retry_safety`, because a §7.2.2 drop is
  indistinguishable from a lost reply and a blind resend is only safe when a second
  execution does no harm: a `ReadOnly`/`RetrySafe` task is resent once here; a
  `Keyed`/`KeyedSecret`/unknown task is *healed* (so the next attempt lands) but
  its resend is left to `VtaClient::idempotent`, the one retry owner that holds a
  stable key. So this never double-executes a mutation and never stacks a second
  retry loop on the idempotency one. It is the synchronous, per-call form — a
  single inline retry, no single-flight/backoff coordinator (that stays for the
  D6 outbox integration).

- **tsp**: The VTC persists + answers TSP relationships and relates before sending to the registry (Rev 3 §7.2.2) ([#1543](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1543))

The VTC is a server like the VTA, but its TSP was half-wired: it drove the
  delivery layer yet built the ATM with a bare `ATMConfig::builder().build()`
  (in-memory relationship store, wiped on restart), its `handle_tsp` had no
  relationship-control answering arm, and `MessagingRegistryClient` sent Trust
  Tasks to the trust-registry with a plain `send_routed` and no relationship. So
  the registry §7.2.2-dropped every frame ("no relationship with ...trust-registry"),
  and a VTC restart would have dropped the registry's replies too.

  Bring the VTC to VTA parity:

    - Lift the durable relationship-store adapter (`KeyspaceRelationshipKv` +
      `maintenance_loop`) out of `vta-service` into a shared, feature-gated
      `vti_common::relationship_store`, alongside `VtiOutboxStore`. `vta-service`
      now re-exports it and keeps only its VTA-specific §7.2.2 drop telemetry.
    - Inject the store into the VTC ATM (`with_relationship_store`) over a new
      `tsp_relationships` keyspace — distinct from the VTC's social-graph
      `relationships`, and excluded from backup (transport state). Spawn the
      boot-enumerate + idle-eviction maintenance loop once at startup.
    - `handle_tsp` now answers `InboundKind::RelationshipControl` via a
      `decide_control` policy (accept an invite, record an accept, answer a
      cancel) — the ACL gate stays at the Trust Task layer.
    - `MessagingRegistryClient` sends over `send_reestablishing`: it forms the
      relationship (sends an invite) when readiness demands, then sends the
      payload (§3.6). A `TODO(D4)` marks the reply-timeout reset that belongs at
      the correlated-reply wait site.

  This is the sender-and-responder half of the same recovery work already landed
  in `vta-service` and the trust-registry. The `VtaClient`/`SessionStore` Auto
  path is a different client and was handled separately ([#1540](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1540)).

- **did-templates**: Clients carry a post-quantum template on the task version that can hold it ([#1542](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1542))

The last piece of Phase 2. A `keys` block now travels end to end: authored by an
  operator, sent on a task version that can express it, accepted by the VTA,
  minted with the right algorithm, recorded as what it is, published in the
  document, and read correctly by a verifier.

  ## The task version follows the template version

  `create` and `update` pick their URI from `template.schema_version` rather than
  always sending 3.0.

  Always sending 3.0 would break this client against every VTA deployed before
  3.0 existed, for templates those VTAs serve perfectly well. A `schemaVersion` 1
  template has nothing 2.0 cannot express, so demanding 3.0 buys nothing and costs
  compatibility. A `schemaVersion` 2 template genuinely cannot travel on 2.0, so
  demanding 3.0 turns a silent failure into `UnsupportedType` naming the version —
  and an older VTA could not mint the keys that template asks for either, so the
  refusal is the correct answer rather than an obstacle.

  Reads go to 3.0 unconditionally, because a 2.0 read now refuses to return a v2
  record: a client pinned to 2.0 could not see post-quantum templates at all.

  ## A gap #1538 left, closed here

  That PR's ceiling guarded what a caller could SEND and not what the service
  would RETURN. A `schemaVersion` 2 template fetched through a 2.0 read came back
  carrying a `keys` block, under a response schema that pins `schemaVersion` to
  `const: 1` and sets `additionalProperties: false` — the caller received a
  document its own specification says cannot exist.

  `list` refuses the whole listing rather than filtering. Quietly dropping v2
  templates would be worse than an error: an operator would see a list with the
  post-quantum templates missing and conclude they had never been created.

  ## Censuses, again

  `retry_safety` required the new URIs classified, and `ALL_URIS` required them
  registered before a classification was allowed to name them. Both are
  mechanical; recording them because the pair together is what stops a URI being
  served, retried or classified without the other two knowing.

  One e2e test failed correctly: its scripted responder answered `list/2.0` while
  the client had moved to 3.0, so it returned `no handler`. Moved, with a note —
  a future reader hitting that should find the reason rather than assume the
  responder is broken.

  Workspace and VTC suites clean; clippy clean under `-D warnings`; rustfmt clean.

- **did-templates**: The VTA accepts did-templates 3.0 alongside 2.0 ([#1538](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1538))

Registers `create`, `update`, `get` and `list` at 3.0 — the versions whose
  template schema can carry a `keys` block — and bumps `trust-tasks-rs` to 0.21.3,
  which is the release that publishes them.

  `delete` and `render` are deliberately absent. Neither carries a template shape,
  so neither gained a 3.0.

  ## Not a cutover, and not an ad-hoc dual-accept

  This surface's precedent is a clean cutover: the twelve 1.0 URIs were dropped in
  the change that introduced 2.0. That was right there — 1.0 carried two competing
  scope hierarchies, so keeping it meant keeping the ambiguity.

  It is wrong here. 2.0 has no defect; it simply cannot express a post-quantum
  template, and remains a correct way to manage a v1 one. A cutover would force
  every client to update in lockstep with the VTA for no safety gain.

  So this uses the mechanism the repository already has for exactly this:
  `SUPERSEDED_TASKS`. Both versions dispatch, a 2.0 response carries
  `supersededBy` so the caller learns where to go, and the usage counter lets
  removal wait on an observed zero rather than a guessed date. `every_dual_accepted_spec_marks_its_older_forms_superseded`
  already enforces the invariant I was otherwise about to assert by hand.

  ## The ceiling, which is the part nothing else would catch

  `parse_payload` is plain serde on a hand-rolled body type — there is no
  per-version schema validation at runtime, so the task URI is the ONLY thing
  carrying the spec version. Once 2.0 and 3.0 reach one handler they are
  indistinguishable inside it, and a 2.0 caller could send a `schemaVersion` 2
  template with a `keys` block that `vta/_shared/0.1` forbids by pinning
  `schemaVersion` to `const: 1`.

  That would leave this service quietly more permissive than the specification it
  publishes, and nothing would notice: the conformance fixtures check payload
  shapes, not which URI dispatched them.

  So the handler reads its own dispatching URI and holds the template to what that
  version can express. An unrecognised version gets the NARROW ceiling — defaulting
  permissive would mean a future version silently accepting templates it never
  promised to, invisibly.

  ## Three things the conformance census caught

  Worth recording, because each would have shipped:

  1. **Serving 3.0 URIs against a registry that did not know them.** VTI pinned
     `trust-tasks-rs` 0.21.1; the 3.0 specs are in 0.21.3.
  2. **A made-up spec URI in my own test fixture** — twice, including the bare
     stem, because the produced-URI census greps source for spec-URI literals. It
     is now derived from `TASK_DID_TEMPLATES_CREATE_3_0` by stripping the version,
     so no literal exists and the test survives the URI moving.
  3. **Four dispatched URIs with no witness.**

  On the third: the new witnesses carry a `schemaVersion` 2 template, not the
  existing v1 fixture. A 3.0 witness carrying a v1 template would pass while
  proving nothing about the `keys` block 3.0 exists for — and would keep passing if
  that block were dropped from the published schema. The fixture publishes both key
  slots, so it also exercises the rule that a declared slot whose placeholder never
  appears is refused.

  Workspace and VTC suites clean; clippy clean under `-D warnings`; rustfmt clean.



## [0.32.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.31.0...vta-service-v0.32.0) — 2026-09-17


### Added

- **tsp**: Surface §7.2.2 relationship-gate drops as telemetry (D8) ([#1536](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1536))

The event that was invisible when the recovery workstream's incident happened — an inbound TSP application message dropped because the VTA holds no relationship with the sender — is now a queryable telemetry event, so a spike is an operational alarm rather than a scatter of error logs (design note tsp-relationship-recovery.md, D8).

  - vti-common: new TelemetryKind::TspRelationshipDropped (BREAKING — the enum is not non_exhaustive; carries a count field). No internal exhaustive match breaks — all sites construct.

  - vta-service build_messaging injects an Arc<AtomicU64> into the ATM via with_relationship_drop_counter (affinidi-messaging-sdk 0.26.7); the SDK gate increments it on every drop.

  - A drop_telemetry_loop spawned ONCE at server startup samples the counter each minute and records a TspRelationshipDropped event with the delta. Spawned beside the eviction sweep, not in build_messaging (which re-runs per reconnect).

  tsp-gated; non-tsp build unaffected. release-plz owns the version bump (the semver-report red is expected for the breaking variant).

- **tsp**: Durable-store maintenance — boot enumerate + idle eviction sweep (D6/D9) ([#1534](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1534))

Wires the D6/D9 SDK cores (affinidi-messaging-sdk 0.26.6) into the VTA:

  - KeyspaceRelationshipKv gains scan_prefix over the keyspace's prefix_iter_raw (keys are plaintext, values decrypted — the invariant the sweep relies on).

  - maintenance_loop logs how many TSP relationships survived a restart (D9 observability) then periodically evicts idle ones (D6/D5, 7-day default).

  - Spawned ONCE at server startup over its own store handle on the relationships keyspace — deliberately NOT in build_messaging, which re-runs per mediator reconnect and would leak a sweep task per reconnect.

  Bumps the sdk lock to 0.26.6 (affinidi/affinidi-tdk-rs#815). tsp-gated; non-tsp build unaffected. Design: docs/05-design-notes/tsp-relationship-recovery.md (D6/D9).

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

- **tsp**: Persist TSP relationship state across restarts ([#1531](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1531))

* feat(tsp): persist TSP relationship state across restarts

  Rev 3 §7.2.2 has an endpoint silently drop application traffic from a VID it holds no relationship with. Every VTA ATM::new builds ATMConfig::builder().build() with no relationship store, so it gets the SDK's in-memory default — wiped on restart. A restarted VTA therefore forgets every TSP peer and drops their traffic until each re-handshakes, with no visible error (the failure that started this workstream).

  This injects a durable RelationshipStore backed by an encrypted fjall keyspace:

  - vta-keyspaces: a 'relationships' keyspace, added to ALL, EXCLUDED_FROM_BACKUP (re-establishable and DID-scoped, like sessions) and classified Cascade for DID deletion (protocol state keyed by the VID, like cache/outbox). Both census tests pass.

  - KeyspaceRelationshipKv (messaging/tsp_relationship_store.rs): a RelationshipKv over one KeyspaceHandle. Encryption-at-rest is uniform — the handle is opened via the same apply_encryption(store.keyspace(..)) as every other keyspace.

  - build_messaging (the long-lived TSP listener) injects PersistentRelationshipStore over that adapter via with_relationship_store, #[cfg(feature = tsp)]. The keyspace is opened beside outbox_ks in server.rs and threaded through MessagingConnect; both build_messaging callers pass it.

  Blocked on an affinidi-messaging-sdk release carrying the durable-store types (RelationshipKv, PersistentRelationshipStore) — affinidi/affinidi-tdk-rs#814. cargo check -p vta-service --features tsp fails on exactly those two symbols; everything else type-checks. Draft until that release lands. Design: docs/05-design-notes/tsp-relationship-recovery.md.

- **did-templates**: A template declares which algorithms its keys use ([#1530](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1530))

`schemaVersion` 2 adds a `keys` block: each slot says what it is for and which
  algorithms are acceptable, most preferred first.

      "keys": {
        "signing": { "purpose": "signing", "algorithms": ["mldsa44", "ed25519"] },
        "ka":      { "purpose": "keyAgreement", "algorithms": ["x25519"] }
      }

  A list rather than one algorithm because a fleet does not migrate atomically:
  this says *mint ML-DSA-44 if this VTA can, otherwise Ed25519*, so one template
  serves a VTA with post-quantum support and one without, and stops being a
  fallback the day the fleet finishes upgrading.

  ## v1 is v2 with the historical keys block

  The idea the whole change rests on. A `schemaVersion` 1 template has no `keys`
  block and is not thereby key-less — it means the pair this stack has always
  minted, which is exactly what its `{SIGNING_KEY_MB}` and `{KA_KEY_MB}`
  placeholders refer to. `DidTemplate::key_slots()` returns that, so a v1 and a v2
  template take one code path and raising `SCHEMA_VERSION_MAX` cannot change how a
  v1 template renders. A test asserts every built-in still declares exactly the
  Ed25519/X25519 pair, and fails by name when the default is perturbed.

  The slot-to-placeholder rule is mechanical — `{SLOT_UPPERCASE}_KEY_MB` — and was
  chosen so `signing` and `ka` produce the two names v1 already uses rather than
  being special-cased.

  ## What validation refuses, and why each would otherwise be silent

  - **A `keys` block on a v1 template.** Ignoring it means a template asking for
    ML-DSA gets Ed25519 without complaint — a deployment that believes it is
    post-quantum and is not.
  - **An empty algorithm list.** "No preference" would inherit whatever the
    implementation defaulted to, which is the same failure by another route.
  - **An algorithm that cannot serve its purpose** (X25519 signing, ML-DSA
    agreeing). The alternative is a well-formed DID document whose `keyAgreement`
    entry nothing can use.
  - **A declared slot the document never publishes.** The key is minted and not
    published, so every verifier still sees only the classical key while the
    operator believes otherwise — and a derivation path is consumed forever. This
    check caught this PR's own test fixture, which is the best argument for it.
  - **A slot placeholder no slot declares**, which would render as a literal.

  ## Breaking

  `DidTemplate` gains a field, so a struct literal no longer compiles — one
  conformance fixture in `vta-service`, fixed here. `DidTemplate` is deliberately
  NOT marked `#[non_exhaustive]`: that would break every external literal
  permanently to save one in-workspace call site, and templates are authored as
  JSON rather than built by hand.



## [0.31.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.30.0...vta-service-v0.31.0) — 2026-09-16


### Added

- **tsp**: Answer an inbound relationship request, instead of recording it and going quiet ([#1525](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1525))

The last functional piece of Rev 3. `affinidi-messaging-sdk` 0.26.4 surfaces a
  TSP relationship control message as `InboundKind::RelationshipControl` instead
  of dropping it after recording; `handle_tsp` now answers one.

  A relationship request is not traffic and must not reach the Trust Task spine:
  it carries no envelope, so dispatching it would answer a perfectly valid
  control message with "this is not a Trust Task envelope".

  ## The ACL gate is NOT here, and that was decided by building it here first

  The plan recorded this as the open question, and the first implementation put
  the gate on the invite: a sender with no ACL entry got an explicit
  `cancel_relationship` (XRFD) rather than §7.2.2's prescribed silent drop. The
  justification was diagnosability — a silent endpoint is indistinguishable from
  a broken transport, so an explicit refusal turns silence into an answer.

  Building it showed the argument runs the other way. A peer sends its invite and
  its first Trust Task together, which §3.6 expressly permits. Refusing the invite
  means §7.2.2 then drops the Trust Task, so the peer's actual request goes
  unanswered — and the XRFD it does get is a *control* message its application
  layer never sees. The gate produced exactly the silence it was meant to prevent.

- **backup**: Back up a DIDComm/TSP-only VTA with the chunkedTrustTask algorithm ([#1522](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1522))

* build(deps): trust-tasks-rs 0.21.1, the release carrying the chunked backup specs

  0.21.1 is the first release with `vta/backup/get-chunk/1.0`,
  `put-chunk/1.0`, `initiate-{export,import}/1.1` and
  `finalize-import/1.1` (trustoverip/dtgwg-trust-tasks-tf#474). A
  dispatched URI the registry has no schema for fails
  `every_served_uri_has_a_published_spec_or_is_tracked_debt`, so the floor
  moves with the tasks that need it.

- **vta-service**: Tune the VTA's rate limits at runtime ([#1519](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1519))

* feat(vta-service)!: tune the VTA's rate limits at runtime

  The per-IP limiters were tower_governor layers built once with the router, so
  changing a quota needed a config edit and a restart — exactly when an operator
  facing 429s can least afford one.

  The limiters are now our own axum middleware over governor's keyed limiter
  (already in the graph via tower_governor, whose spoof-safe client-IP key
  extractors are reused unchanged). The running service reads the four [server]
  quotas from the shared config on every request and swaps in fresh buckets when
  a quota changes; a change resets that limiter's buckets, and a patch that
  leaves a quota alone keeps them. trust_xff stays restart-only. The 429 contract
  is unchanged.

  rate_limit_interval_secs, rate_limit_burst, did_log_rate_limit_interval_secs
  and did_log_rate_limit_burst are registered in the config registry as mutable
  integer keys, applied live and persisted to config.toml: intervals 1-3600,
  bursts 1-10000, super-admin only, through config/patch like every other key.
  Their names come from vta_sdk::rate_limit, which the 429 hints also use.
  pnm and cnm `config update` gain --rate-limit-interval-secs,
  --rate-limit-burst, --did-log-rate-limit-interval-secs and
  --did-log-rate-limit-burst; `config get` shows the keys.

  Adds docs/02-vta/rate-limiting.md and links it from the docs index,
  non-interactive setup and the setup example.



### Fixed

- **vta-service**: Box handlers at the dispatch seam so debug builds don't overflow ([#1526](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1526))

The macro-generated `dispatch_typed` awaited every Trust-Task handler inline in
  its match arms, so the single dispatch future — and the enclosing
  `dispatch_trust_task_core` that the DIDComm and TSP inbound paths both call —
  was sized to the heaviest handler's future and grew with every heavy arm added.
  Debug builds don't elide that layout, so the first inbound Trust Task overflowed
  the worker-thread stack, which reads as (but is not) infinite recursion.

  Box each handler at the dispatch seam (`Box::pin($handler(..)).await`), so every
  arm is a pointer's worth of future and the match frame stays flat regardless of
  handler size. The boxed future is a concrete `Pin<Box<_>>`, so it stays `Send`.

  This makes three prior workarounds redundant, all removed:
  - the four per-handler `Box::pin`s #1522 added inside the backup 1.1 handlers,
  - the `op!` macro's per-operation boxing in services.rs (simplified to a plain
    `match $call.await`),
  - the hand-spawned 32 MiB threads on the two heaviest mock_vta tests, which now
    run as ordinary `#[tokio::test]`s on the default libtest stack and serve as
    the regression guards.

  A new mock_vta test, `heavy_trust_task_dispatches_on_default_stack`, drives a
  chunked `initiate-export/1.1` (a full state export inline — the largest handler
  #1522 hand-boxed) through the full inbound dispatch spine on the default stack.
  Unbox the seam and it overflows again.

  `room_owner.rs`'s handler-internal box is kept as defense-in-depth (its comment
  corrected) because no default-stack test exercises the `anchor` handler.

- **webvh**: Refuse to delete a DID whose hosting server is unregistered ([#1518](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1518))

`dids delete` on a DID whose `server_id` was no longer registered deleted the
  local record and skipped the delete on the hosting server without reporting
  it. `get_server` returning `None` set no `daemon_cleanup_error`, so the published
  did.jsonl stayed live on the host, and the only credentials that could remove
  it (the record's mnemonic and the DID's keys) were deleted with the record.

  VTI R2.1 (Remote-First): no local commit before the remote effect. The deletion
  now refuses up front, before revoking or deleting anything, as a `Conflict`
  blocker on REST, DIDComm and TSP. The message names the fix: re-register the
  server with `servers add --id <id> --did <server-did>` and retry. The offline
  preview shows the same blocker. Serverless DIDs are unaffected.

  `vta did-mgmt dids delete --local-only` is the explicit opt-in for a host that
  is gone for good, where `servers add` cannot succeed because the server DID no
  longer resolves. It is honoured only for an unregistered server. For a
  registered or serverless DID it is refused. The result says the host copy
  remains. It is offline-only because the `vta/webvh/dids/delete/1.0` payload is
  generated from the specification with `additionalProperties: false`. An online
  opt-in needs a `localOnly` member in dtgwg-trust-tasks-tf first.

  `pnm did-mgmt dids delete` also discarded `daemonCleanupError`, the partial
  success the specification says a consumer MUST surface, because the SDK's
  `delete_did_webvh` returns `()`. The new
  `VtaClient::delete_did_webvh_with_outcome` returns the generated response type,
  and the CLI prints the warning.

  Library additions: `DeleteDidOptions`, `delete_did_webvh_with`,
  `plan_did_deletion_with`, and `MockVta::webvh_host_deletes`.



## [0.30.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.29.0...vta-service-v0.30.0) — 2026-09-16


### Added

- **cli**: Name removal commands `delete`, and say what a delete leaves behind ([#1513](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1513))

* feat(cli): name removal commands `delete`, and say what a delete leaves behind

  Removal commands across pnm, cnm and the offline vta CLI are named
  `delete`. Each old name stays accepted as a hidden alias, so no script
  breaks:

  - `did-mgmt servers remove` -> `did-mgmt servers delete` (pnm + vta)
  - `pnm vta remove` -> `pnm vta delete`
  - `cnm community remove` -> `cnm community delete` (gains --yes/-y)
  - `pnm memory forget` -> `pnm memory delete`
  - `vta approvals disable` -> `vta approvals delete-all` (`disable` still
    works and prints a note naming the new command)

  Where a delete is not complete, the command now says what remains and
  how to remove it: `vta delete` / `community delete` keep the VTA's ACL
  entry (the notice prints the `acl delete <did>` that revokes it);
  `servers delete` lists DIDs still registered against the server, whose
  logs stay hosted there; `vault delete` / `cred-vault delete` without
  --force name `purge` / `--force`.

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

- **tsp**: Adopt Rev 3, and give a TSP session a way to form a relationship ([#1512](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1512))

* docs(tsp): inventory what Rev 3 costs this repository

  Trust Spanning Protocol Rev 3 changed the crypto mode, the version byte,
  the long count-code prefix, the ciphertext code and layout, the `-E`
  count's meaning, the signature code and every payload layout at once.
  There is no compatibility mode: nothing a Rev 2 peer packs can be
  unpacked by a Rev 3 one, in either direction. So the stack flips
  together, and this repository is the last part of it with no plan
  written down.

  The inventory was produced by reading the `tsp-rev3` branch of
  affinidi-tdk-rs against this repository's own call sites, so it names
  files rather than describing intentions. Three things worth knowing
  without reading it:

  **The functional change is one arm.** §7.2.2 says an endpoint SHOULD
  drop an application message from a VID it holds no relationship with,
  and the SDK gates on that by default. SDK 0.22's `unpack_message`
  returns an `InboundTsp` enum instead of a payload, and its `Control`
  variant is what `handle_tsp` has to grow: record the invite, then decide
  whether to accept it. `affinidi-messaging-didcomm-service`'s listener is
  a worked reference for the shape.

  **It fails silently.** A dropped message answers nothing, so a VTA that
  does not answer invites looks from every client like a transport that
  accepts connections and never replies. The wallet already sends the
  invite and waits five seconds before sending anyway, which means an
  unmigrated VTA that does not gate keeps working and one that does goes
  quiet — and neither state produces an error anyone can see. That is the
  reason this is written down before the work rather than during it.

  **There is an authorization decision to take.** Whether the VTA accepts
  an invite from any authenticated sender, or only from one the ACL
  already knows. The narrow reading breaks provisioning — a wallet talks
  to the VTA *in order to* be provisioned — so the broad one is almost
  certainly right, but it should be a decision rather than whatever the
  first implementer assumes.

  No code change. The work is blocked on an `affinidi-tdk` release
  carrying `affinidi-tsp` 0.2.0, and this workspace deliberately has no
  `[patch.crates-io]` to get ahead with — the note at the bottom of
  Cargo.toml records the duplicate-`vta-sdk` incident that removed it.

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



### Fixed

- **backup**: Typed refusals for backup on a DIDComm/TSP-only VTA ([#1516](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1516))

The descriptor flow (`pnm backup export|import`) is REST-only: its
  `stream` algorithm moves the bytes over the VTA's HTTPS blob endpoint.
  A DIDComm/TSP-only VTA could not be backed up remotely, and every layer
  reported that badly.

  - SDK: `post_trust_task` refused DIDComm/TSP clients with `Validation`
    ("your request is wrong") although the same request succeeds over
    REST. It now returns `VtaError::UnsupportedTransport` naming
    `--transport rest`, as do `download_blob`/`upload_blob` when a client
    has no REST leg (their 429 → `RateLimited` mapping is unchanged). A
    DIDComm client's `rest_url` is still not used: it can come from the
    caller rather than from an advertised `VTARest` service, and the flow
    must not downgrade past what the peer advertises.
  - Server: a VTA with no `public_url` answered `initiate-*` with an opaque
    `internalError`, after already staging the bundle. It now refuses up
    front with the code `vta/backup/initiate-{export,import}/1.0` declare,
    `<slug>:transportUnavailable`, and the client maps that to
    `UnsupportedTransport`.
  - CLI: `--use-rest-legacy` on a DIDComm client silently sent the whole
    envelope as one mediator message (refused above 1 MiB, seen as a
    timeout). It now warns with the size caveat and `--transport rest`.
    Import no longer uploads the bytes twice: the commit finalizes the
    previewed bundle (new `VtaClient::backup_finalize_import`), and
    re-uploads only when the slot was already collected (not-found). A
    conflict is surfaced rather than retried, because it may mean "already
    committed" and commit is not idempotent.
  - retry_safety: initiate-export's reply carries the secret
    `transportToken`, not complete-export's; the classifications were
    swapped to match (initiate-export → KeyedSecret, complete-export →
    Keyed) so the token is never cached in the dedup store.
  - Docs: stale status line, non-existent offline `vta backup` command,
    the appstate note's claim that blobs work for DIDComm clients, the SDK
    "works on every transport" claim, and an operator note on backup for a
    DIDComm/TSP-only VTA. The planned transfer algorithm is renamed
    `chunkedTrustTask` (SPEC §4.10 casing) and specified upstream in
    trustoverip/dtgwg-trust-tasks-tf#474.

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

- **tsp**: One transport for TSP, and it must carry a mediator ([#1507](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1507))

`pnm did-mgmt dids create` against a did-host advertising `#tsp` failed
  instantly with `trust task failed [internalError]`, and in the VTA's log:

      bad gateway: `did:webvh:...:dids.ic3.dev` could not be reached over TSP:
      Config error: No Mediator is configured for this Profile

  The VTA held two `ATMProfile`s for its own DID. `server::init_auth` built one
  with **no mediator** and parked it in `AppState.tsp_profile`, reasoning that
  unsealing a TSP envelope reads the decryption key from the ATM's secrets
  resolver and so needs no route. `messaging::service::build_messaging` built the
  mediator-bearing one and kept it inside `VtaMessaging`, where only the inbound
  loop could see it.

  That reasoning is false. Every TSP entry point in the messaging SDK resolves the
  mediator off the profile handed to it: `TspOps::pack` and `unpack_bytes` call
  `ATMProfile::dids()`, and `send_raw` calls it alongside
  `get_mediator_rest_endpoint()`. All three answer `ConfigError("No Mediator is
  configured for this Profile")` without one, before any I/O — so that profile
  could neither send *nor* unseal, and the vault `tsp-message` path it was built
  for had never worked either.

  It stayed invisible because a mediator-less profile is selectable: right type,
  registers on an ATM without complaint, fails only when asked to do work. The VTA
  answered TSP correctly throughout, because `handle_tsp` seals replies on the
  other profile. When #1482/#1483 taught the outbound seam to *initiate* over TSP,
  it sealed on the profile `AppState` held, and every TSP send died inside the SDK.

  Consolidated onto one type, `messaging::tsp_transport::TspTransport`: the ATM,
  the profile registered on it, and the mediator read off that profile. Its
  constructor calls `dids()`, so a mediator-less profile cannot become a transport
  and the defect is no longer expressible.

  - `handle_tsp` uses the session transport `build_messaging` now builds, so
    `mediator_did` leaves `run_inbound_loop`, `handle_inbound` and `handle_tsp` —
    it was threaded past a DIDComm arm that discarded it. A session whose profile
    cannot route fails the connect instead of coming up able to receive and not to
    answer.
  - `outbound::TspSender` holds a `TspTransport` instead of a mediator copied out
    of `AppConfig`: one fact, one source, nothing to disagree.
  - `step_up::try_push_over_tsp` drops its `mediator_did` argument; the caller's
    `approver_mediator` still gates whether a push happens and still picks the
    DIDComm fallback's route.
  - `operations::vault::upsert::unseal_tsp_secret` takes the transport rather than
    an ATM and a profile that came from different places.
  - `AppState.tsp_profile` is removed. `AppState::tsp_transport()` is the only way
    in, and `None` means no live mediator session — which drops TSP from transport
    selection rather than choosing it and then failing to send.

  The two ATMs stay, and that is deliberate. `AppState.atm` has no socket and no
  mediator by design: vault release, proxy-login and the DIDComm-envelope auth path
  pack and unpack through it with no profile at all, and must keep working on a
  REST-only VTA and while a session is down. Two ATMs with different lifetimes was
  never the defect; two profiles, one of which could not work, was.

  Nothing caught this because `MockVta::start_with_transports` reproduced the same
  split — it ran the inbound loop but left the bridge a placeholder and built its
  own mediator-less profile, so it could only ever answer. It now publishes the
  wiring the way `MessagingConnect::connect_once` does, and three tests hold the
  line:

  - `the_vta_can_initiate_a_tsp_send_not_only_answer_one` drives a real routed send
    through the embedded mediator, and reproduces the reported error verbatim when
    the old profile is put back;
  - `tsp_is_not_offered_before_a_mediator_session_exists` pins selection to the
    live session rather than to config;
  - `atm_profile_mediator_census` fails the build on any `ATMProfile::new(...,
    None)` under `vta-service/src`, with an empty allowlist.



## [0.29.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.28.0...vta-service-v0.29.0) — 2026-09-16


### Added

- **keys**: ML-DSA key types, and one codec table instead of two ([#1502](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1502))


## [0.28.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.27.1...vta-service-v0.28.0) — 2026-09-15


### Fixed

- **tsp**: Every client seals Trust Tasks in the binding envelope ([#1488](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1488))

#1478 gave the VTA's TSP receiver the published `trust-tasks-tsp` binding and
  cut the browser wallet over with it. Every Rust client kept sealing the bare
  document, so the VTA refused all of them:

      refused a TSP frame that is not a binding envelope
        reason=TSP payload is not a `…/binding/tsp/0.1/envelope` envelope
               (got `…/spec/messaging/ping/0.1`)

  A TSP trust ping, and `keys/export-secret/0.1` from openvtc, are the two that
  were reported; the cause is one missing call, in the send funnels every TSP
  client in this workspace goes through — `TspSession::send_document` (so
  `announce`, `request`, and the mobile approver), `DIDCommSession::
  send_tsp_document` (so `request_tsp`, so every `VtaClient` trust task on TSP),
  and the two `TspPingSession` probes behind `pnm health`.

  ## The binding is now one module, not one per crate



## [0.27.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.27.0...vta-service-v0.27.1) — 2026-09-14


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

- **pnm-cli**: Anchor TEE bootstrap connect by DID and PCR0 ([#1454](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1454))

* fix(pnm-cli): anchor TEE bootstrap connect by DID and PCR0

  Add mutually exclusive --vta-did and --vta-url targets. Resolve WebVH locally without guessing a URL on failure, preserve the advertised REST endpoint, and reject credentials for a different VTA DID.

  Accept a pinned PCR0 as the online connect trust anchor without requiring the server-generated digest or an opt-out warning. Preserve explicit digest opt-out warnings, conflicting-flag errors, and mandatory offline digest verification.

  Add regression tests for target selection, strict endpoint resolution, credential identity checks, and anchor combinations. Update the PNM quick start and TEE bootstrap guide.

- **webvh**: Clamp versionTime against the previous log entry ([#1456](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1456))

* fix(tee): backdate WebVH genesis versionTime

  The TEE genesis path used the library's current-time default while
  runtime updates used PR #600's backdated timestamps. This caused the
  first update to have a lower versionTime than genesis, making the DID
  unresolvable.

  Apply the shared PR #600 backdating policy to TEE genesis and move the
  helper into vta-support so both TEE and service paths use one implementation.



## [0.27.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.26.0...vta-service-v0.27.0) — 2026-09-12


### Security

- **resolver**: Refuse did:webvh resolution to non-public hosts by default ([#1448](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1448))


## [0.26.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.25.1...vta-service-v0.26.0) — 2026-09-10


### Added

- **audit**: Write the VTA's audit log as a hash chain ([#1420](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1420))

* feat(audit): write the VTA's audit log as a hash chain

  The sink writes envelopes through the shared writer rather than flat
  rows: each entry commits to its predecessor, and the actor and any
  DID-shaped target are committed under a keyed hash with the plaintext
  beside them, so an erasure can null the plaintext while the row stays
  correlatable and the chain still verifies.

  The chain opens with the creation of the key that chains it. The key is
  established on the first write — there is nothing to audit before a
  node can act, and a node cannot act before it has somewhere to record
  what it did — so the first entry is the record of that key coming into
  existence, committing to its id. A verifier reading from the start
  learns which key the entries after it are hashed under, from an entry
  hashed under that same key.

  The keyspace and the storage-key format are unchanged except for one
  addition. The seconds stay the leading field, because the retention
  sweep compares keys against a cutoff in that shape and a different
  leading field would make every chained row sort past every cutoff and
  never expire. The nanoseconds are new and are not optional: whole
  seconds put two entries written in the same second in uuid order, so a
  verifier reading in key order sees them out of chain order and reports
  a break in a chain that is intact — a false alarm indistinguishable
  from the thing it exists to detect. The tests found this rather than
  review.

  The read path now accepts both shapes. A reader that knows only one
  does not fail loudly; it skips what it cannot parse, so a reader that
  knew only the older shape would have reported a log that stops at the
  moment chaining began.



### Changed

- **audit**: One construction point for the audit sink, and the prerequisites for chaining it ([#1412](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1412))

* refactor(audit): build the keyspace audit sink in one place

  The workspace built the same sink over the same keyspace in
  thirty-one places, including three times inside one function
  (run_create_did_webvh, which already had one in scope two hundred
  lines above the other two). Each was somewhere a later change to what
  a VTA's audit writes would have to be found and repeated.

  There is now one constructor, vta_audit::shared_keyspace_sink, and
  every caller goes through it. A server still takes its sink from
  AppState — that path was already correct, and its comment already said
  why. The factory is for the callers with no AppState to take one from:
  offline CLI commands, setup, sweepers and tests.

  No behaviour change. The next change to this subsystem — writing
  chained envelopes rather than flat rows — is now one edit instead of a
  search.



### Security

- **keys**: Domain-separate the opaque signing oracle ([#1417](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1417))

The generic signing operation signs an octet string a caller supplies,
  under a key the caller names. Authorization bounds which key signs — by
  context, by the context's signable-keys policy, by the entry's own key
  narrowing — and says nothing about what the bytes will be taken to
  mean. A caller authorized to sign for one purpose could obtain a
  signature that verifies as something else: an assertion in another
  protocol, a token, a proof over a document the principal never saw.

  Payloads the VTA cannot parse are now framed under a domain tag before
  signing, so the signature verifies as a VTA opaque-signing payload and
  as nothing else. This does not make signing arbitrary bytes safe; it
  makes the result unusable outside the domain it was requested in.

  The domain is an argument rather than a blanket prefix because one
  caller must not be framed: the data-integrity proof signer builds bytes
  whose meaning its own specification has already established, and
  framing those again would produce a proof a conforming verifier
  rejects. Each call site now states which case it is in, and the two are
  not interchangeable.



## [0.25.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.24.1...vta-service-v0.25.0) — 2026-09-09


### Added

- **persona**: Say whether a link crosses a part of the holder's life ([#1342](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1342))

Serves the members added in dtgwg-trust-tasks-tf#408, published in
  trust-tasks-rs 0.18.10: `crossesFacets` and `facetIds` on a finding,
  `facetId` on each `sharedWith` location. This needs a floor of 0.18.10 —
  the spine validates OUTGOING responses, so under an older schema an analysis
  that fully succeeded would come back 500 `responseSchemaViolation` — and no
  longer moves one: main reached 0.18.11 while this sat open, which satisfies
  it. The bump this branch carried is dropped rather than resolved downward.

  **Severity is how linkable. Facets are whether the holder minds.** Nothing
  here touches `severity`, and that is the design rather than an omission. A
  value shared between two profiles in one facet still links them for anyone
  who sees both — the holder's filing changes nothing a counterparty can do —
  so softening severity on intent would report a false all-clear. What the
  facets add is a second axis: which of these findings the holder would
  actually want to act on.

  **Absent is unknown, not false.** `crosses_facets` is `Option<bool>` and is
  `None` when the holder keeps no facets, because `false` asserts these
  identities sit in one part of a life and an agent with no facets has made no
  such finding. `FacetIndex::any` is what carries that distinction, which is
  why the index is a struct rather than a map.

  **An unarranged profile is not a second facet.** Only distinct, named facets
  count toward a crossing. Counting "no facet" as one would make every holder
  who has arranged one part of their life and not the rest see a crossing on
  everything they own — the dismissal problem arriving from the other
  direction.

  `facet_index` is built once per analysis for the reason `disclosure_index`
  is: `analyze_correlation` with no `attributeId` walks the whole pool, and
  the per-finding shape re-lists every facet for every finding.

  The conformance witness now exercises the three new members rather than
  merely permitting them — they are the ones added last, and an outgoing
  member the embedded schema has not caught up with is a 500 on a call that
  succeeded.

  vta-persona 118/118 (6 new, one per rule above), vta-service lib 1063/1063,
  clippy --all-targets clean.

- **rooms**: Cut over to present/0.2 and issue-authority/0.2 ([#1365](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1365))

The consuming half of trustoverip/dtgwg-trust-tasks-tf#415 and #418, unblocked
  by affinidi/affinidi-tdk-rs#784.

  `trust-tasks-rs` 0.19 carries both new spec versions, but this workspace could
  not take it: `affinidi-messaging-sdk 0.22.0` required 0.18, so pinning 0.19 put
  two `trust-tasks-rs` nodes in the graph and broke `vta-sdk` on `expected
  MediatorAcl, found a different MediatorAcl`. TDK #784 moved the messaging family
  to 0.19 and 0.23.0.

  Taking it exposed pins that had drifted apart underneath: `vta-sdk` was on
  messaging-sdk 0.22 while `vta-service` and the e2e tests were on 0.21, and three
  `trust-tasks-rs` versions were resolving at once. All of it is now consolidated:
  the lockfile holds exactly ONE `trust-tasks-rs` and ONE `affinidi-messaging-sdk`,
  where before it held three of each.

  `rooms/keys/present` 0.1 -> 0.2 and `rooms/owner/issue-authority` 0.1 -> 0.2.
  Both 0.1s are retired upstream. Neither is dual-accepted, deliberately: for
  `present`, 0.1's extra members are exactly the two nothing could honour; for
  `issue-authority`, accepting 0.1 means accepting a request with no `validUntil`,
  which is the thing 0.2 exists to refuse.

  The hand-rolled `validUntil` guard in `room_owner.rs` is deleted. 0.2 makes the
  member REQUIRED, so the generated payload types it as a `DateTime` and the
  envelope schema rejects a request without one before dispatch. Same rule, one
  layer up, which is where a shape constraint belongs.

  `every_witnessed_task_round_trips_through_its_generated_types` refused two
  witnesses that had been green for as long as they existed:

  1. The `issue-authority` witness carried no `validUntil` — a chain root with no
     expiry, the exact request 0.2 forbids, and one this service could have sent.
  2. The `present` witness carried `"audience": "did:key:z6MkHost"` — a HOST DID,
     the precise shape #414 reported as impossible to satisfy, since the field
     named the party that had to PRESENT the credential.

  `room_oracle` emitted `membership` and `authority[]` as JSON **objects**;
  `AuthorityPresentation` types both as strings, and the host's opener reads
  base64url or bare JSON text. So the oracle's output could not deserialize at a
  host at all — `rooms/keys/present` had never worked end to end. It went unseen
  because 0.1's response typed `presentation` as an opaque object; 0.2 names the
  shared component, which turned a runtime refusal nothing exercised into a type
  error. The oracle now serialises each credential. That is the first half of
  have caught all three of these years earlier.

- **rooms**: A browser can be a room member ([#1347](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1347))

* feat(rooms): a `host` feature, so a room's member half reaches wasm

  `vti-rooms` already had two halves and no name for them: `vta-service`
  imports `mls`/`sealed`/`wire` and nothing else, while `vtc-service`,
  `room-host` and `vti-rooms-dtg` import `storage`/`authz`/`audit`. This
  names the second half `host`, on by default, and makes `vti-common`
  optional behind it.

  `vti-common` describes itself as server-side infrastructure and pulls
  axum, fjall and tokio, so it was the whole of what kept a room's member
  code off `wasm32-unknown-unknown`. With it optional,
  `--no-default-features --features mls` builds there — which is what lets
  a browser hold a room's keys itself rather than ask an agent to. See
  `docs/05-design-notes/data-rooms-demo-site.md`.

  The member half needed **no source changes** to get there. That is a
  property of `error.rs`, which deliberately does not use
  `vti_common::error::AppError` because key material is not a service's
  concern; a decision made for its own reasons that paid for itself here.

  `lifecycle` is deliberately left ungated: only hosts consume it today,
  but it needs nothing from `vti-common`, and a member computing a room's
  lifecycle state to explain it on screen should not need a host's
  dependencies.

  Three things about the wasm plumbing, each of which reports as a
  `compile_error!` that reads like an unsupported target:

  - OpenMLS 0.9 has a first-class `js` feature (`web-time` for the
    `SystemTime` wasm lacks, plus getrandom's JS backend). Declared
    per-target rather than as a feature of this crate, so building for
    wasm just works — verified wasm-only: `web-time` appears in the wasm
    tree and not the native one.
  - There are two getrandom majors in the graph. The 0.4 is ours; the 0.2
    arrives transitively under `openmls_rust_crypto` via RustCrypto's
    elliptic-curve stack, so no feature declared here could reach it.
    `getrandom_02` is a feature shim, not a dependency this crate calls.
  - With both declared per-target, **no `RUSTFLAGS` are needed** — the
    `wasm_js` feature alone selects the backend.

  CI gains two steps in the `features` job: clippy on the member half with
  no host, and a wasm32 `--lib` check, so neither property rots silently.

  `vta-service` now takes `default-features = false`: a VTA holds room keys
  and is never a room's host, so it no longer compiles one.

  * feat(rooms): vti-rooms-wasm — a data room's member half, in a browser

  The MLS group, record sealing and the epoch key chain, compiled to
  WebAssembly, so a tab can *be* a member rather than drive an agent that
  is one. `vti-rooms` supplies all of it; this crate is only the boundary,
  and its job is deciding what crosses.

  **Secrets do not cross.** Everything returned is public — a KeyPackage,
  ciphertext, an epoch number — with one deliberate exception: the
  snapshot, which is key material because OpenMLS persists a group through
  its provider rather than as a value. It goes in IndexedDB and nowhere
  else; the docs say so at the method, since it is the one thing here a
  caller could reasonably mishandle.

  ## Two layers, and why

  Every method appears twice: a plain Rust one with the logic, and a
  one-line `#[wasm_bindgen]` wrapper that converts the error. Not
  ceremony — `JsError` and `JsValue` are imported JS functions, so
  constructing one on a native target panics. A crate whose only entry
  points were wrapped would have no reachable native tests at all, and the
  tests worth having are exactly the ones asserting a *failure*.

  Both tests are of that kind, and both are round-trips rather than unit
  assertions, because everything worth catching happens between the steps:

  - a record must not open at a version or under a key it was not sealed
    for — the binding is in the AEAD's associated data, not merely
    alongside it;
  - a snapshot taken before a commit must *refuse* rather than return
    garbage, which is the failure mode a browser member will actually hit
    (a tab closed for a week, reopened after somebody else joined).

  ## Two API decisions

  - **JSON strings in and out**, not `serde-wasm-bindgen`. The structures
    crossing are the published `rooms/*` wire types and JSON is the form
    they already travel in, so the boundary speaks the transport's
    language and there is one fewer representation to get wrong.
  - **`applyCommit` returns `{ epoch, link }`**, not just the epoch. The
    rung is minted in the one moment any party knows both the outgoing and
    incoming keys; it is added to the member's own chain here, and
    returned because it is also what a host stores on their behalf. A
    member who never uploads one keeps their history only as long as this
    browser does.

  ## Size

  A `wasm-release` profile (`opt-level = "z"`, fat LTO, `panic = "abort"`)
  takes the artifact from 693 KB gzipped to **540 KB**. Separate from
  `release` because it trades compile time and native performance for
  bytes — right for one downloaded module, wrong for the services.
  `wasm-opt -Oz` is worth another slice and is not a cargo concern.

  CI reports both sizes rather than gating on a threshold: one picked today
  would be either slack enough to mean nothing or tight enough to fail on a
  dependency's patch release, and what a reviewer needs is the number in
  the log beside the diff that moved it.

  * feat(rooms): gate the browser member on a room invitation

  A VIC is the consent artefact: joining a room is a two-party act and the
  invitation is the other party's half. Ported from vta-service's
  operations::room_invitation, including its check order.

  The gate is on the MEMBER's side, which looks wrong until you ask what it
  defends. Not the room — this key holder. Minting retains a private key
  against a Welcome that may never come, so a key holder that minted for
  anyone is one anyone can fill; and a Welcome carries a group's secrets,
  so accepting an uninvited one holds keys for a room nobody agreed to
  join. The room's own protection is the owner refusing an uninvited key
  package. Two parties, two threats, neither substituting for the other.

  Verification is lexical: the proof is checked against raw public-key
  bytes and a did:key room carries its key in its own name, so a browser
  needs no resolver and cannot be offline. A did:webvh room would need real
  resolution, and that is the one thing this would grow.

  ## A check the original is missing

  Writing a test per clause — rather than one 'a bad invitation is refused'
  case, which passes with any four of five — showed the forgery clause did
  not bite. Nothing binds the proof's verification method to the ISSUER.
  verify_proof_with_public_key checks a signature against whatever bytes it
  is handed, so resolving the method the proof names and verifying against
  that proves somebody signed it, which is also true of a forgery: mint an
  invitation naming the room as issuer, sign it with your own key, point
  the proof at your own verification method, and every other check passes.

  Added here as its own clause. vta-service's copy has the same shape and
  needs the same fix — reported separately; this is a second copy of a gate
  that should live in vti-rooms where both can share it.

  * feat(rooms): the member's key and its authority presentation, in wasm

  Two halves of one thing: everything a member signs is signed in wasm, so
  the private key never crosses into JavaScript.

  The first cut minted the key with WebCrypto and kept the JWK in
  `localStorage` — a raw private key in a page's heap and in a string store
  any script on the origin can read, contradicting this crate's own rule
  that secrets do not cross. Minting it here costs nothing (`ed25519-dalek`
  already arrives through OpenMLS) and leaves JS holding two opaque
  snapshots and no key. `Debug` is hand-written to redact: the places a
  `Debug` reaches — a log line, a panic, a test failure — are exactly the
  places key material must not turn up.

  `present` mints the authority presentation every host task takes:
  attenuate the room's VAC to one action, sign as the member, and return
  `{membership, authority: [leaf, root], nonce}`. Attenuation refuses to
  widen, so asking for more than the room granted fails here — where the
  member can be told why — rather than as a refusal from a host worded as
  though they were at fault.

  ## It takes no `audience` parameter, and that is the point

  `audience` is not who the presentation is addressed to. `verify_chain`
  compares it to the PRESENTER — "the leaf must be presentable by whoever
  is presenting it" — so it is holder binding, and its job is to make a
  captured presentation worthless to anyone else. A browser member always
  presents its own, so the only correct value is its own DID, and offering
  the choice is offering a way to get it wrong.

  Not hypothetical: `vta-cli-common`'s `RoomTarget` passes the HOST's DID
  as the audience, so `pnm-cli rooms --host-did …` mints a leaf bound to an
  audience no presenter can match — refused as `WrongAudience` every time —
  while omitting the flag leaves the presentation bearer-shaped for four
  hours. Its doc states the intent exactly ("with it, a captured
  presentation is worthless to anyone else") and names the wrong party.
  Reported separately.

  Tests assert against `dtg_credentials::authority::verify_chain` itself,
  not a restatement of it: the presentation verifies, a narrowing to `read`
  does not authorise `curate`, over-asking is refused locally, and a
  captured presentation fails for the thief as `WrongAudience` rather than
  as a bad signature. Also pins the shape the server path never produces —
  a browser member is its own agent, so the leaf's subject and the chain
  root's are the same DID.

  * fix(rooms): a presentation travels as strings, not objects

  AuthorityPresentation types membership as a String and authority as a
  Vec<String>: the credential TEXT is the wire form, and vti-rooms-dtg
  decodes base64url or bare JSON on the way in. present() was emitting
  parsed objects, so room-host refused the whole request as "invalid type:
  map, expected a string" — which reads as a malformed payload rather than
  as the shape mismatch it is, and points at the wrong field.

  Found by sending one to a real host rather than by reading the type.

  The root is now passed through exactly as received instead of being
  re-serialised, so nothing on this side can touch the bytes its proof was
  made over. Both tests assert the wire form — that each authority link is
  a string and membership is one too — because a chain that verifies in a
  test and is refused on the wire is the failure this cost an hour to.

  * fix(rooms): the wasm member links a chain the way its hosts verify one

  dtg-credentials 0.7 changed how an authority chain links — a link's
  `parent` went from naming the parent's `id` to naming a *digest* of its
  claims — so a 0.7 `attenuate` and a 0.6 `verify_chain` cannot
  interoperate. The refusal reads as a broken chain rather than a version
  skew:

      chain link 0 names parent `zQmPvoS…`,
      but was presented after `urn:uuid:0647…`

  Found by pointing a browser member at `room-host` and watching a
  perfectly good presentation be refused. Pinned to what the workspace
  verifies with. Reported upstream as OpenVTC/dtg-credentials#22, which
  asks for ordering guidance and a hint in that error message.

- **persona**: Serve persona/facet — the holder's arrangement of their identity ([#1338](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1338))

Implements the three tasks specified in dtgwg-trust-tasks-tf#405, published
  in trust-tasks-rs 0.18.9.

  A holder who uses this model for a while ends up with twenty profiles, and a
  flat list of twenty is a list nobody reads. A facet is the arrangement over
  them — "Work", "Home", "Play" — and it is agent-scoped, like the pool and
  the profiles it groups.

  **An arrangement, not a container.** Nothing is stored inside a facet, and
  `delete_facet` touches no profile and no attribute. There is no cascading
  form because there is no cascading form of the idea: a grouping that could
  take its members with it is a folder, and a holder who reads it as a folder
  is right to be afraid of it. `releasedFaces` reports what now belongs
  nowhere, which is what a screen needs to say what it will look like
  afterwards. `deleting_a_facet_deletes_nothing_it_named` pins it.

  **Membership lives on the facet.** A `facet_id` on `Attribute` would be the
  obvious alternative and is the wrong shape: `attribute/put` REPLACES, and a
  well-behaved consumer does not hold the values it would have to resend —
  `attribute/list` withholds `sensitivity: high` plaintext unless asked by
  name. It would either request every sensitive value the holder owns to
  perform an arrangement that has nothing to do with values, or send a put
  without one and destroy them.



### Changed

- **sdk**: Move the Trust-Task proof verifier down from vti-common ([#1340](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1340))

Pure move plus re-exports; no behaviour changes. It exists so the next
  change can be small: `VtaClient` needs to verify the responses it receives,
  and the verifier it needs already exists one layer up where a client cannot
  reach it.

  `vti-common` was the right home while services verifying their *inbound*
  requests were the only consumer. A client verifying its *replies* is the
  same operation over the same document shape, and `vta-sdk` is the layer both
  can see.

  **The part worth not duplicating is the verification-method resolver.**
  Resolving one looks trivial and is not: a DID document may name its methods
  absolutely (`did:webvh:…:glenn#key-0`) or relatively (`#key-0`), while a
  proof always names them absolutely, so a resolver accepting only the
  spelling it expects refuses perfectly good documents from conforming peers.
  A second copy would drift, and drift in a verifier means refusing honest
  documents or accepting dishonest ones. Writing that copy is what this move
  avoids.

  Behind a new `proof-verify` feature rather than `client`, because
  `vti-common` takes `vta-sdk` with `default-features = false` and must not
  acquire reqwest to keep verifying. It adds no dependency to `vti-common` —
  that crate already depended on `affinidi-data-integrity` and the DID
  resolver directly. `client` enables it: a client that cannot verify its
  replies is the gap being closed.

  The resolver rides in the feature deliberately. Verification is only as good
  as the party it resolves — a `did:key` signer needs no I/O, and a
  `did:webvh` one, which is what a real agent is, cannot be verified without
  resolving its document.

  Call sites that used the module path (`vti_common::auth::di_proof::…`) now
  use the flat re-export, so there is one canonical path rather than an alias
  to go stale. Two doc comments naming the old location updated with them.

  `cargo clippy --workspace --all-targets` clean; `vta-service --lib` 1063
  passed; `vta-sdk` + `vti-common` suites pass, including the four resolver
  tests that moved with the code.



### Fixed

- **rooms**: Bind an invitation's proof to its issuer ([#1353](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1353))

An invitation naming a room as issuer, signed by anybody at all, was
  accepted. Every other clause passed: it is an invitation, the issuer
  field is the room, the subject is the member, the window is open, and
  the proof verifies — against the attacker's own key, which is the one
  the proof named and the one this module went and resolved.

  Nothing looked at *whose* key it was. So anyone could mint themselves an
  invitation to any room, hand it to their own agent, mint a KeyPackage
  against it, accept the Welcome, and hold that room's group keys. The
  invitation is the consent artefact for joining; without this check it
  consented to nothing.

  The fix is four lines, before the resolver call rather than after: a
  credential that cannot be the room's own is refused without a network
  round trip.

  ## How it was found, which is the part worth keeping

  By porting this module to a browser and writing a test per clause instead
  of one "a bad invitation is refused" case. That shape passes with any
  five of six, and did. The module had no unit tests at all — verify() is
  async and takes a `&dyn VerificationKeys`, which reads as needing a
  resolver and a network, when a fifteen-line did:key resolver is enough to
  exercise the whole of it. Four tests added on that.

  The check list in the module docs is renumbered five to six. A doc
  comment that counts its own checks is load-bearing: it is how the next
  reader knows whether one went missing.

- **rooms**: A presentation is bound to its presenter — and dtg-credentials 0.6 → 0.9.1 ([#1356](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1356))

* fix(rooms): bind a presentation to its presenter, not to the host

  `pnm-cli rooms --host-did …` could never work. Every request it made was
  refused as `WrongAudience`, and omitting the flag "worked" only by
  skipping the check it exists to perform — so the flag's two states were
  broken and unprotected.

  `audience` is not who a presentation is addressed to.
  `dtg_credentials::authority::verify_chain` compares it to the PRESENTER —
  "the leaf must be presentable by whoever is presenting it" — so it is
  holder binding, and its whole job is to make a captured presentation
  worthless to whoever captured it. Filled with the host's DID it named a
  party no presenter can ever match.

  The value to bind to was already named a few lines away: `RoomSigner`'s
  doc says "a room request is signed by the party the presentation was
  minted for". This passes exactly that. There is no unbound case left, so
  the warning about one goes, and `--host-did` keeps its real job of naming
  the document's recipient.

  ## The spec says otherwise, and that is filed separately

  `rooms/keys/present/0.1` describes `audience` as "the party the
  presentation is for … a host's identifier, normally". The CLI implemented
  the spec faithfully; the spec and the credential library it runs on
  disagree, identically in dtg-credentials 0.6 and 0.7, so it is not
  version drift.

  This changes the CLI to match the verifier rather than the prose, because
  a presentation that cannot verify protects nobody while being wrong in
  the other direction. Which side should move is a working-group question —
  0.7's own notes point at upstream PR #41, "a key-control demonstration at
  invocation, which removes `audience` as redundant" — and is raised there.

  * fix(rooms)!: stop sending `audience` and `nonce` on rooms/keys/present

  Completes the previous commit, which repointed `audience` at the presenter so
  it would at least verify. It should not be sent at all, and neither should
  `nonce`. Both are removed from `rooms/keys/present` by spec 0.2.

  `audience` named the party that had to PRESENT a credential, not the one it was
  addressed to — so a host DID named somebody no presenter can ever be, and the
  host refused every request. That is now moot: dtg-credentials 0.8.0 removed the
  property and made the real rule explicit, which the VTA was already satisfying.
  The leaf grants to the DID this VTA authenticated, and a host refuses a chain
  whose leaf grants to anyone else. Who may present is established, not declared.

  `nonce` was written into the presentation object, which is closed and has no
  member for it — so a caller supplying one got a presentation the host rejects
  as malformed. It could not have been made to work: every signature in a
  presentation is an ISSUER's, never the presenter's, so a challenge inside it is
  unauthenticated and a replay copies it along with everything else. Freshness is
  the request's, via `issuedAt` and the duplicate-execution rule keyed on
  document `id`.

  ## A second live instance, found while doing this

  `rooms/keys/backfill` passed the caller-named host as the audience in
  `vta-service`, exactly as that spec's normative MUST instructed. Every backfill
  this VTA attempted was refused for the same reason. What actually makes a
  caller-named host safe is that the leaf grants to the VTA: naming a host
  transfers no standing. It does hand that host sight of the principal's
  credentials, which is a disclosure rather than an escalation, and the comment
  now says so.

  ## Nothing binds a presentation to a host, deliberately

  A chain is scoped to the ROOM. One rooted in a room confers nothing anywhere
  else, and any host serving that room would honour it — a room may have more
  than one host, and moving between them without reissuing credentials is the
  point. Binding a request to its destination is `recipient` on the document that
  carries the presentation, per SPEC.md §4.8.2, which its proof covers.

- The last two #1341 fallout failures ([#1359](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1359))

* fix(vta): the hosted-DID services test drives REST directly

  `services_write_paths_against_a_hosted_vta_did` repoints `cfg.vta_did` at a
  `did:webvh` the mock mints at runtime. The agent's response-signing identity
  does not follow — `signing_vm_id` is computed once at boot — so the mock
  answers signed as its `did:key` while claiming to be the hosted DID, and
  `VtaClient` refuses every reply since #1341. The refusal is correct; the
  fixture is what is inconsistent.

  Booting the mock with the hosted identity, which is the obvious repair, fixes
  the signer and not the verification. The DID is minted against `StubWebvhHost`,
  which publishes nothing and answers on loopback under a domain that resolves
  nowhere, so a reply signed as it is unverifiable by any client in any process.
  There is no arrangement of this fixture in which a verifying client accepts an
  answer from a stub-hosted DID.

  The subject of the test is the agent's `services/*` write paths, so the four
  dispatches go over the REST binding directly: the same signed document
  `VtaClient` builds, to the same `/trust-tasks` route, with the same bearer
  token. Everything server-side is unchanged — §7.2 admission, the dispatch
  spine, the handlers, the response proof. Only the client's verification of the
  reply is out of the picture, and it is not what this test covers.

  Making `signing_vm_id` runtime-mutable was the other candidate and is worse: it
  would reshape `AppState` to permit something production forbids, which
  `config_registry_round_trips_and_identity_stays_read_only` exists to record.

- **sdk**: The mock VTA signs its answers, as every real one does ([#1355](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1355))

* fix(sdk): the mock VTA signs its answers, as every real one does

  Third wave of the #1341 regression, and the first to be fixed at the cause
  rather than per-test. Main is red on `vta-service`'s round-trip suite; this
  takes it from 0/10 to 10/10 without touching a single test.

  **The harness never did what production does.** `server.rs` sets
  `signing_vm_id` to `{vta_did}#key-0` for every DID method that is not
  `did:peer`, so a REST-only VTA signs its answers with its own key and needs
  no transport identity to do it. `build_test_app` populated that slot *only*
  from `build_transport_state`, which requires a `did:peer:2` — so a `MockVta`
  answered unsigned where the real thing signs, and every round-trip test
  failed with the client blaming the reply for something the harness had never
  provided.

  **The sentinel had to go, for the reason `TEST_ADMIN_SEED` records.** The
  mock's `did:key:z6MkTestVTA` was not a `did:key` at all — the same mistake
  that note describes fixing for the admin identity, and for the same reason:
  nothing resolves it, so nothing it signs can carry a verifiable proof. It is
  now derived from `TEST_VTA_SEED`, and the 28 references that named the
  literal name the real one.

  Deliberately *not* a full provisioning. The default mock gets a real identity
  and the key behind it, and still no seed records or keystore, so a test that
  asserts an unprovisioned VTA still gets one. Only enough to sign.

  `secret_from_ed25519` carries the sharp edge: `Secret::from_multibase` needs
  the multicodec prefix (`0x80 0x26`, ed25519-priv) and refuses raw bytes with
  `Unsupported key type`, while `decode_private_key_multibase` accepts either.
  The two encodings look interchangeable and are not.

  Also, in the spine: a VTA **configured to sign and unable to** now answers
  with a 500 naming the verification method, instead of silently answering
  unsigned into a client that will refuse it and report the reply as the
  problem. A VTA with no signing identity at all still answers unsigned —
  unchanged, and correct for a pre-setup agent.

  `client_round_trip` 10/10, `mock_vta` 12/13. Two known failures remain and
  are the same regression in two more stand-ins; see the PR.

- **rooms**: Verify a host's reply before believing it ([#1337](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1337))

#1334 and #1335 made both services sign their responses. Nothing verified
  one, so the property was not yet bought: producers signing and consumers not
  checking leaves the signature decorative.

  This is the first consumer to check, and it is the one the rooms work
  introduced — the VTA calling a room's host on its principal's behalf.

  **A reply is bytes off a socket.** Without a proof it attests to nothing: an
  intermediary can rewrite a record listing, change the epoch a chain claims
  to reach, or answer for a host that never spoke, and every check downstream
  would pass — because the checks downstream are about shape.

  Two things are required, and the second is the one easy to omit. The proof
  must verify, and its proven signer must be **the host this agent addressed**.
  `verify_trust_task_proof_with` says so in its own documentation: a proof by
  `did:webvh:…:someone-else#key-0` verifies perfectly well, and that it is not
  the party you expected is a separate check. Without the binding, "signed by
  somebody" gets mistaken for "signed by the host", which is the entire
  property.

  Error documents are exempt, from the specification rather than for
  convenience: a refusal's `type` resolves to `trust-task-error`, whose own
  proof requirement is RECOMMENDED (SPEC §8.1). Demanding one would make every
  conforming refusal unreadable — including the `hostRefused` this family
  declares, whose whole purpose is carrying the host's reason to an operator.
  A refusal confers nothing, which is why the framework asks less of it.

  This rejects unsigned success replies outright rather than warning, so a
  room host that predates #1334 will be refused. That is the intended
  behaviour and it is a deployment-order constraint: hosts upgrade before
  agents that talk to them.

  `cargo test -p vta-service --lib`: 1063 passed, 0 failed.

- **vta**: Sign success responses, completing the producer half ([#1335](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1335))

The agent side of #1334. Same gap, same reasoning: SPEC §7.3 item 7 makes a
  single `proofRequirement: REQUIRED` bind the response as well as the
  request, 265 published specifications declare one, and this service attached
  a proof to none of their responses. No consumer verifies one either, which
  is why nothing ever went red.

  Two things made the agent harder than the community, and both are decisions
  rather than mechanics.

  **It does not sign through `load_vta_issuer_secret`.** That helper reads the
  keystore, derives, and writes an audit entry per access. Signing every
  response through it would turn "the agent's issuer key was used" into one
  line per request — drowning a security control in its own noise, which is a
  worse outcome than the gap being closed. It signs from the resident secret
  `secrets_resolver` already holds for the messaging layer: no keystore read,
  no audit entry. The agent signing its own words is not a key access worth
  recording, it is the agent speaking.

  **`signing_vm_id` is no longer feature-gated.** It was
  `#[cfg(any(feature = "didcomm", feature = "tsp"))]`, which would have made a
  `--no-default-features --features rest` build answer the same specifications
  without the proof they require. Conformance must not depend on which
  transports were compiled in.

  The guard is in three parts because the first two are not enough, and
  finding that out is the useful part. `attach_proof` is tested directly — it
  produces a verifiable proof, replaces a stale one rather than nesting, and
  degrades on an unsignable body. Those tests **passed with the call deleted
  from the spine**, which is exactly the shape of the bug they exist to
  prevent, so a source assertion covers the wiring and a state-level test
  covers the plumbing. A comfort is not a guard.

  Worth recording: `build_signing_test_app_state` already ships a resident
  signing secret. The degradation case clears it explicitly rather than
  assuming its absence — the first draft assumed, and was wrong.

  `cargo test -p vta-service --lib`: 1061 passed, 0 failed.



## [0.24.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.24.0...vta-service-v0.24.1) — 2026-09-08


### Added

- **rooms**: A VTA mints the credentials that make a room joinable ([#1329](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1329))

* feat(rooms): sign a room's credentials through the key oracle

  The seam the owner tasks need, and the one design question scoping this work
  flagged as its biggest unknown: how a VTA signs AS a room without holding the
  room's key in a way that breaks the property the rooms family rests on.

- **rooms**: The VTA seals records and lists the rooms it can open ([#1326](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1326))

* feat(rooms): the VTA seals records and lists the rooms it can open

  Implements rooms/keys/seal/0.1 and rooms/keys/list/0.1
  (dtgwg-trust-tasks-tf#399), which are the two gaps that made a room UI
  impossible.

  ## seal — the mirror of open

  A client could read a sealed room and not write to one, because sealing needs
  the epoch's storage key and the key never leaves the VTA. Plaintext in,
  ciphertext out.

  It does not write, and does not reach the room's host. The caller presents its
  own authority there. Sealing and being allowed to store are different questions
  asked of different parties — this VTA knows the key and nothing about the room's
  ACL; the host knows the credentials and cannot read a byte. Doing both here
  would make the VTA the party that decides what a room contains.

  ## list — where a roomId comes from

  Every other room task took an identifier the caller already knew.

  It restores each group to answer rather than reading the epoch out of the
  snapshot, because `earliestReadableEpoch` is only knowable by *walking* the
  chain — and a number derived two different ways is a number that will eventually
  disagree with itself.

  Custody, not membership: a room whose Welcome never arrived is absent even where
  a good VMC is held, and a VTA not yet told of a removal still lists a room it can
  open but can no longer write to. A caller MUST NOT read it as authority.

  ## Six census sites, located before writing any code

  The URI constants, ALL_URIS, retry_safety, dispatch, the conformance witnesses,
  and the vta-mcp guard. The last is invisible to a
  `grep TASK_ROOMS_KEYS_CHAIN_0_1` sweep because it classifies by SLUG — which is
  exactly how it was missed on #1320, so it was checked by name this time.

  `seal` is Sensitive there, beside `open`: it is the same exchange run the other
  way, and the one direction where cleartext room material travels INTO the
  oracle. `list` is ReadOnly, named rather than defaulted because what it returns
  is the principal's room membership as key custody sees it.

  trust-tasks-rs moves 0.18.6 → 0.18.7.

- **persona**: Let a deployment declare its own claim types ([#1327](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1327))

Teaching an agent one word cost five steps across two repositories: a pull
  request against the specification, a publish, a hand-transcription into
  `vta-persona`'s table, a release, a deploy. So nobody did it, every local token
  — `profile.github`, `employer`, whatever an ecosystem actually keeps about its
  people — resolved to the unregistered floor, and holders were shown their own
  values masked as though each were a passport number.

  `CLAIM-TYPES.md` §6 anticipated exactly this: the served-table task was "worth
  doing when the first extension type ships, not before". It ships now.

  `VTA_CLAIM_TYPE_EXTENSIONS` names a JSON file of rows in the shape the agent
  already serves, so an operator can copy a row out of
  `persona/claim-types/list`, change it, and put it back.

  **Extensions feed the same lookup the resolution uses.** `declared()` is one
  iterator over core plus extensions, and `defaults_for`, the family walk and
  `registry_listing` all read it. That is the task's central MUST — what is served
  and what is enforced cannot disagree — and two tables walked separately are two
  tables that resolve differently. The family step is where it would have shown:
  an extension family the exact lookup knew about and the walk did not.

  **What an operator may declare, and why the line falls there:**

  - Anything core does not cover. A token core has never heard of resolves to the
    floor *because nobody has reasoned about it* — §4 rule 3 says so — and an
    operator declaring it is that reasoning arriving.
  - Tightenings of anything core does cover. That direction takes nothing from
    anyone.
  - Not loosenings, compared against what core resolves — exactly (`email.work`)
    or through a family (`payment.giftCard` under `payment`). Otherwise a
    deployment could declare a passport unremarkable, or escape a gated family by
    inventing a member of it, which is the hole rule 3 exists to close.
  - Never an `x:` token. §4's last rule makes that namespace unregistered by
    construction; a row declaring one is a row no conforming client would honour.

  **A bad file stops the agent starting**, rather than dropping the offending row.
  Serving a table the operator did not write means a tightening they believe is in
  force is not, and the values it was meant to protect are the ones they would
  hear about last. An unknown axis value is refused rather than defaulted for the
  same reason — `"hgih"` reading as `normal` looks exactly like a rule that works.
  Loaded rows are logged with the path and the count, because "why is this masked"
  is the question an operator will actually have.

  Configured rather than administered, and the reason is upstream: serving an
  admin task to edit the registry live needs a published task specification first,
  since the dispatcher refuses a URI the registry does not declare. A file is
  diffable, reviewable, and belongs to whoever owns the deployment.

  Nine new tests over the rules, plus `docs/02-vta/claim-type-registry.md` for the
  operator. 99 vta-persona and 1047 vta-service unit tests pass; `cargo fmt
  --check` and `cargo clippy --all-features` clean.

- **rooms**: A joined member's agent can read the room's history ([#1320](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1320))

* feat(rooms): a joined member's agent can read the room's history

  The last leg. `rooms/epoch/chain` ([#1314](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1314)) gets the rungs from the room's host to
  the member; this is `rooms/keys/chain/0.1`, which gets them from the member into
  their own VTA — the party that actually opens records for their agent.

  Until now a member who joined read the room's history in their client and their
  agent did not: `rooms/keys/open` resolves from the chain the VTA accrued by
  applying commits, and a joiner's was empty.

  ## The response is the interesting part

  `earliestReadableEpoch` is not a count of what arrived. A rung extends reach only
  if every rung above it is present too, so the number worth returning is the one
  this VTA can only get by walking what it holds. A host serving the same rungs
  could not have answered it — which is why the specification puts it here.

  A rung already held is never replaced, so a redelivery stores nothing and
  reports the same reachability. That is why it is `RetrySafe`.

  ## Five censuses

  Adding a task to `vta-service` owes all of them, and they were done up front
  rather than one CI run at a time: the URI constant, `ALL_URIS`, `retry_safety`,
  dispatch, and the conformance witness. No `vta-mcp` guard verb — this is
  inbound from the principal, like `commit` and `welcome`, not an agent-facing
  verb.

  An epoch outside `u32` is refused rather than saturated: clamping it to
  `u32::MAX` would store a rung under an epoch nobody will ever ask for, which is
  a delivery that reports success and extends nothing.

  trust-tasks-rs moves 0.18.5 → 0.18.6, the release carrying the spec.

- **auth/step-up**: Record a bound approval without elevating the session ([#1316](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1316))

* feat(auth/step-up): record a bound approval without elevating the session

  Closes the compromise #1304 stated and could not avoid: a `release: stepUp`
  approval marked the preview it was bound to AND raised the session's assurance,
  because 0.2's acknowledgement has exactly two statuses — `elevated` was untrue
  and `rejected` was worse, since the approval had been applied.

- **persona**: Serve the claim-type registry ([#1315](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1315))

* feat(persona): serve the claim-type registry

  The agent side of trust-tasks #390, now that trust-tasks-rs 0.18.5 is
  published. Bumps the pin and implements `persona/claim-types/list/1.0`.

  Served from `vta_persona::claim_types` — the same REGISTRY and UNREGISTERED
  that `defaults_for` resolves through — because the task's central MUST is that
  a maintainer serves the table it actually applies. A served table that differs
  from the enforced one is worse than serving nothing: a client would mask and
  gate by one rule while the agent disclosed by another, and nothing would report
  it. The end-to-end test asserts that behaviourally, not by comparison: the
  agent serves `payment.card: stepUp` and then refuses a `payment.card`
  disclosure for want of one.

  `strictness` is carried because §4 rule 3 is not computable without it. The
  orderings come from new MOST_PROTECTIVE_FIRST constants, which are hand-written
  — Rust cannot enumerate variants — so a unit test asserts each agrees with
  `Ord`, the ordering the module actually resolves by. A disagreement would be
  silent and served to every client as the rule.

  `minimumSet` and `oidc` are omitted: both optional, and this agent's table does
  not carry them. Transcribing them at the serving layer would be a second copy
  of data nothing here resolves against.

- **persona**: Honour a holder's release override at disclosure ([#1310](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1310))

#1304 enforced `release: stepUp` from the claim-type registry only; a holder's
  per-attribute override was ignored. `Attribute` carried a comment explaining
  why the field had been withheld — "a stored override for a gate that does not
  exist is a promise the holder would be entitled to rely on". The gate now
  exists, so the field can be stored honestly.

  The override is set above the boundary and enforced below it, so it travels
  with the projection: Attribute.release → ResolvedClaim → MaterialisedClaim →
  the gate. Nothing reads up. Re-materialisation on an attribute edit already
  propagates, so changing the override changes what every bound context enforces.

  Resolved once at preview creation onto `Preview.step_up_required` rather than
  derived at read like `sensitivity`, because `PreviewClaim` is serialised
  straight into the preview response and that schema declares
  `additionalProperties: false` — this is an at-rest decision, not something a
  verifier is owed. A preview is a single-use snapshot expiring in minutes, so
  freezing it for that window is also the honest reading.

  An override wins in both directions, per CLAIM-TYPES §4 rule 1. Loosening is
  not a hole because `attribute/put` is holder-scoped: no verifier and no
  context-scoped caller can reach it. The audit row records the decision either
  way, since relaxing a card from stepUp to consent is the most consequential
  thing this task can do.



### Documentation

- **persona**: Say "attribute" on screen, not "fact" ([#1319](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1319))

`design-docs/persona-vocabulary.md` translated `attribute` to **fact** for
  everything a person reads. That was wrong in two independent ways.

  It asserts what the model cannot promise. What a holder keeps in the pool is
  self-asserted until a credential backs it, and a face exists so a person can
  choose what to show — an old value, a pinned version, a value overridden for one
  context, or a value that is simply not true. The step-up card said "Approve
  disclosing 1 fact" about exactly that.

  And the word was already spent: `fact` is the VTC ceremony engine's term for a
  *verified* policy input (`vtc-service/src/ceremony/facts.rs`, `Facts` assembly,
  every `.rego`) — very nearly the opposite meaning, in the same product.

  `detail` is the persona audit envelope's own field, `trait` is a keyword,
  `entry` names an entry in a face and `value` is the field inside an attribute,
  so the spec word comes to the screen instead and that row stops translating.
  Truth is carried by the provenance beneath the value, never by the noun.

  - step-up approval card: "1 fact" → "1 attribute" (the string an approver reads
    on their phone)
  - `pnm persona …` help text and `vta-cli-common` printed output: "Your facts:"
    → "Your attributes:", "Fact:" → "Attribute:", and the surrounding guidance
  - `vta-persona` doc comments that define the model in the old word

  Commands, flags, task URIs and wire records are untouched — they always said
  `attribute`. Nothing in `vtc-service/src/ceremony/` is touched; that `Facts` is
  the other meaning.

  vta-persona 88 tests and vta-service persona_trust_task 23 tests pass.



### Fixed

- **persona**: A bad claim-type row is refused, not fatal ([#1331](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1331))

The first version exited on a bad extension file, on the reasoning that serving
  a table the operator did not write is worse than not serving at all. That is
  right for a laptop and wrong for a hosted agent: refusing to boot takes out
  sessions, credentials and mediation over a mis-typed claim type, and in a hosted
  deployment nobody is reading stderr.

  Rejection is per row now. The good rows apply, the agent starts, and every
  refusal is reported — an ERROR log line each, and carried on
  `persona/claim-types/list` under `ext["org.openvtc.claim-types"]` as
  `rejected: [{type, reason}]`, with `fileError` beside it when the file itself
  could not be read. `ext` is the specification's vendor-namespaced member, so
  this needs no spec change and a client that does not know the key ignores it.

  **The direction it fails in is stated rather than assumed.** A refused row is
  not applied, so its token resolves as if the file had never mentioned it. For a
  word core has never heard of that is the most protective answer. For a row that
  meant to *tighten* a core type it is not — the looser answer stays in force,
  which is the case the old behaviour existed to prevent. Nothing makes that safe
  except somebody seeing it, which is why the reasons travel to a screen instead
  of stopping at a log line, and why a test pins the resolution rather than only
  the refusal.

  A duplicated token disqualifies **every** row naming it rather than letting the
  first win: applying one of two conflicting declarations is a guess at what the
  operator meant, and an invisible one.

  102 vta-persona tests pass (3 new), `cargo fmt --check` and `cargo clippy
  --all-features` clean.

- **persona**: Give the disclosure step-up context a type an approver can render ([#1306](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1306))

`initiate_disclosure_step_up` emitted a flat bag of members with no `type`.
  `vta-mobile-core` passes the authorization context to the native layer to
  "decode and render as the approval card", and that card discriminates on a
  `type` URI — so the context that exists to show the approver what would leave
  was one no card could be chosen for.

  Now the shape every authorization context uses: `{type, summary, risk,
  action}`, with the specifics under `action` keyed by `kind`.

  `summary` is the same string as `reason` on purpose — `reason_and_context`
  reads `summary` back out as the reason, so two sentences would put two accounts
  of one act in a single signed document. `risk: "high"` restates the claim-type
  registry's judgement rather than making a fresh one: everything reaching this
  gate is a type the registry marked `release: stepUp`.

  Cuts over with OpenVTC/vta-browser-plugin#189, which reads the new shape and
  refuses a context whose `type` is not this one — a share ask travels under the
  same `ext` key and must never be shown in a disclosure's words.



## [0.24.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.23.5...vta-service-v0.24.0) — 2026-09-07


### Added

- **acl**: Create an entry already narrowed, rather than narrowing it after ([#1280](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1280))

#1279 left `acl/grant` refusing a capability narrowing and pointing at
  `acl update`, because taking one meant a fifteenth positional parameter on
  `create_acl`. Refusing was honest but it leaves a real window: between the
  grant and the narrowing the entry holds everything its role implies, and a
  subject that authenticates inside that window is authorized by what it found
  there.

  `create_acl` now takes a `CreateAclParams` struct - the shape `update_acl`
  already had - so the narrowing is one more named field rather than a
  fourteenth argument nobody can read at the call site. Test call sites state
  the two or three members they care about and default the rest instead of
  spelling every one to reach the last.

  The rule is the update path's, applied where the entry is born: a name the
  role does not carry is refused rather than dropped, an unknown name is
  refused, and neither leaves a row behind. `pnm acl create --capabilities
  memory-read,room-present` is now the form to prefer, and the agent runbook
  says so.

  Also echoes the stored narrowing from `acl create` and `acl show`, so the
  restriction can be read back from wherever it was set.

- **acl**: Enforce an entry's capabilities, and give an operator a way to set them ([#1279](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1279))


### Fixed

- **persona**: The audit trail says what changed, and correlation/analyze conforms ([#1283](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1283))

* fix(persona): the audit trail says what changed

  Every persona write recorded action, actor, resource and outcome and
  nothing else. `audit_persona` called `audit::record(...)`, which has no
  `detail` parameter, so a console audit pane showed twenty rows of
  `persona.attribute.put` against opaque ULIDs with no way to tell a
  create from an update, a cascade delete from a no-op against a typo'd
  id, or a binding that materialised forty claims from one that cleared
  them.

  The console side was never the problem: `AuditEnvelope` already renders
  `detail` in full as `detail.reason`. There was simply nothing to render.

  So the write handlers now go through `audit::record_with_detail` and
  supply one: attribute put/delete, profile put/delete, binding/set, and
  the three context-local writes each say what changed — created or
  updated, the claim type, the value type, the provenance kind, entry and
  claim counts, whether the record existed, how many profiles or personas
  were affected, and the resulting version. Reads still pass `None`; a
  read changes nothing, and a sentence restating the request would be
  noise in an append-only store.

  The attribute VALUE stays out, and `audit_persona` now explains why at
  length, because the reason is not the one people assume. It is NOT an
  access-control reason. Persona rows are recorded with `context_id:
  None`, and `operations::audit::authorize` already refuses every entry
  not confined to a named context to anyone but an unrestricted admin —
  exactly the caller `Reach::Holder` admits to `attribute/list`, which
  returns the plaintext outright. Nobody gains a read by us writing one.

  The reason is lifetime. The audit keyspace is append-only and pruned on
  its own retention schedule; the pool is deleted when the holder deletes
  an attribute. Copy a value across and `attribute/delete` quietly stops
  being a delete — the value outlives the record it came from, in a store
  the holder's delete does not reach. Stating that distinction matters,
  because "don't log values" as a bare prohibition is the rule somebody
  relaxes the first time an operator asks for a better trail, and the
  access-control argument does not survive that conversation.

  The new test asserts both halves together. A test that only checks the
  value is absent passes against a handler that records no detail at all,
  which is precisely the state being fixed.

- **persona**: "edit once, everywhere" reached nothing ([#1281](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1281))

A holder edited their name and the verifier was still shown the old
  one. `rematerialise` — the function whose docstring explains that a
  context holds a materialised copy and can only be updated by a write
  from above the boundary — was **called from no handler in the
  codebase**. The only reference outside its own file was a comment in a
  test.

  A context may never read the pool, so its copy changes only if
  something pushes. Nothing did. `attribute/put`, `attribute/delete
  --cascade` and `profile/put` all changed what a profile projects and
  left every bound context presenting the state from before the edit,
  which `disclosure/preview` and `disclosure/present` then handed to a
  verifier.

  **The push now belongs to the write, not to the call site.** `put`,
  `delete` and `put_profile` push before returning, from inside the lock
  they already hold. Leaving it to handlers is the same decision taken
  once per call site and forgetting it is silent — the pool shows the new
  value, the console shows the pool, and only the verifier sees the old
  one.



## [0.23.5](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.23.4...vta-service-v0.23.5) — 2026-09-06


### Added

- **persona**: The holder's own identity, and a boundary a context cannot read across ([#1255](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1255))

* feat(persona): register the persona keyspace

  Fourth holder store, beside the vault, agent memory and application state.
  It is distinct because disclosure control is its point, and app-state
  promises never to interpret its records — so it cannot host something whose
  whole job is deciding which members may leave.

  Two scopes share the keyspace and the split is a control, not filing: the
  pool and profiles are agent-scoped so the correlation index can see the same
  value presented by two personas in two contexts, which a per-context index
  cannot see by construction.

  BACKED_UP, because a restore without the holder's identity returns an agent
  that no longer knows who its holder is.

  Cascade on DID deletion, with the nuance the per-keyspace enum cannot
  express: only the context-scoped half is DID-keyed. Bindings and contacts
  cascade; the pool survives, because a profile may be bound to several
  personas and deleting one must not destroy facts presented through another.

  * feat(persona): vta-persona crate — models, key layout, correlation index

  The fourth holder store. Distinct from app-state because disclosure control
  is its point, and a store that promises never to interpret its records cannot
  gate what leaves them.

  model.rs carries the shapes the specs made normative. Two choices are
  load-bearing. ProofRung derives Ord so that 'the highest rung this format
  supports' is a max() rather than a hand-written table that can disagree with
  itself. And ProfileEntry::referenced() returns None only for inline entries,
  which is what makes a context-local profile checkable: one is valid exactly
  when no entry references the pool.

  storage.rs builds every key in one place, because the agent-scoped and
  context-scoped prefixes are a security boundary and a call site that formats
  its own key can put a record on the wrong side of it. scope_of() returns
  Option rather than defaulting — a key nobody recognises must not be assumed
  safe to serve a context-scoped caller. Local profiles get their own prefix
  rather than a flag, so a context-scoped scan reaches a space that
  structurally cannot hold a pool profile; a filter is a line of code that can
  be got wrong, an address space cannot.

  correlation.rs is keyed by HMAC over a canonicalised value, so exact-match
  lookup works with no plaintext index over the holder's PII — and prefix and
  substring search are out of scope by construction, which is the trade.
  Canonicalisation sorts object members, or two serialisations of one fact
  would hash differently and the guard would miss the reuse it exists to catch.
  Comparison is constant-time, or an attacker submitting candidates could use
  timing to learn what the holder holds.

  severity() encodes the inversion that is easy to get backwards: a credential
  presented WHOLE correlates more than a self-asserted value, because the
  issuer signature is identical at every verifier, while a derived proof
  correlates less because it differs every presentation. Scoring on provenance
  alone would rank an attested claim safer than a typed one and push holders
  toward the riskier option.

  * feat(persona): pin trust-tasks-rs 0.17.9 and assert the contract in tests

  The persona family is published, so the generated payload types are now the
  contract this crate stores against. Taken as a dev-dependency rather than a
  real one: storage needs none of it, and depending on it only in tests means a
  spec change that lands upstream without a matching change here fails a test
  instead of a production dispatch.

  Two assertions earn their place. The proof and issuedAt constants are how a
  dispatcher learns those were declared REQUIRED, so a relaxation upstream
  surfaces as a failing test rather than as an accepted unsigned write. And our
  ValueType is compared to the published enum on the wire, because a variant
  added upstream without a matching arm here would silently reject a value the
  spec calls legal.

  * feat(persona): attribute store — versions, preconditions, tombstones, indexes

  Read-modify-write is serialised by a process-local lock rather than a CAS,
  following the conclusion app-state reached: there is no reachable multi-writer
  topology, and a CAS would be atomic exactly where the lock already suffices
  while staying non-atomic on the vsock proxy that would need it.

  The version counter is reserved BEFORE the write it belongs to. A crash
  between reserving and writing leaks a number, which is harmless because
  versions are opaque and monotonic and never an edit count. The opposite order
  would reuse one, which is not.

  Index maintenance runs before the record write, deliberately. A crash then
  leaves an index entry with no record — a false positive in the correlation
  guard — rather than a record with no index entry, which would read as a false
  ALL-CLEAR. Over-warning is recoverable; under-warning is the failure the
  guard exists to prevent.

  A tombstone is not a live record, so expectedVersion 0 succeeds over one and
  the new record takes a later counter value. A repeat delete returns
  existed: false and takes NO version: had it taken one, every consumer
  watching the store would see a change that did not happen and delete could
  not be safely retried — asserted by a test that measures the counter either
  side.

  correlation_count returns a count and never identifiers, because returning
  them on a write would disclose the holder's other compositions to whatever
  tool made it.

  * feat(persona): profiles, resolution, and the reverse index

  put_profile validates every reference before taking a version, so a refused
  write consumes nothing, and refuses the whole composition on a dangling
  reference — a partially-resolved profile would disclose less than the holder
  composed and tell them nothing about it.

  The reverse index drops its old edges before adding new ones. Without that an
  attribute removed from a profile keeps a stale referrer, and its delete is
  refused for a reference that no longer exists.

  An override replaces value and label only; provenance is inherited. A pin
  naming a version the store no longer holds resolves stale with no value
  rather than silently serving the current one, which would defeat the entire
  point of pinning.

  Deleting a profile leaves the pool untouched. A profile references rather
  than owns, so removing a composition destroys no facts — the asymmetry with
  attribute deletion, where removal does change what compositions present.

  **Fixes a real serde defect the tests caught.** ProfileEntry is untagged, and
  untagged tries variants in declaration order while serde ignores unknown
  fields — so the permissive Ref variant was matching {ref, override} and
  {ref, pinVersion}, silently degrading an override into a live reference and a
  pin into an unpinned one. A disclosure changing behind the holder's back.
  deny_unknown_fields is not available on a variant, so the fix is declaration
  order with Ref last, documented at the enum and pinned by a test.

  * feat(persona): bindings — the push across the context boundary

  Setting a binding is the moment a composition crosses from agent scope into a
  context, and the crossing has a direction: the holder pushes a materialised
  projection down, and a context never pulls.

  MaterialisedClaim is a distinct type from ResolvedClaim rather than the same
  one with a field left empty. The difference IS the security property — a
  function handed a MaterialisedClaim cannot obtain a pool identifier, so no
  future edit leaks one across the boundary by forgetting to clear it. The
  compiler enforces what a reviewer would otherwise have to notice. Asserted on
  the serialised bytes, because what crosses the boundary is what was written.

  rematerialise() keeps 'edit once, everywhere' working without opening a read
  path: it is a write initiated ABOVE the boundary, never a pull from below.

  Binding to a missing profile is refused rather than written — a binding that
  appears configured and presents nothing is a failure the holder discovers
  from the other side. Clearing is a first-class state, not an absence: a
  persona with no profile is legitimate and common.

  A second persona on one profile is counted and returned, because that act
  makes them the same person by construction and no later narrowing undoes it.
  A count, not identifiers — the association between the holder's personas is
  exactly what an attacker wants.

  BindingSummary is what a context-scoped caller may learn: whether bound, the
  label, a claim count. It has nowhere to put a value, which is the point.

  * feat(persona): contacts — revisions, diffs, and reference-counted retention

  A contact is what a peer disclosed, appended as a revision and never
  overwritten. An address book that silently replaces a payment address is a
  phishing surface; one that reports what changed and when is a defence — which
  is what changed_claims and has_unreviewed_change exist for. A revision
  history nobody is shown is an archive, not a defence.

  Keyed on (context, subject, knownByPersona): the same peer met through two
  personas is two contacts. Collapsing them would correlate the holder's own
  personas inside their own address book, which is the one place nobody would
  think to look for that linkage.

  The diff counts a claim that VANISHED as changed. A diff reporting only
  mutations stays quiet when a peer stops disclosing their payment address,
  which is exactly when it should speak up.

  A reaped revision returns Gone, never NotFound. A caller comparing a current
  value against history must tell 'never existed' from 'no longer kept' —
  only the second means their comparison is unsound rather than mistaken, and
  collapsing them lets a producer conclude 'nothing changed' from an absence
  that means the opposite.

  Retention counts references rather than days. A revision cited by a
  disclosure record is evidence of what the holder was shown before they
  presented; a flat TTL would delete it precisely when it mattered. Deletion
  reports what it retained, because an incomplete erasure the holder believes
  is complete is worse than one they know about.

  The outgoing revision is archived BEFORE the new one lands, so a crash leaves
  a duplicate rather than a gap — and a gap in a history that exists to prove
  what changed is worse than a repeat.

  * feat(persona): the disclosure record, and the caller retention was built for

  Append-only, and written BEFORE the artifact is returned. A crash between
  signing and recording would release data the holder could never afterwards
  discover they had released; recording first can only produce a record of a
  disclosure that did not happen, which is a false positive they can
  investigate. One of those is recoverable.

  Records name claim TYPES and rungs, never values. Re-storing the values would
  double the exposure the record exists to describe, and put a second plaintext
  copy of the holder's data in a structure whose whole purpose is to be read
  later. The rung is recorded because the same claim type at two rungs is two
  very different disclosures.

  contexts_reached_by() pays the debt the scope split incurred. Putting the
  pool above the context boundary bought a correlation check that sees across
  contexts; the cost is that a holder can no longer tell from one context where
  a fact has gone. This answers it directly.

  record_disclosure cites the contact revisions a disclosure relied on — the
  caller reference-counted retention was built for, and until now had none.
  Citation happens after the record lands: a citation with no record retains a
  revision nobody needs, while a record with no citation would let the evidence
  behind it be reaped. Only one of those loses something.

  * feat(persona): task URIs and retry-safety classification

  Adding the 24 URIs to ALL_URIS made every_uri_is_classified fail until each
  was classified, which is the census working: a task cannot join the catalogue
  without someone deciding what a lost reply costs it.

  Writes are Keyed following the app-state precedent — without a precondition a
  replay writes twice and bumps the counter twice, so a watcher sees a change
  that never happened. Deletes are RetrySafe because they converge: a repeat
  finds a tombstone, returns existed: false, and takes no counter value.

  Two entries are worth reading twice. disclosure/preview looks like a read and
  is Keyed, because it mints the single-use token present consumes — a replayed
  preview hands out a second authorisation to disclose. And disclosure/present
  is Keyed because a replay is a second release of personal data to a third
  party and a second permanent record of it: the one task in this family where
  a lost reply must never be retried blind.

  * feat(persona): the authorization boundary, enforced and pinned by census

  The pool and profiles are agent-scoped; bindings, contacts and disclosure
  records are context-scoped. Nothing inside a context may read the pool. That
  is a rule about direction rather than a permission — an access-control failure
  over a readable pool discloses everything, while a pool no context can address
  has nothing to disclose.

  The gate is require_super_admin (Admin AND unrestricted scope), not a role
  check. A guard written as 'is this caller an administrator' PASSES for an
  administrator scoped to a single context, who would then read and write
  identity data belonging to every other one. vti-common's own act_scope docs
  warn about the same edge from the other side: an empty context list means
  unrestricted for Admin and nothing at all for every other role, so a call site
  testing is_empty() without the role gets one of the two backwards. Both halves
  are asserted.

  REACH classifies all 24 tasks and is exhaustive by test, so a task cannot join
  the family without someone deciding which side it is on — and an unknown URI
  is refused rather than defaulted, because defaulting to Context is exactly how
  a pool read becomes reachable from inside one.

  The test that matters is a_context_scoped_admin_is_refused_every_holder_task:
  it iterates every holder-only task and asserts an admin scoped to ctx-work is
  turned away. That is the conformance witness the design asked for, and the
  test that would have caught the trap.

- **rooms**: A VTA joins a room, keeps up, and opens what it holds ([#1250](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1250))

Implements rooms/keys/{key-package,welcome,commit,open} - the delivery
  flow specified in dtgwg-trust-tasks-tf#355 and the decryption oracle from
  #349, on the custody layer from #1248. This is the piece that makes a
  data room readable by an agent that never holds a key.

  Four tasks, four different gates, and only one is a capability. The
  delivery three are inbound - a room's owner reaching this VTA - and an
  ACL of ours has no opinion about who a room's owner is. commit in
  particular is authorized INSIDE the group: MLS authenticates the
  committer as a member of the group we already hold, and a list we kept
  would be this service deciding who may commit to a room it is not part
  of. Only open is our own principal's agent asking us to decrypt, which is
  what a capability is for - RoomOpen, registered upstream in #351.

  The invitation is what makes a Welcome acceptable. A Welcome carries a
  group's secrets, so anyone able to reach a VTA could otherwise push group
  state into it. Joining a room is already a two-party act and the VIC is
  already the consent artefact; this is where that stops being ceremonial.
  Five checks, none optional - it parses as an invitation, its proof
  verifies, the issuer is the room, the subject is us, and it is live and
  unspent - and dropping any one leaves a way in. VerifiedInvitation is
  constructible only by the verifier, so a caller cannot reach consumption
  with something nobody checked.

  The invitation is consumed only AFTER the join succeeds. Burning it on a
  Welcome that then failed to process would strand the member: invitation
  spent, not in the room.

  Joining twice is refused rather than merged. Two group states for one
  room is a condition nothing downstream can resolve - open has no way to
  choose, and choosing wrong returns 'did not open' for a record the member
  can plainly see.

  open reports which epoch the VTA holds when a record is sealed under a
  later one. A member who missed a commit is stuck at their last epoch, and
  the raw symptom is 'this record does not open', which reads like
  corruption; naming the epoch turns it into 'a commit has not been
  delivered', which an operator can act on.

  Two keyspaces, both Cascade on DID deletion: room_groups holds group
  secrets and belongs at the same protection level as the key store, and
  room_invitations outlives the groups it admitted - while the member
  exists, a consumed invitation MUST survive leaving a room, or the same
  invitation would work twice.

  Four censuses had something to say. The MCP guard, where open and welcome
  are Sensitive (plaintext out, key material in) while key-package and
  commit are ordinary mutations. Retry safety, which produced four
  different answers and is the better for it: open is ReadOnly, commit is
  RetrySafe because the spec made replay a no-op precisely so delivery
  could retry, and key-package and welcome are Keyed - one leaves a second
  private half behind, the other cannot tell a lost reply from a completed
  join. Then the conformance witnesses and the namespace list.

  trust-tasks-rs 0.17.8 landed mid-build carrying #351, #354 and #355, so
  all four request types are generated rather than hand-written.

- **rooms**: The presentation oracle, so an agent never holds its human's credentials ([#1247](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1247))

Implements rooms/keys/present/0.1. The data-rooms design turns on a member
  equipping their agent with strictly less than they hold - a chain one link
  longer, conferring read for four hours, bound to one host - and nothing
  minted one. A member wanting to give an agent access had two options: hand
  over their own credentials, which is the outcome attenuation exists to
  prevent, or mint an attenuation by hand, which nobody does.

  So the agent asks, and the VTA mints. The VTA already holds the member's
  keys and is already in their trusted computing base; a host is not, which
  is why the host only ever sees the result.

  Four things a caller cannot obtain by asking, and each closes a way this
  could have quietly become the credential hand-off it replaces:

    More than the principal holds fails in attenuate, which refuses to
    widen - not at a policy check somebody could forget to write.

    A presentation covering everything is unreachable: action is required
    and exactly one action is conferred.

    A presentation made out to somebody else is unreachable: the leaf grants
    to the DID the transport authenticated, never one named in the payload.
    One minted for A is worthless to B even if B obtains it, because the
    presenter binding refuses it on the far side.

    A long-lived leaf is unreachable: the lifetime is a constant, not a
    request parameter. A caller that could ask for a year would be asking
    for the standing credential the oracle exists not to hand over.

  Gated on Capability::RoomPresent - registered upstream as roomPresent in
  dtgwg-trust-tasks-tf#351 - and deliberately not on Sign. An agent that may
  ask for a scoped, audience-bound presentation is not thereby an agent that
  may sign anything at all with its principal's key, and gating an oracle on
  the generic signing oracle grants strictly more than the task needs.

  The credentials are found by issuer, because a room issues its own - the
  same property the host verifies against, so a credential that would not
  verify there is not one this will present. Two authority credentials from
  one room is refused rather than resolved: picking the broader one hands
  out more than necessary, picking the narrower produces a presentation that
  fails at the host for reasons the caller cannot see.

  Five censuses had something to say, and all five were right. The
  conformance witness. The retry-safety classification - RetrySafe, because
  the oracle stores nothing and a retry mints a second leaf conferring
  exactly what the first did, on the same expiry; keying it would buy a
  dedup record against a harmless duplicate at the price of failing a retry
  the caller needs. The MCP guard, where it joins 'authority, moved' beside
  vta/credentials/issue: an MCP host approves a tool, so a blanket vta_call
  approval must not silently cover minting a presentation over its
  principal's standing. And the canonical-namespace list, which gains
  spec/rooms/ for exactly one URI - most of that family is a host's surface,
  and this is the one member a VTA serves.

- **vta**: Discharge the backup family's spec debt, and audit what it was hiding ([#1239](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1239))

* feat(vta): discharge the backup family's spec debt, and audit what it was hiding

  trust-tasks-rs 0.17.7 carries the six specs from
  trustoverip/dtgwg-trust-tasks-tf#347, so `vta/backup/*` and
  `vta/management/reload-services` come off `UNSPECCED_DISPATCHED_URIS` and
  gain conformance witnesses. The reduction plan's §D suggestion of a
  top-level `backup/*` was not taken: the family is agent lifecycle, and
  `vta/` is where the rest of it lives.

  That was meant to be bookkeeping. It was not.

  ## Making them visible showed three of them succeeding silently

  The audit census could not see these tasks before, because an unspecced
  task has no witness and an undriven task reports nothing. The moment it
  could, it found three consequential successes leaving no trace at all:

  - **`initiate-export`** — mints a *fetchable copy of the entire agent* at
    a known address.
  - **`initiate-import`** — opens a *writable endpoint into* the agent.
  - **`reload-services`** — restarts the agent, dropping every open session.

  None of the three alters stored state, which is why nothing state-shaped
  ever caught them: the only evidence these operations happened is the row
  that was not being written.

  `reload-services` is the sharper case. It *had* an audit call — the
  `audit!` macro, which emits a `tracing` event and never touches the
  `AuditSink`, so nothing it recorded reached `audit/list` or an operator's
  sink. That is precisely the defect the census module header describes,
  sitting undetected in a task the census could not drive. Its sink write is
  placed **before** `trigger_restart`, because the restart tears down the
  runtime the write runs in.

  ## Three more the census structurally cannot reach

  `complete-export`, `finalize-import` and `abort` were silent on success
  too, and the sweep would never have said so: all three need a real bundle,
  the census drives an empty store, and it therefore only ever sees their
  not-found refusals. It would have reported this family green.

  Found by reading rather than by the sweep, and the blind spot is written
  into the helper's doc comment — a test that cannot reach a path cannot
  vouch for it, and the next person should not mistake a green census for
  coverage of these three.

  `finalize-import` is the one that matters most. On commit it replaces the
  agent's keys, ACLs, contexts **and its audit trail**, so a row written
  into imported state would document its own erasure. It is recorded to the
  sink after the op returns, which is outside the state the import replaced.

  ## Witnesses

  Both `password` fixtures carry an obvious non-secret, and so does
  `transportToken`. The specification's schema directory deliberately holds
  no specimen password — a fixture value is the one thing implementers copy
  — and a witness is read far more often than a spec. `finalize-import`'s
  request pins `confirm: false`: a committing witness would be the one shape
  in that table whose meaning is "replace the agent".

  `cargo test -p vta-service` green — 1014 lib tests and all 25 integration
  binaries; `cargo fmt --check`, `cargo clippy --all-features`, `cargo check
  --workspace` clean.

- **vta**: Implement vta/credentials/list, and check the vault/credentials family ([#1235](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1235))

* feat(vta): implement vta/credentials/list, and check the vault/credentials family

  `vta/credentials` served `issue` and `revoke` and nothing else, so an issuer
  could not ask its own agent what it had issued. The `credentialId` that
  `revoke` is keyed on is returned exactly once, in the `issue` response; a
  caller that did not record it at that moment could not recover it at all.

  Specified upstream as `vta/credentials/list/0.1`
  (trustoverip/dtgwg-trust-tasks-tf#342). This implements it — a read over
  records that already exist. `IssuedCredentialRecord` carries the id, holder,
  both instants and the revocation instant and reason, and revocation is a
  tombstone rather than a delete, so a revoked credential is still there to list.
  No new storage.

  Bodies are never returned. `vault/list/0.1` states the rule this follows —
  list enumerates, release uses — and `summarise` is the one place the projection
  happens, so "a summary never carries the credential" is enforced rather than
  remembered. `status` is derived at read time with `revoked` beating `expired`:
  reporting a revoked credential as merely expired would hide that somebody
  acted, and a stored status is wrong one second after it is written.

  Gated on `require_manage`, not the Admin-plus-step-up its mutating siblings
  use. An operator who may read the ACL and the policy set may read what their
  own agent issued — same category of question — and a step-up that fires on
  every page of a list is one people learn to clear without reading. The read is
  audited anyway: "who enumerated the issuance log" is what an incident review
  asks, and nothing else would record it.

  ## Bumping trust-tasks-rs to 0.17.4 surfaced the vault/credentials family

  Those eight URIs have been dispatched since before they had a specification.
  Specifying them (#338, shipped in 0.17.4) made them *published*, which is what
  finally let the conformance sweep see them — and it found two real defects in
  shapes that had never been checked against anything:

  - **`ReceiveBody` serialized `credentialBase64: null`.** `#[serde(default)]`
    without `skip_serializing_if` leaves an unset member as `null`, and the
    schema's `oneOf` counts a null member as *present* — so the body matched
    neither branch. Same defect class as the sibling registry's
    `payload_null_census`.
  - **`force` was accepted by four verbs that ignore it.** `CredLifecycleBody`
    was shared across archive, unarchive, delete, restore and purge, but only
    `delete` reads `force`. A caller asking for something stronger than the verb
    it named got the weaker thing and a success. `delete` now has its own body;
    the other four refuse the member, as their schemas always said they should.

  Three debt ratchets moved in the right direction as a consequence, each
  discharged by specification rather than deletion: eight entries out of
  `UNSPECCED_DISPATCHED_URIS`, one out of the producer-payload census's
  `UNPUBLISHED` list (so that payload is now validated rather than skipped), and
  vtc-service's bound-URI count from 12 to 4 — what remains is the four
  *secrets*-store lifecycle verbs, which still have no spec.

  ## Tests

  `page_rows` is split out of `list_issued` and unit-tested because the cursor is
  where a bug hides: it is the last storage key of the previous page and
  resumption is strictly after it, so a credential issued mid-walk cannot shift a
  window and skip a row nobody has seen. That case is a test. So are the status
  precedence, an unreadable expiry reading as active rather than expired, and
  that a serialized summary contains no credential.

  `IssuedCredentialSummary` is the census's first `NO_EXT_BY_DESIGN` entry: it is
  a list row rather than a payload root, and its published schema declares no
  `ext` slot, so adding the field would make this crate emit documents the schema
  rejects — the inverse of the defect that census exists to catch.

- **acl**: Add MemoryRead/MemoryWrite and gate the memory tasks on them ([#1234](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1234))

There was no read-only grant on agent memory. The gate in
  trust_tasks/memory.rs was auth.require_context and nothing else, and a
  context is binary: any DID that could reach one could also write and
  delete every memory in it. So an operator could not give an agent
  read-only access to their own memory, and the --read-only flag in
  vta-mcp's guard is a client-side glob filter that a caller talking to the
  VTA directly never encounters.

  The published specification already assumes the split exists.
  specs/vta/memory/delete/0.1/spec.md reasons about "a VTA whose write
  capability is granted more freely than its read capability", and about
  callers holding write without read. There was no read capability and no
  write capability; there was a context. The ACL supplied nothing finer
  either - the act axis is (role, allowed_contexts) decoded to a
  three-valued ActScope, a where with no what.

  Adds Capability::{MemoryRead, MemoryWrite}, wires them through
  derived_capabilities_for_role, and gates the three handlers. Legacy rows
  carry no explicit capability set and fall back to the derived mapping, so
  the roles that write memory today keep writing it.

  Deliberate behaviour changes, both tightenings:

  - reader loses memory write. A read-only consumer of a context should not
    be able to rewrite the memories in it.
  - monitor loses memory access entirely. It is the least-privileged role
    and the Default for AuthClaims, precisely so a fixture that leaks past
    its expected reach lands somewhere harmless - which it did not, while
    memory was context-gated alone.

  application keeps both, deliberately and with a test saying why:
  vta-agent-memory grants exactly that role so the memory service is not
  the user, and every existing install would otherwise stop saving.

  The capability is checked before the context, so a caller missing it
  cannot use the reason text to probe which contexts exist.

  Note the canonical Capability enum in the trust-tasks registry
  (device/_shared/0.1) is already behind this crate - it carries neither
  sign-trust-task nor credential-write. A spec PR reconciling all four
  follows separately; this change does not widen that gap unilaterally so
  much as make it worth closing.

  Implements the orthogonal fix called out in
  docs/05-design-notes/data-rooms.md 11.1.



### Fixed

- **persona**: Drive the slice end to end, and fix the four things that found ([#1258](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1258))

Every layer of the persona slice was tested and none of the seams between
  them were. The unit tests assert that `authorize` refuses a context-scoped
  caller; they cannot say whether the dispatcher ever calls `authorize`. The
  store tests assert that a materialised claim carries no pool identifier;
  they cannot say what a context receives on the wire. Those are different
  claims and only one of them is about the system.

  `vta-service/tests/persona_trust_task.rs` posts real Trust Task documents
  through the real dispatch spine into the real store. It failed on four
  counts the first time it ran.

  **`renderers/list` refused the most privileged caller.** The handler
  supplied a context from `auth.allowed_contexts.first()`, reasoning that a
  caller should name one so the request is attributable. That was wrong
  twice: the context did not come from the request, so it attributed
  nothing; and reading the caller's own list inverted the gate — an `Admin`
  with an unrestricted (empty) list is the most privileged caller there is,
  and was the only one refused, while every scoped caller was admitted.
  This is the `allowed_contexts.is_empty()` family CLAUDE.md warns about,
  reached by a route the warning does not name.

  The fix is a third reach rather than a different one of the two, because
  both are wrong for this task in opposite directions. `Context` refuses the
  unscoped holder — the payload schema has no `contextId`, so there is no
  context to name. `Holder` would refuse the callers who most need it:
  `disclosure/preview` is context-scoped and takes a renderer name, so an
  application that cannot list renderers cannot choose one, and choosing
  blind is how a holder discloses through a format that silently drops
  provenance. `Reach::Any` says what is true — the response is a
  compile-time constant naming nothing about anybody.

  **Two responses emitted `null` where the schema types a string.**
  `disclosure/present` for an unminted `credentialId`, and `binding/get` for
  `profileId` / `profileName` / `boundAt` when nothing is bound. `json!`
  renders a `None` as `null`; an unset optional must be *absent*. This is
  the response-side twin of the rule `payload_null_census` pins on requests
  in `vta-sdk`, and it has no census — the response-conformance layer caught
  it at run time, which is the only reason either was noticed. Both now go
  through `put_opt`.

  Note which case failed: `binding/get` conformed while bound and did not
  while unbound. That is the wrong way round — "nobody is bound here" is
  exactly the reading a caller needs to be able to trust.

  **`profile/get --resolve` omitted three required members**, because
  `ResolvedClaim` never carried them. It now carries `valueType`, `version`
  and `updatedAt`, which are also the members that make a resolved read
  useful: a holder can see that an entry is pinned to v3 while the pool is
  at v5.

  **And a spec defect the same test surfaced.** That response types each
  resolved entry as the pool `Attribute` shape, requiring `attributeId`,
  `updatedAt` and `version`. An inline entry has none of them — it has no
  pool record behind it, which is the reason inline exists. So `resolved` is
  a projection that may contain non-pool values and the pool record's shape
  cannot describe them.

  Until that is fixed upstream the handler refuses, naming the reason. The
  two alternatives are both dishonest: a synthesised `attributeId` lies
  about where a value lives, and omitting the entry returns a profile that
  appears to present less than it does — the failure this store exists to
  prevent. `an_inline_entry_is_refused_until_the_schema_allows_one` pins the
  interim behaviour so it expires rather than settles; when the schema takes
  the three members as optional, that test fails and the refusal goes with
  it.

- **vta**: Audit every refusal, and make the census that missed them measure ([#1238](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1238))

#1236 shipped a census reporting 72 consequential tasks that "audit on
  success only", with a budget and a note that fixing them would be ~60
  handlers in one diff. The number was right and everything else was wrong.

  **The census was measuring one gate, 72 times.** It built each document
  with `TrustTask::new(id, type_uri, payload)`. That envelope carries no
  `issuer`, `recipient`, `issuedAt` or `proof`, and the spine enforces all
  four before dispatch — so all 72 documents were refused `422 expired` at
  the freshness check and **not one handler ever ran**. One unaudited code
  path, exercised once per task, reported as a per-handler finding.

  The `silent_on_success` invariant beside it passed *vacuously* for the
  same reason: nothing succeeded, so nothing could succeed silently.

  ## What the gate was hiding

  The path those 72 documents took records nothing, for any task in any
  family. `dispatch_trust_task_validated` has a dozen early returns —
  expiry, wrong recipient, replay, schema validation, proof failure, the
  policy gate — and the blanket vault audit sat a few lines above that
  function's final `return`, so it saw the outcomes that reached the bottom
  and none that did not. Its own doc-comment claimed "read or write, success
  or denied — exactly one persisted audit row"; that was true only of
  denials the *handler* raised.

  So a document refused at the envelope gate left no trace at all. That is
  the refusal an incident review most wants: not "the handler said no", but
  "something arrived claiming to be this, signed like this, and never got
  that far".

  ## The fix is one frame, not sixty handlers

  `DispatchAudit` is captured in `dispatch_trust_task_inner` and recorded
  around the call to `dispatch_trust_task_validated`. No early return inside
  can bypass it, and a fourteenth added tomorrow inherits it.

  Two dispositions, to avoid doubling the trail:

  - **vault family** — every outcome, as before; behaviour unchanged.
  - **everything else consequential** — refusals only. A non-vault success
    is audited by its handler; recording it here too would duplicate every
    row.

  Non-vault refusals record as `task.refused` with the URI as the resource,
  rather than under the operation's name. The handler vocabulary does not
  follow the URI (`acl/grant/0.1` audits as `acl.create`, `keys/create/0.1`
  as `key.create`), so matching it would need an 84-entry table that goes
  stale invisibly — and it would be filing a lie: these refusals happen
  before dispatch, so no ACL was consulted and no key was touched. Exactly
  one task (`task-consent/decision/0.1`) audits its own refusal and now gets
  a second row; the other ten already-audited refusals are vault-family and
  take the unchanged branch.

  ## The census now measures what it claims

  Conforming envelopes: issued now, addressed to this agent, issued by the
  DID the claims authenticate, signed. Documents reach handlers.

  With that, `silent_on_failure` is **0** — down from 50, which is what the
  number actually was once the gate stopped swallowing the run. The budget
  is replaced by a hard invariant, because a gap closed structurally does
  not need a ratchet. Verified non-vacuous: disabling the refusal branch
  fails the census with exactly those 50.

  `silent_on_success` is 2, and neither is a defect. `auth/revoke-session`
  and `consent/revoke` take documented no-op arms against the census's empty
  store — "a revoke that deleted nothing is not a state change worth a
  line". They go in a new `NO_AUDIT_WHEN_NO_OP` list rather than
  `NO_AUDIT_BY_DESIGN`, because that list claims no trail is *ever* correct
  and these audit fine when they change something. Conflating the two would
  license "fixing" a handler into recording work it did not do.

- **sdk**: Accept the `ext` member every payload schema declares ([#1231](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1231))

SPEC §4.5.1 gives every Trust Task payload an `ext` slot, and the published
  schemas declare it — `acl/list/0.1` lists `ext` among its properties, as do
  `policy/list/0.2`, every `vta/memory/*` body, `app-state` writes, config show
  and patch, and both credential-issuance bodies.

  Sixteen `deny_unknown_fields` structs had no field for it, so a producer doing
  exactly what the schema permits had its whole document rejected:

      malformed request: payload parse: unknown field `ext`, expected one of
      `role`, `scope`, `direction`, `subjectPrefix`, `pageSize`, `cursor`

  Seven sibling structs already carry `ext`, with the reasoning written out on
  each; this completes that work rather than starting it. `deny_unknown_fields`
  stays: carrying `ext` explicitly is what keeps a *typo* refused, which is the
  guard that clause was there for, while letting through the one member the spec
  says is always allowed.

  Found from a browser-based VTA management console: its Access and Policy panes
  died outright, and the operator was shown a parse error naming a field the
  spec had told the client it could send. Nothing caught it earlier because
  whether a caller trips this is decided entirely by whether it populates `ext`
  — the conformance table exercises the members its fixtures set, and this
  defect lives in the member they leave unset.

  So the guard is a census over the source rather than another fixture:
  `payload_ext_census.rs` fails on any `deny_unknown_fields` type under
  `protocols/` that carries no `ext`, with an exceptions list that has to state
  a reason. Verified to fail by reverting one struct.



## [0.23.4](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.23.3...vta-service-v0.23.4) — 2026-09-01


### Fixed

- **vta**: Resolve approver sets from one row-first source, not three ([#1221](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1221))

A consent decision from an approver added with `pnm approvals approvers
  add` was refused:

      audit: action="consent.decision" outcome="denied:not_a_member"

  Three places ask "who is in this approver set?", and they disagreed:

  | Site | Read |
  |---|---|
  | `policy_gate` — raise the pending | row first, config fallback |
  | `ceremony::may_attempt_ceremony` — transport gate | config only |
  | `task_consent` — accept the decision | config only |

  `pnm approvals approvers add` writes the declarative policy row. The gate
  read that row, found the set, raised the pending and pushed the signed
  request to the approver. The approver signed a valid decision — and the
  two config-only sites looked in a table that never had the set, so the
  transport gate turned it away pre-auth and the handler denied it
  `not_a_member`.

  The effect is that DTTE could not be operated through its own CLI. The
  documented way to manage an approver set produced a set that could raise
  requests but never accept an answer, and the only workaround was to *also*
  carry the set in `config.toml` and restart — the very thing row-first
  exists to avoid, since `[policy.approver_sets]` is a seed applied once.

  All three now resolve through `policy_gate::effective_approver_sets`:
  config, overridden by the row **per set name**. Per-set rather than
  whole-model, so an operator with three sets in config who edits one with
  the CLI does not strand the other two — and, more importantly, cannot
  strand them inconsistently, since a whole-model rule would have let an
  approver pass the named membership check while the transport gate, which
  scans every set, still turned it away.

  The transport gate fails closed: a store error is not a membership answer,
  so it refuses the decision and warns rather than admitting the sender.

  `ceremony.rs` was the site that failed most quietly — it runs before
  authentication, so a decision it rejects never reaches a handler and never
  appears in the audit trail at all.

- **provisioning**: Say which side is out of date, and check authorization before minting ([#1220](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1220))

An operator ran OpenVTC's setup wizard against a VTA and got:

      X Provision integration DID + admin credential — trust task failed
        [unsupportedType]: unsupported type:
        https://trusttasks.org/spec/provision/integration/0.3

  with a green tick on the row above it. Two things were wrong — no ACL grant
  for the setup DID on the VTA they had reached, and it was not the VTA they
  meant — and the run reported neither. It took an hour and a wrong diagnosis
  before anyone suspected the VTA rather than provisioning.

  Every fact needed was already on hand. The VTA was serving
  `provision/integration/0.2` two lines further down the dispatch table it had
  just failed to match. The wizard held the VTA's DID and the setup DID. Nothing
  put the two together, and the message that did reach the operator said only
  what could not be done.

  **The rejection now names what it can do.** `method_not_found` compares the
  unknown URI's family against `dispatched_uris()`; a family this VTA serves at
  another version is `unsupportedVersion` — SPEC's code for exactly this, "the
  consumer recognizes the type but not at this MAJOR.MINOR" — carrying the
  served versions in `message` and in `details.servedVersions`. A family it does
  not serve stays `unsupportedType`. Both now carry `details.requestedType`,
  because the framework puts the rejected URI only in prose and a client should
  not have to slice a sentence to recover it. Derived from the dispatch table,
  not a second list: a migration hint naming a version the VTA does not serve is
  worse than no hint.

  This half only helps the next skew, since the VTA that produced the bad message
  is by definition the old one. The other two halves help now.

- **vta**: Keep not-found, conflict and gone typed across the Trust-Task boundary ([#1219](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1219))

`pnm approvals list` failed on a VTA that had never had an approval rule:

      Protocol error: trust task failed [taskFailed]:
      task failed: not found: policy `approvals` not found

  A VTA with no approval rule has no `approvals` policy row — that is the
  shipping default, and the CLI is written for it: `load()` maps a missing
  row to an empty model. The arm could never fire.

  The Trust-Task framework defines no `notFound` / `conflict` / `gone`
  standard code, so `app_error_to_reject` sent all three out as `taskFailed`
  with `details: None`. The SDK had nothing to key on and fell through to
  `VtaError::Protocol(String)`, so the `Err(VtaError::NotFound(_))` arm in
  the approvals CLI was dead code on the only transport that surface uses
  (it is Trust-Task-only; no `/policies` REST route exists).

  The blast radius is the whole surface, not just `list`: every `pnm
  approvals` subcommand reads the row through the same `load()`, `require`
  included. Since `require` must read before it writes, the *first* rule was
  uncreatable — DTTE could not be configured on a fresh VTA at all.

  REST keeps this distinction in an HTTP status (`from_http`) and DIDComm
  protocol-messages keep it in a problem-report code (`from_problem_report`).
  The Trust-Task path was the only one that lost it, against the workspace
  rule to preserve type information across every transport.

  `taskFailed` remains the correct wire code — there is no other. The
  discriminator goes in `details.reason`, the channel the consent gate
  already established for exactly this reason, with the values defined once
  in `vta_sdk::protocols::trust_task_reject_reasons` so both sides derive
  from one definition. `VtaClient::trust_task_error` maps them back to
  `NotFound` / `Conflict` / `Gone`.

  Fixing `Conflict` alongside `NotFound` also restores the CLI's
  suggest-the-fix guidance, which switches on the typed variant.

  A `taskFailed` with no `details` stays `Protocol` — that is both a genuine
  failure and the shape an older VTA emits, so a new client does not misread
  every pre-upgrade failure as typed. Against such a VTA the workarounds are
  `pnm policy list` or the offline `vta approvals list`, both documented.

- **vta**: Scope device list, disable and wipe to the caller's contexts ([#1217](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1217))

`device/list`, `device/disable` and `device/wipe` gated on
  `auth.require_manage()` and nothing else. That check is role-only —
  `Role::Admin || Role::Initiator`, with no reference to `allowed_contexts` —
  and all three then reached for `list_acl_entries()`, an unfiltered scan of
  the `acl` keyspace. At no point was the caller's context scope applied.

  So a context-scoped admin read every `DeviceBinding` on the VTA: the
  `displayName`, `platform` and `lastSeenAt` of machines belonging to
  principals in contexts they hold no rights in. For the OpenVTC producer
  `displayName` is `OpenVTC on {hostname} ({profile})`, so that is a hostname
  — frequently a person's name — plus an activity window, disclosed to an
  admin whose grant was deliberately scoped elsewhere.

  The two mutations were worse than the listing. Neither checked anything
  after finding a binding by `deviceId`, so any context admin could disable or
  wipe *any* device on the VTA, a super-admin's included. That is authority
  over another context's principals, not merely visibility into them.

  All three now go through `is_acl_entry_visible`, the existing management
  predicate the ACL mutation paths already use, so device management and ACL
  management answer the same question the same way. The two mutations share a
  new `find_manageable_device` helper for the same reason — they had already
  drifted apart from the listing, and one lookup means they cannot drift
  again.

  `is_acl_entry_visible` and not the wider `is_acl_entry_auditable` used by
  `acl list`: both mutations plainly need management authority, and the
  listing reads the same way on purpose. A binding carries operational
  metadata about a *machine*, which is a different and more revealing
  disclosure than the entry's authority that the auditable predicate exists to
  surface. Read and mutations now agree — you see the devices you may manage.

  An out-of-scope binding conflates to the same `NotFound` an absent id
  returns, rather than a distinct `Forbidden` that would confirm the id exists
  and make the error an oracle for enumerating device ids.

  Behaviour change worth noting for operators: an `Initiator` with an empty
  `allowed_contexts` is authorized *nowhere*, not everywhere, so it now lists
  no devices where it previously listed all of them. That is the documented
  `ActScope` reading — an empty context list means unrestricted only for
  `Role::Admin` — and it is the specific misreading this defect class keeps
  producing (#746, #769, #770). Super-admins are unaffected.

  Tests cover the context admin, subtree ancestry, the super-admin
  no-regression control, the acts-nowhere case, the `ActScope::All` edge (a
  super-admin's own device names no context, so it is not inside any context
  admin's subtree), and both refused mutations asserting no write occurred.
  Six of the seven behavioural tests fail against the pre-fix code; the two
  controls pass either way.

  Found while assessing sankarshanmukhopadhyay/rahp-toolkit#285, which
  reported a different and unfounded cross-context correlation claim about the
  same `displayName` value. This is the real cross-context exposure of that
  field, and it was not what that finding tested.



## [0.23.3](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.23.2...vta-service-v0.23.3) — 2026-08-30


## [0.23.2](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.23.1...vta-service-v0.23.2) — 2026-08-29


### Fixed

- **vta**: Refuse an ambiguous provisioning context with the code its spec declares ([#1204](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1204))

`provision/integration` declares one error code of its own —
  `provision/integration:contextRequired`, whose `details.candidates` lists the
  contexts the caller must choose between. `ProvisionIntegrationRequest::context`
  documents exactly that contract. No transport was honouring it:

  | transport | what it actually sent |
  |---|---|
  | DIDComm | a problem-report, code right, candidates under `args` |
  | REST | a bare 400, message inline, no code at all |
  | Trust-Task spine | `malformedRequest`, candidates joined into the sentence |

  Three renderings of one refusal, none of them the documented one, on the only
  provisioning error a wallet has a recovery UX for: it shows the candidates as
  a picker so the operator chooses and retries inside the ephemeral grant's TTL.
  Off the spine that recovery has to come from a rendered sentence — which is
  the string-matching a machine-readable code exists to prevent (guide rule
  R3.7).

  The spine is the path all three transports converge on, so it is the one worth
  fixing: a wallet that provisions over the dispatcher gets the documented shape
  whichever channel carried it.

  `RejectReason` could not express it. Every variant maps to a `StandardCode`,
  so a task whose own specification declares a code had no way to put it on the
  wire — the nearest fit, `TaskFailed`, says "attempted and could not complete",
  which is the wrong thing to tell a producer whose request was refused before
  anything was attempted. The framework was never the limitation:
  `ErrorPayload::new` takes any `TrustTaskCode` including
  `Extended { slug, local }`, and `TrustTask::reject_with` takes a payload. The
  seam between the two was missing, and `reject_with_code` is it.

  `bound_details` still runs on this path. `reject_with`'s comment calls itself
  "the one funnel every rejection passes through, so a new site cannot be added
  that skips the check" — a second funnel that skipped it would falsify that
  sentence quietly, which is how the unbounded-`details` bug arrived the first
  time.

  The code string is parsed from vta-sdk's existing constant rather than rebuilt
  from a slug/local pair, so the spine and the DIDComm problem-report cannot
  drift into two spellings of one refusal — the drift SPEC §4.10 rule 4 exists
  to prevent. `context_required` falls back to `taskFailed` if that constant ever
  stops parsing, because panicking a request thread over a malformed constant
  serves nobody; a test asserts the constant parses and round-trips, which is
  what keeps the fallback unreachable rather than merely unlikely.

- **vta**: Let an update turn pre-rotation on for a DID that never had it ([#1203](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1203))

* fix(vta): let an update turn pre-rotation on for a DID that never had it

  Editing a DID and answering "yes" to `pnm did-mgmt dids edit`'s "Override
  pre-rotation count?" prompt on a DID reporting "Pre-rotation: disabled (never
  enabled on this DID)" failed, and failed opaquely:

      ✗ Protocol error: trust task failed [internalError]
      webvh library error: update_did: ValidationError: nextKeyHashes must be
      defined when pre-rotation is active

  A document change mints a fresh update key, so the entry carried both
  `updateKeys` and the DID's first-ever `nextKeyHashes`. didwebvh-rs then demanded
  those new keys hash into a commitment the previous entry had never made —
  unsatisfiable, so no such entry could ever be written. That is a library defect,
  fixed separately in didwebvh-rs 0.6.1, but the entry this service was asking for
  was the wrong shape regardless.

  The entry that *activates* pre-rotation no longer rotates `updateKeys`, and the
  reason is structural rather than a way around the library. From that entry
  forward the next update is authorized by the key committed in `nextKeyHashes`,
  not by anything minted alongside the document (didwebvh 1.0 §Authorized Keys,
  Pre-rotation: "the active list is the updateKeys from the current log entry").
  A key minted here would be published, installed, and never able to sign
  anything, while burning a derivation index to do it.

  It also removes a live ambiguity. §Authorized Keys selects the rule by whether
  pre-rotation is active, and on the activating entry the two readings of "active"
  disagree: keyed on the previous entry (what the verification algorithm's step 7
  parenthetical says, and what didwebvh-rs implements) the proof comes from the
  previous entry's updateKeys; keyed on the entry itself, from its own. An entry
  that restates `updateKeys` resolves differently under the two. An entry that
  inherits them resolves the same either way — so this shape is the one that
  interoperates.

  Inheriting is legal precisely because pre-rotation was not yet in force on the
  *previous* entry; the "must restate updateKeys" rule binds from the next entry
  on, which is exactly when this service starts restating them.

  `set_update_keys` now keys off `derived_auth` being non-empty rather than
  restating the predicate that sized the derivation, so the two cannot disagree
  about whether an entry rotates. `sends_next_key_hashes` is likewise computed once
  and consumed by both the derivation sizing and the builder call.

  Regression test drives the real flow end-to-end on the persisted did.jsonl:
  genesis without pre-rotation, then a document edit that activates it (asserting
  the entry publishes the commitment and omits `updateKeys`), then a further update
  that reveals the committed key and restates `updateKeys`, with full chain
  validation after each. It fails on the old code with the operator's exact error,
  and passes against the *published* didwebvh-rs 0.6.0 — this fix does not wait on
  the library release.

- **vta**: Answer provision/integration under the version the body was rendered in ([#1202](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1202))

#1147 made 0.3 the only provision-integration version the DIDComm router
  accepts, and #1200 moved the client dispatch sites onto it. The reply's
  *type URI* stayed behind. `result_uri_for` tested for one version and fell
  through:

      if request_uri == CANONICAL_PROVISION_INTEGRATION_0_2 {
          CANONICAL_PROVISION_INTEGRATION_0_2_RESULT
      } else {
          CANONICAL_PROVISION_INTEGRATION_RESULT   // 0.1, for everything else
      }

  so 0.3 — the only URI that can now reach the handler — took the `else` arm.
  `CANONICAL_PROVISION_INTEGRATION_0_3_RESULT` was declared and never read.

  Two lines apart in `handle_provision_integration`, the result URI comes from
  `result_uri_for` and the body from `response_body_for_version`. The body was
  rendered 0.3; the URI said 0.1. Every DIDComm provisioning reply went out as
  a `digestMultibase` body labelled `provision/integration/0.1#response` — a
  message that cannot satisfy the schema it names, because 0.1's response
  requires a bare-hex `digest` and closes with `additionalProperties: false`.
  `ProvisionIntegrationResponse` has carried `digest_multibase` and no `digest`
  since #1147, so under that label the reply was unserveable by construction.

  Nothing in this workspace noticed, because both halves were wrong the same
  way: `provision_integration/didcomm.rs` computes the reply type it waits for
  with the same `result_uri_for`, so the Rust client asked for `0.1#response`
  and the server sent `0.1#response` and they agreed. It takes an independent
  client to see it — the browser wallet reads the URI from the trust-tasks
  registry bindings, expects `0.3#response`, and rejects the reply. What the
  operator sees is a provisioning run that has fully succeeded — bundle sealed,
  admin rolled over, secret written — reported as a failure, with the whole
  successful response body quoted back inside the error. The holder discards a
  bundle the VTA has already committed to.

  `result_uri_for` now resolves through `ProvisionSpecVersion`, which grows the
  two halves a reverse map needs: `ALL`, and `from_request_uri` as a search over
  it rather than a hand-written second table. This is the same correction
  `is_v0_1` already carries — a predicate about one version has to name that
  version, because a fall-through arm silently claims every version nobody has
  written yet. An unrecognised URI resolves to `CURRENT`, which is what
  `response_body_for_version` renders it as, so the label and the body agree
  even on the branch the router cannot reach.

  The router now dispatches on `CURRENT.request_uri()` instead of the 0.3
  constant, so the URI it accepts, the URI the handler answers under, and the
  URI the clients send are one knob rather than three that have now twice been
  moved separately.

  Guards, at the level that can actually catch this: asserting
  `result_uri_for(0.3) == 0.3#response` alone would pin the symptom, so the new
  tests assert the rule over `ALL` — every version's result URI is its request
  URI plus `#response` (SPEC.md §4.4.1), and `result_uri_for` agrees with the
  version the request URI names. Both fail on the old implementation, naming
  V0_3. The test they replace asserted the fallback *was* 0.1 and called the
  branch "unreachable in production, the router only advertises 0.1 and 0.2" —
  true when written, false since #1147, and it pinned the defect in place.

  Also corrects three comments that outlived their subject: the enum doc stopped
  at 0.2, `response_body_for_version` still named the removed `digest`, and the
  handler still described a "legacy FPN URI" retired several releases ago.



## [0.23.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.23.0...vta-service-v0.23.1) — 2026-08-29


### Added

- **vta**: Show what a DID deletion would destroy, and ask first ([#1199](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1199))

Deleting a DID is irreversible and, since #1198, also *revokes* — credentials
  in other people's wallets stop being good and no undo puts them back. It did
  that with no warning and no confirmation.

  `plan_did_deletion` computes what a deletion would do without doing any of it,
  and the deletion consults the same plan. One function, both callers: a preview
  computed separately agrees with the deletion only for as long as somebody keeps
  the two agreeing, and a preview that under-reports is worse than no preview,
  because it is a promise the operator acted on. The read halves of the credential
  and session scans are now shared with the write halves for the same reason.

  The offline `vta did-mgmt dids delete` renders the plan and prompts, following
  the `contexts delete` precedent beside it.

  Credentials are listed **by id**, not counted. An operator deciding whether to
  proceed is deciding about *those* credentials, and "3 will be revoked" cannot be
  checked against what they expected — which is the only question a confirmation
  prompt actually asks.

  `--force` skips the prompt. It does not skip the blockers: a DID something
  still depends on is refused inside the operation regardless, and that refusal
  still has no override. Those are different things and the flag name is the
  obvious place to confuse them, so both the help text and the code say which one
  it is.

  A plan that touches nothing beyond the DID's own records does not prompt. The
  ceremony is for consequences, not for deletions.

  The **online** path still has no preview, and this does not invent one. A
  server-side preview needs a published `webvh/dids/preview-delete` URI, and a
  new Trust Task family cannot be dispatched until its schema lands in
  trustoverip/dtgwg-trust-tasks-tf and trust-tasks-rs bumps.
  `vta/contexts/preview-delete/1.0` is the precedent to copy; the spec PR is the
  prerequisite, not something to route around.

- **vta**: Cascade, refuse and revoke when a DID is deleted ([#1198](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1198))

`dids delete` removed the daemon-side DID, the local webvh record and log, and
  the DID's keys. Nothing else. ACL entries, issued credentials, sessions and
  per-DID state were left behind.

  That is the VTC's ACL-revoke orphan (#1194, #1196) one level up: a surface
  owning part of a multi-part identity and knowing nothing about the rest. There
  it produced a live member row with no authorization and credentials that still
  verified for anyone holding them, found in production. The VTA had the same
  shape and had not been asked the question yet.

  Deleting a DID is four relationships, not one, and treating them alike gets one
  wrong in a way nobody notices until it matters:

  - what the DID **owns** goes with it;
  - what **names it as a subject of authorization** must go with it, or it
    becomes authority for an identity that can no longer be resolved or rotated;
  - what **depends on it to function** must stop the deletion, because cascading
    would silently break it;
  - what the VTA **issued** cannot be deleted at all, because third parties hold
    copies — so the only honest action is revocation.

  The fourth is the one most likely to be got wrong, because it looks most like a
  cascade. Deleting our record of an issued credential does not invalidate the
  copies; it destroys the only means of revoking them.

  This implements the three decisions taken on that model. A deletion revokes the
  credentials it cannot destroy. A dependency refuses the deletion and names the
  command that unpicks it, rather than cascading through something still in use.
  There is no `--force` — the same call as `would_violate_last_service`, for the
  same reason.

  Revocation runs first, before any deletion, remote or local. If a later step
  fails the credentials are already dead and the DID still exists, which is
  recoverable by re-running; the other order leaves live credentials for a DID
  nobody can revoke through any more. When a partial failure is possible, the
  state that survives should be the over-restrictive one. The preflight is
  read-only, so a refusal leaves the VTA exactly as it found it.



### Fixed

- **sdk**: Dispatch provision/integration 0.3 on every transport, not just REST ([#1200](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1200))

#1147 cut provision-integration over to 0.3 and removed 0.2 outright — 0.2
  requires a bare-hex `digest` and forbids the `digestMultibase` 0.3 requires, and
  both close their response with `additionalProperties: false`, so no single
  response satisfies the two. The server moved, the REST runner moved, and the
  response-parsing side moved. The other three dispatch sites did not:

  | site | asked for |
  |---|---|
  | `provision_client/runner_tsp` | `0.2` (trust-task spine) |
  | `provision_client/runner_didcomm` ×2 | `0.1` (DIDComm protocol message) |
  | `client/bootstrap` DIDComm arm | `0.1` |

  Each held its own literal, and each was correct on the day it was written — TSP
  and DIDComm genuinely addressed different versions of this operation before the
  cut-over collapsed them onto one URI. So nothing looked wrong, and nothing
  failed in CI: both halves were internally consistent. What shipped is a VTA that
  can only be provisioned over REST. Every TSP and DIDComm attempt returns

      trust task failed [unsupportedType]: unsupported type:
      https://trusttasks.org/spec/provision/integration/0.2

  against a VTA that is otherwise healthy — and it surfaces as a `PostAuthFailure`
  *after* auth succeeds, so the runner reports it as terminal and never falls back
  to the REST leg that would have worked. OpenVTC's setup wizard prefers TSP, so
  this is every fresh OpenVTC install.

- **vta**: Refuse a malformed DID instead of reporting it missing ([#1195](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1195))

`pnm did-mgmt dids delete <did>` answered `webvh DID not found` for a DID
  that was sitting in the registry. The argument was the problem: it had been
  copied out of the `dids list` table, which elides the middle of the SCID, so
  it carried a literal `…` (U+2026). The store was asked for a DID that does not
  exist and said so, accurately.

  Accurately, and misleadingly. "Not found" is a claim about the world — it says
  the DID is not here — so it sends the reader looking for something deleted
  rather than at what they typed. It cost two people an hour and a wrong
  diagnosis each: one concluded an earlier command had removed the DID, the
  other that the VTA had never hosted it. Neither was true.



## [0.23.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.22.0...vta-service-v0.23.0) — 2026-08-29


### Added

- **sdk**: Any DID that names a key may sign a Trust Task ([#1193](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1193))

A Trust Task proof could only be made by a `did:key`. That was never a policy
  anyone chose — it was the shape of two helpers, and it meant a provisioned
  integration could not dispatch any of the 210 proof-requiring Trust Tasks, over
  any transport, because every DID this workspace provisions is a `did:webvh`.

  The rule is now the obvious one: **any DID that can name a key may sign**. The
  DID method is not the authorization; resolving the verification method and
  checking the signature is. `did:key:z6Mk…#z6Mk…`,
  `did:webvh:<scid>:example.com:glenn#key-0` and `did:web:example.com#key-1` are
  all ordinary holders.

  What actually stood in the way:

  The signer took `(holder_did, private_key)` and *derived* the verification
  method as `<did>#<multibase>`. That derivation exists only for `did:key`, whose
  key is its identifier — a `did:webvh` document decides what its keys are
  called, so nothing can guess `#key-0`. A signer that takes only a DID
  structurally cannot serve any other method. `HolderKey` now carries the
  verification method; `HolderKey::from_did_key` keeps the derivation for the one
  method that has one, and refuses to invent one for the others.

  The verifier used `DidKeyResolver`, which refuses everything else.
  `TrustTaskVmResolver` resolves `did:key` locally and any other method through
  the configured DID cache, matching a proof's absolute `verificationMethod`
  against a document that may name it relatively. It is hoisted from the
  equivalent the VTC already had for credential verification.

  `ClientIdentity` gains `verification_method`, and `connect_didcomm_bundle{,_on}`
  build an identity from the bundle's own Ed25519 `SecretEntry` — whose `key_id`
  *is* the verification method the DID document publishes, so nothing is guessed.
  Those constructors passed `identity: None` deliberately; that reason is gone.

  Every verifying call site now takes a resolver: the VTA's dispatch spine, REST
  login, step-up and consent; the VTC's dispatch, REST login and relationships.
  Threading it is the half that makes the signer change real.

- **device**: Let a device correct its display name on the heartbeat ([#1191](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1191))

`displayName` was written exactly once, at registration, and nothing in the
  device family could change it. `device/register` is intentionally not
  idempotent — a binding hangs off the caller's ACL entry, one per DID, and a
  second claim is refused with `device/register:alreadyRegistered` — so a
  renamed machine, or an install moved to another profile, kept announcing a
  name that no longer identified it. The spec is explicit that `displayName`
  exists "to help a human pick their own laptop out of a list", which is the
  thing that degrades.

  Heartbeat is where the spec already puts metadata drift: `platform` is
  defined there as "updated platform descriptor if it changed since
  registration". `ext` is the slot it provides for the rest, so a device now
  sends `org.openvtc.device-name: { displayName }` and the VTA applies it.

  Nothing about the register refusal moves. The binding, its `deviceId` and
  its `registeredAt` are untouched, no new binding can be claimed this way,
  and the entry `version` does not bump: a rename is metadata, and the spec
  forbids `displayName` being used as a security input by anything that
  renders it, so no policy decision can turn on it. The entry is fetched by
  `auth.did`, so a device can only correct the binding it authenticated as.

  A malformed extension is **ignored, not rejected**. A heartbeat's real job
  is refreshing `lastSeenAt`, and failing the call over a bad name would make
  a device with a client-side bug look offline — the more expensive error,
  because it is the one that sends an operator after a machine that is running
  fine. The 1..=128 bound the untyped `ext` slot cannot inherit from the
  register schema is enforced here instead.

  The extension key is defined once, in the SDK that produces it, and imported
  by the service that honours it — the two sides otherwise agree by string,
  and a typo on either would be a rename that silently never happens.

  `device_heartbeat_named` is a new method rather than a wider
  `device_heartbeat`: this crate is consumed across repositories, and
  widening a public signature would spend a breaking release on a diagnostic
  field. The new `ext` member on `DeviceHeartbeatBody` is still a public-field
  addition, so this is a **minor** for `vta-sdk`, not a patch — nothing in the
  workspace or in OpenVTC constructs that struct, but the semver report will
  name it and the release should follow it.

  A VTA that does not understand the extension ignores it (SPEC §4.5.1): the
  heartbeat still refreshes liveness and the name stays as it was.



## [0.22.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.21.0...vta-service-v0.22.0) — 2026-08-28


### Added

- **credentials**: Move vta/credentials/issue to 0.2 ([#1159](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1159))

The last family behind its latest published spec. Checked against
  `website/registry.json` rather than the schema files on disk: every other
  implemented family is already on the newest published version.

  0.1 and 0.2 have identical payloads. The response differs only in how it is
  written — 0.2 composes it from `credentials/_shared/0.2`'s
  `IssuedCredentialBase` instead of restating the members inline, which is
  what stops the two drifting. The composition brings one new member,
  `issuedAt`.

  That member costs nothing to fill: `IssuedCredentialRecord` has carried
  `issued_at` since the family existed, and 0.1 simply had nowhere to put it,
  so the value was being computed, stored, and then dropped on the way out.
  It stays `Option` on our side because the shared definition declares it
  optional — a response without it is schema-valid and must still
  deserialize — but the VTA always sends it.

  The conformance sweep caught something on the way through, which is what it
  is for. Its drifted-witness check asserts the generated type rejects an
  unknown member, and 0.2's response type does not: closing a composed object
  requires `unevaluatedProperties` (`additionalProperties` is evaluated
  per-subschema and would reject the `allOf`-supplied members), and
  trust-tasks-codegen maps only `additionalProperties: false` onto
  `deny_unknown_fields`. So the generated struct is permissive where 0.1's
  was strict.

  The wire is unaffected — the schema itself is strict, so `validate_payload`
  still rejects the member. What is lost is the type-level guard, which makes
  the drifted-witness check pass vacuously. Recorded in
  `PERMISSIVE_GENERATED_TYPE` with its reason and skipped rather than left to
  give false assurance. The fix belongs in the codegen; deleting the entry
  re-arms the check.

- **compliance**: Enforce SPEC §7.2's flag-driven checks, and sign what we send ([#1146](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1146))

The VTA enforced none of the four checks a *Trust Task specification* declares
  for itself. It now enforces all of them, and the SDK produces documents that
  satisfy them.

    * item 5b — `recipient` REQUIRED: all 109 dispatched specs
    * item 7a — `proof` REQUIRED: 72 of them
    * item 8  — audience binding
    * §7.3 17 — `issuedAt` REQUIRED: 70 of them

  `spec_policy_for` (trust-tasks-rs 0.17.1, trustoverip/dtgwg-trust-tasks-tf#321,
  authored for this) keys those constants by Type URI. That is what makes the
  check reachable at all: `enforce_spec_policy` reads them off `P`, and the
  dispatch spine holds a `TrustTask<Value>`. The alternative was a 109-entry
  URI→type table in this repo, duplicating what the codegen already emits.

  The spine's own comment claimed "each slice's typed handler runs it after
  `parse_payload`". No handler did — that comment was the only occurrence of
  `enforce_audience_binding` in the repository.

  **This is an auth-model change, not a wire-format one.** A bearer token
  authenticates the connection; §7.2 item 7 admits no transport substitute, so
  every producer must now sign every document. `vta-sdk` gains `ClientIdentity`
  (client DID, its key, the VTA's DID) and signs in `dispatch_trust_task`.
  `SessionStore::connect` supplies it from the stored session — re-read *after*
  `ensure_authenticated`, because a session that needed rotation now holds a
  different DID and key, and signing with the pre-rotation pair produces a
  document whose issuer no longer matches the identity its token authenticates.

  `issuer` and `recipient` are set in `build_task_document` rather than at each
  call site, for the reason `issuedAt` already was: a member the framework
  requires of every document belongs to the one function that builds every
  document. Signing is unconditional rather than keyed on the flag — a proof on a
  task that merely RECOMMENDs one is legal and strictly more attributable — but
  it must never happen without an in-band recipient, and both come from the same
  `ClientIdentity` so they cannot come apart.

  Test identities are now derived from one-byte seeds. `did:key:zTestAdmin` was
  not a `did:key`: nothing resolves it and no document issued by it can carry a
  verifiable proof. That was fine while proofless documents were accepted. The
  seed gives a DID and the key behind it from one place, which is what item 6
  needs — it rejects a document whose in-band issuer disagrees with the
  transport-authenticated identity, so a test minting a token for one DID and
  signing with another is refused for that rather than for what it meant to check.

  One real bug surfaced in the fixtures: `delegated_consent_e2e`'s `sign_as` did
  not clear an existing proof before signing. `prepare_sign_input` hashes the
  document as given, so signing over one that already carries a proof yields a
  signature covering bytes no verifier reconstructs — it fails as `proofInvalid`,
  which reads like a key problem and is not one.

  Coverage holds at 88/109 with zero response-conformance violations.

- **tasks**: Catch up to the registry on vault 0.3, device/wipe 0.2 and credentials/issue 0.2 ([#1145](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1145))

Five of the six families vta-sdk lagged the registry on. The sixth,
  `provision/integration/0.3`, is not here: its response schema could never
  validate — `required` named a `digest` the 0.2→0.3 rename had already removed
  from `properties`, against `additionalProperties: false`. Fixed upstream in
  trustoverip/dtgwg-trust-tasks-tf#324; VTI adopts it once that publishes.

  **vault/{list,get,upsert} 0.3.** `AttachmentRef.sha256` — hex, with SHA-256
  pinned by an `^[0-9a-f]{64}$` pattern — becomes `digestMultibase`, a multibase
  multihash that names its own algorithm. Worth stating plainly: nothing in this
  service has ever constructed an `AttachmentRef`. Every site is `vec![]` and
  `vault/upsert` only carries forward whatever an entry already had, so the
  member has never reached the wire and this is a type-level rename today. The
  wire contract is what changes, and it changes so that moving off SHA-256 later
  is a value change rather than another schema revision.

  **device/wipe 0.2.** `cache-and-keys` → `cacheAndKeys`, the same recasing the
  rest of the device slice took. Its constant carried "No 0.2 spec exists
  upstream; this stays on 0.1" while `specs/device/wipe/0.2` had been published
  for some time. The replacement comment says so: a comment asserting an absence
  is a claim about the registry that nothing re-checks, and it is why nobody
  looked again.

  **vta/credentials/issue 0.2.** The request payload is unchanged. The response
  stops restating the shared `IssuedCredential` inline and composes it through
  `allOf` + `unevaluatedProperties` — same members, same required set, identical
  wire form. So the two versions share a dispatch arm rather than a transform.

  The edge-transform table goes from one wire URI per spec to a list.
  `vault/*` 0.3 differs from 0.2 only in `AttachmentRef`, which is not an enum
  value and not at any path the transform touches — so it down-converts to the
  same canonical handler by the same casing rules. Giving it its own row would
  have duplicated every path and left the two to be kept in step by hand.

  `upconvert_response` now answers as the version the caller *sent*. With several
  wire URIs per spec, retyping a response to a fixed one would be refused by a
  client validating against the version it asked for.

  Two guards needed widening, and both were right to fail first:

  * `superseded_tasks_are_dispatched` did not count an edge-transformed URI as
    served. Its premise is that a row whose counter can never move reads the same
    as "safe to retire" — but the counter *does* move for these, because
    `dispatch_trust_task_core` reads the superseded row from the URI as it
    arrived, before the down-convert. The successor half of the pair already
    accepted them.
  * the wire/deprecation parity test checked only the 0.1 hop. A spec accepting
    0.1, 0.2 and 0.3 needs a row per superseded version, or the middle one is
    retired on no evidence at all.

  `ALL_URIS` and `retry_safety` carry the four new URIs; the census caught their
  absence, which is what it is for.

- **vta**: Close the CI cache class, map the 0.5.0 lifecycle, cover more tasks ([#1134](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1134))

Three things belonging to the same release.

- **vta**: Mint the consent ceremony's correlator instead of deriving it ([#1133](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1133))

* feat(vta): mint the consent ceremony's correlator instead of deriving it

  Framework 0.5.0, *Identifier correlation and linkability*: `id`, `threadId` and
  `ceremony.enactment` MUST be freshly minted and unguessable, and MUST NOT be
  derived from subject data.

  The `task-consent/granted` notice threaded on `wire_digest` — a function of the
  task payload, and the same string the document carries as `payloadDigest`.

  The challenge is 256 bits of randomness, so the digest is not guessable from
  the payload; this is not the "UUIDv5 over a subject identifier" case. The
  mediator is the exposure. `threadId` is routing metadata, and the mediator also
  forwards documents carrying `payloadDigest`; with the same value in both it can
  tie the routing it performs to the digest it carries and link the refusal, the
  approval pushes and the notice into one ceremony with named counterparties.

  `PendingTaskConsent` gains a minted `correlator`, created alongside the
  challenge. The notice threads on it and the body still carries `payloadDigest`
  unchanged, so a requester matching on the digest is unaffected. The requester
  is told the correlator in the `auth:consent_required` refusal beside the digest
  it already receives.

  Smaller than it first looked: the request push to approvers already threaded on
  the request document's own id, so only the requester-facing notice was derived.
  The notice is produced but never consumed in this workspace and is explicitly
  non-load-bearing — the grant check at re-submit is the real gate.

- **vta**: Bound the error `details` member ([#1131](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1131))

Framework 0.5.0, *Bounding `details`*. `details` was the one error-payload
  member with no size bound, travelling in the direction no producer-side bound
  reaches: a producer caps what it sends, nothing caps what comes back.

  This service had a live instance. A policy denial puts the Rego module's
  `explanation` on the wire, and that string is authored by whoever wrote the
  policy with no length anybody checked.

  The bound is 4096 bytes of JCS or 16 immediate members — 0.5.0's default where
  a specification declares none — applied in `reject_with`, the single funnel
  every rejection passes through, rather than at the thirty `details: Some(...)`
  construction sites. A new site cannot be added that skips it.

  An oversized `details` is ignored and never grounds to discard the `code`: the
  code is what the receiving party needs, and dropping the rejection because its
  annex was too long would turn a verbose policy into an unexplained failure. An
  uncanonicalisable `details` is dropped too — it cannot be measured, so it does
  not go out.

- **vta**: Stop error messages from being a probing oracle ([#1130](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1130))

Framework 0.5.0 makes the message-sanitization rule normative for every code,
  not just `identityMismatch`: a `message` MUST NOT reveal consumer-internal
  state, the contested value of a mismatched party, or resolver, verifier, or
  key-status internals. Every rejection is emitted on the same path, to the same
  possibly-unauthenticated party, generally before any authorization decision has
  been reached.

  This service violated two of the three.

  `app_error_to_reject` passed `AppError::Internal`'s cause into the `message`
  verbatim, so a caller learned "ATM not configured — server cannot pack DIDComm
  envelopes" or "log entry has no update_keys" — the deployment's shape, its
  configuration, and which invariant just broke. The catch-all arm was the
  quieter half: it rendered whatever `Display` an error happened to have, so a
  variant added later would publish itself with nobody choosing to. Both now land
  on one fixed string and log the cause for the operator.

  `DiProofError`'s `Display` rendered the underlying verifier error, and that
  reaches the wire through `PermissionDenied`. A caller could read which
  cryptosuite ran and how verification failed. The detail moves to a `cause()`
  that is deliberately not reachable through `Display`, since the defect was that
  the wire rendering and the operator rendering were one function.

  `notFound`, `malformedRequest` and `permissionDenied` pass through unchanged:
  they describe the caller's own request back to it, which is not
  consumer-internal state.

  `an_internal_error_does_not_say_internal_error_twice` asserted the cause was on
  the wire. Its subject was a doubled prefix, which the fixed string also
  settles; it is now `an_internal_error_reveals_no_internal_state`, joined by
  `the_catch_all_arm_is_opaque_too`.

- **vta**: Bound the replay record by the acceptance window, not by capacity ([#1127](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1127))

The follow-up #1126 named. VTI now honours SPEC §7.2's same-bound rule: the
  acceptance window and the duplicate-execution record's retention are one
  instant, derived from one policy.

  #1126 shipped the ReplayGuard without a window, leaving the record bounded by
  InMemoryReplayGuard's capacity. That is not "no expiry so entries live
  forever" — it is LRU, which makes the window load-dependent: on a quiet service
  the protection is effectively unbounded, but under burst the eviction horizon
  can fall below any sensible acceptance window and a replay executes a second
  time. The defence was weakest exactly when the service was busiest.

  Ten minutes rather than the library's five: this service routes over a mediator
  that can hold a message while a recipient reconnects. It is the same 600s the
  retired replay::check_and_record used as its dedup TTL, now bounding acceptance
  as well as retention.

  Most of the diff is the fixture migration the window forced, and none of it was
  the policy being wrong. 65 envelopes carried no issuedAt at all — with a window
  set, a document with neither issuedAt nor expiresAt cannot be placed in time
  and is refused, which is what §7.2 requires. 12 more carried fixed literals
  already days stale.

  One subtlety: the first pass used to_rfc3339(), which renders the offset as
  +00:00 where TrustTask's typed DateTime<Utc> round-trip renders Z. That broke a
  signed fixture's proof — a document signed in one spelling and verified after
  the other is a different document, which is the §8.4 distinction #1126 added
  idConflict for, arriving as a signature failure instead. Every stamp now uses
  to_rfc3339_opts(SecondsFormat::Secs, true).

- **vta**: Adopt ReplayGuard and FreshnessPolicy, deleting the hand-rolled pair ([#1126](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1126))

The last of the three stopgaps #1121 unblocked. Deletes trust_tasks/replay.rs
  and the hand-rolled freshness bounds from #1117.

  They land together because ConsumeChecks bundles them in one argument: SPEC
  §7.2 makes the acceptance window and the replay record's retention the same
  bound, and splitting them is how a deployment ends up with a ten-minute record
  against an unbounded window believing it has a replay defence. This service had
  exactly that.

  The retired module keyed on (actor, id) and kept no digest, which cost two
  things. It never produced idConflict — item 11 requires a different document
  under an accepted id to be rejected, and with no digest that case was silently
  absorbed as a retry, the one outcome §7.2 and §8.4 both rule out. And the key
  was wrong: §7.2 fixes it as the document id alone, so actor-scoping let two
  callers each spend the same id. A duplicate is also no longer answered with
  taskFailed, which §7.2 forbids outright.

  A failed outcome releases the claim, mirroring the idempotency layer beside it;
  a successful one records its response so a retry is answered with the result.
  The Err arm fails closed with a retryable unavailable, and the non_exhaustive
  ReplayVerdict gets an arm that refuses rather than executes.

  No acceptance window yet, and that was measured rather than assumed:
  with_max_age(10 minutes) scoped to consequential tasks failed 41 assertions
  across 10 suites with expired, because the suite is full of documents stamped
  hours or days in the past. Fixing those alters what the service accepts and
  belongs in a change whose subject is the window.



### Fixed

- **consent**: Sign the approve-request prompt sent to an approver's device ([#1180](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1180))

`consent/approve-request/0.1` was constructed as a bare `id` / `type` /
  `issuedAt` / `payload` document and buffered to an approver's mediator for
  delivery to their phone, where a human is asked to approve something. It
  carried no proof, so nothing the device could check authenticated it.

  This is the odd one out rather than a deliberate exception. The sibling
  task-consent request in `consent_request.rs` already signs with this key and
  cryptosuite, and the step-up prompt's mobile parser refuses to render
  without a verified proof from an enrolled issuer
  (`vta-mobile-core::task::parse_step_up_request` — "no valid proof from an
  enrolled executor, no prompt"). Both end up in front of a person.

  `issuer` and `recipient` come with the proof, not as decoration: SPEC §7.2
  item 5b makes `recipient` REQUIRED and item 6 requires the in-band issuer to
  match the transport identity. A proof over a document naming neither party
  is replayable at a different approver, which is most of what the signature
  was supposed to buy.

  Fails closed. The wake path is best-effort and already warns on a failed
  buffer, leaving the approver to mediator pickup; an unsignable prompt takes
  the same route. "No prompt" is recoverable in a way "unverifiable prompt"
  is not.

  ## Sequencing

  This changes nothing about security on its own, because nothing verifies it
  yet, and that is the reason to land it now rather than later: the fleet has
  to be signing before devices can require a signature. Device-side
  enforcement in `vta-mobile-core` follows, and must not ship first or it
  breaks every VTA that has not deployed this.

  Publishing the spec with `proof` REQUIRED is the third step, so the
  requirement is normative rather than local convention. Tracked in #1177.

  The test runs the real verifier over the document as sent rather than
  asserting a `proof` member exists — a signature copied from another document
  would satisfy the weaker check — and pins `issuer` and `recipient`.
  Confirmed it has teeth by swapping the recipient DID and watching it fail.

- **services**: Let enable reconcile a config the document does not match ([#1150](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1150))

Coverage 93 to 97 of 109 — the `services/{enable,update,disable,rollback}`
  write paths — and a state they could not get out of.

  `enable` refused when the service was on in the live config **or** advertised
  in the published document. `update` requires it on in **both**. So config-on
  with a silent document was unmanageable: neither operation would touch it, and
  the operator's only route out was to edit the config by hand.

  That state is reachable, and not exotically. Re-point `vta_did` at a freshly
  minted DID and you have it — the new document advertises nothing while the
  config still says REST is on. Restoring a config without its log does the same.

  "Already enabled" now means enabled in both places, which is the only reading
  under which there is nothing to do. Where the two disagree there is work, and
  this is the operation that does it. Both disagreement directions become
  recoverable; the no-op case is still refused.

  The coverage is what found it. These four were the last block with a shared
  cause: they publish a new WebVH LogEntry for the VTA's *own* DID, so
  `load_vta_doc_state` needs a record and a log for it — and the ordinary fixture's
  `vta_did` is a self-resolving `did:key`, which has neither. No amount of
  test-writing reaches them from there. Minting one against the stub host and
  pointing `vta_did` at it is the unlock, which is why this is one test rather
  than four.

  The client is rebuilt after the flip. A document's `recipient` must name the
  consumer it is sent to, and the VTA's identity just changed — reusing the old
  client fails on `wrongRecipient` before reaching anything under test.

  The two unit tests that encoded the old rule now assert the new one, and assert
  it precisely: the fixture seeds no webvh record, so reaching
  `VtaDidRecordMissing` is what proves the config check no longer short-circuits
  ahead of the document. Asserting success would need a fixture modelling a fully
  published VTA, which is what the stub-host round-trip is for.

- **trust-tasks**: Verify the proofs we require, and cover the canonical device lifecycle ([#1149](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1149))

**SPEC §7.2 item 7 has two clauses. Only the second was implemented.**

    "If the document carries a `proof` member, verify it per §4.7 against the
     in-band `issuer` and reject the document with `proofInvalid` on verification
     failure. Independently, if the specification declares `proof` REQUIRED and
     no `proof` is present, reject with `proofRequired`."

  #1146 added the second. The first was never there, and that is the worse way
  round to have it: a caller attaches a proof *because* the task demands one, and
  until now any bytes in the member satisfied the demand. A document signed by a
  key its issuer does not control reached the handler — proven by the test added
  here, which sent one signed by an unrelated seed and watched it fail on
  `session not found` rather than on the proof.

  The verifier already existed. `vti_common::auth::di_proof::verify_trust_task_proof`
  returns the cryptographically-proven signer, and `step_up` and `task_consent`
  have called it for their own gates all along. The spine did not, so every other
  task took the issuer's word for who signed.

  Two checks, because a valid proof is not the same as a valid proof *by the
  issuer*: the proof must verify, and the DID it verifies as must be the
  document's `issuer`. Without the second, a signature would establish only that
  somebody signed something.

  `step_up` and `task_consent` keep their own calls. They bind the signer to a
  *specific* party — the approver — which is a stronger claim than "the issuer
  signed this" and not one this can make for them.

  **Coverage 88 → 93 of 109.** The device family's canonical 0.1 URIs, plus
  `disable` and `wipe`, which have no 0.2 form.

  Not a duplicate of the existing 0.2 walk. A 0.2 request is down-converted to
  the 0.1 handler and its response up-converted back, so driving 0.2 never
  produces a `…/0.1#response` and never exercises the branch that answers a
  caller who asked canonically. Two paths through the spine; one was tested.

  One fixture needed a real second identity. `idempotency_trust_task`'s
  "other caller" was a hand-written DID with no key: the document claimed that
  issuer and was signed by the *first* caller, and the VTA took its word for it.
  It cannot now, which is the point.

- **deps**: Declare the spec families this VTA validates against ([#1148](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1148))

The workspace asks `trust-tasks-rs` for `default-features = false, features =
  ["validate"]` and receives every spec family regardless, because
  `affinidi-messaging-sdk` -> `affinidi-tdk` enables the default feature and cargo
  unions them. The entire schema index — the thing `validate_payload` checks
  payloads against and `spec_policy_for` reads SPEC §7.2's constants from —
  arrives by luck rather than by request.

  Both of those fail **open**. `validate_payload` dispatches unvalidated when it
  knows no schema (unless `policy.require_payload_schema` is set), and
  `spec_policy_for` returning `None` skips the recipient/proof/issuedAt checks
  entirely. So the day any crate in that chain set `default-features = false`,
  this VTA would have stopped validating payloads and stopped enforcing §7.2,
  with a single `debug!` line between that and nobody noticing.

  `all-specs` is now declared. No behaviour change today — the features were
  already resolving on — which is the point: the resolved set is unchanged and
  the reason it resolves is no longer somebody else's business.

  The test asserts the index is populated, for three URIs across three families.
  Worth being exact about what it proves: it fails when the index is empty, which
  is the outcome that matters, and it *cannot* fail when the declaration is
  removed while the transitive path still supplies the families — cargo unions
  features, so from inside the build the two are indistinguishable. That is the
  right coverage anyway. An index populated by either route is a working VTA;
  this fires on the day neither route supplies it.

- **sdk**: Give every authenticated client its identity, and adopt provision/integration 0.3 ([#1147](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1147))

#1146 made every producer sign, and left seven production paths building
  clients that cannot. Each authenticates, takes the token, and drops the DID and
  key on the floor — so every task they dispatch is refused for a missing
  `recipient` and `proof`. `SessionStore::connect` was fixed; nothing else was,
  because no test drives those paths against an enforcing VTA.

- **auth**: Stop revoke-session telling a stranger the session exists ([#1141](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1141))

Coverage 87 to 88 of 109, and a disclosure the spec forbids in as many words.

  `auth/revoke-session/0.1` had three answers where it should have one. A session
  that is not there rejected with `TaskFailed "session not found: {id}"`; a
  session belonging to someone else rejected with `PermissionDenied`; only the
  caller's own succeeded. So anyone holding a bearer token could enumerate session
  ids and read existence straight off which refusal came back.

  The `notOwner` error code says, in its own definition: "The auth service MUST
  NOT reveal whether the session exists at all when the producer is not its
  owner."

  Meanwhile the response schema says "Zero is a valid outcome (e.g. the named
  sessionId was already revoked)", the prose adds that producers "SHOULD treat
  zero as 'the post-state is what you asked for', not as an error", and
  `vta-sdk`'s own `retry_safety` table has this task down as `RetrySafe` — which
  it was not, because retrying a completed revoke rejected.

  Both rules hold together only if "not yours" and "not there" answer
  identically, so both now return `revokedCount: 0`. The count is literally true
  either way: zero sessions were invalidated by this call. This handler therefore
  never emits `notOwner` — emitting it only when the session exists is precisely
  the disclosure the code's own definition forbids, and an error code is a
  registry entry, not an obligation.

  Non-disclosure is not a licence to act: a session the caller cannot touch is
  left alone, and the test asserts it is still there afterwards. The refusal is
  recorded in the audit trail (`outcome = "no-op"`) and a `warn!` line, neither of
  which is the caller's to read. The authorisation rule itself is unchanged —
  owner or admin — and an admin still reaches another subject's session.

- **consent**: Stop dropping the approver's label, and make revoke idempotent ([#1139](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1139))

Coverage 81 to 87 of 109 — the whole `consent/*` family — and three
  divergences from the published schemas that covering it turned up.

  **The approval prompt lost its label.** `consent/request` declares
  `displayHint`: the operator-facing name for the conversation, sent precisely
  because `conversationRef` is an opaque handle by design. The SDK sent it. The
  VTA's `RequestPayload` had no field for it, so serde dropped it, and the wake
  prompt built for the approver carried `{subject, scope, challenge}`. An
  approver was being asked to allow or deny `sig-1a2b3c4d`. Nothing failed —
  that is why it lasted.

  **`firstMessageDigest` existed only in the schema.** Declared on the same
  payload, absent from the SDK body and from the VTA's, so no part of the stack
  could send, store, or name it. It binds the prompt the approver answered to
  concrete content. The VTA never sees the message, so carrying it *is* the
  implementation: the bridge checks the digest, the VTA records what was shown.

  **`consent/revoke` could never emit a status its own schema promises.** The
  published response declares `"revoked" | "notFound"` — "`notFound` = no grant
  existed for the subject" — and the VTA rejected instead, so a conforming
  producer written to receive that value never could. It is also the answer the
  caller wants: revoke's post-condition is "no grant for this subject", and with
  none stored that already holds. An operator revoking twice, or racing another
  operator to the same grant, got an error for the outcome they asked for. The
  `consent/revoke:notFound` error code stays declared upstream for a consumer
  that cannot answer at all; it is not this case.

  `consent_request` now takes its body. The schema declares three optional
  members and two are hints, so the positional form was four `Option<&str>` in a
  row with `displayHint` and `contextHint` adjacent and interchangeable to the
  compiler — and it broke every time the schema grew a member, as it just did.

  Both conformance witnesses for the request now set every optional member. They
  left the hints `None`, which serializes them away, so the fixtures proved the
  required trio and nothing about the optional members' encoding —
  `firstMessageDigest` is a `DigestMultibase`, and an omitted member cannot fail
  its pattern.

  The coverage test drives the six as the ceremony they are rather than six
  shapes in isolation: `approver-set` is not setup for it, it is the step that
  makes `request` resolve an approver at all. The caller is minted with exactly
  one context, because the no-`contextHint` fallback goes through
  `default_context()`, which answers `Some` only then — an admin minted with
  `vec![]` has unrestricted access and no default, and would leave that path
  dead.

- **vta**: Say which fact refused a retire-orphan, and cover the slot paths ([#1138](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1138))

Coverage 79 to 81 of 109, and a misleading refusal message found by trying to
  make the task succeed.

  `servers/retire-orphan` routes two very different facts to the same
  `NotOrphaned` variant, and the message asserted one of them for both: "slot X
  has a record in this VTA, so it is not an orphan … use webvh/dids/delete for
  one it still controls."

  The variant already carries `did: Option<String>`, which distinguishes them.
  `Some` means the VTA still controls the slot, and the message was right.
  `None` means the slot is not in the host's listing at all — so the message told
  an operator the VTA held a record it had never heard of, and pointed them at
  `dids/delete` for a DID that does not exist. Both now say what happened and
  name different next actions. The `Option` was there the whole time; only the
  message ignored it.

  The stub host now answers `GET /api/dids` with one slot the VTA has no record
  of, rather than an empty list. That makes both reconcile arms non-empty in one
  call — host_only is the stub's slot, agent_only is the minted DID — where an
  empty list proved one arm and a list echoing the VTA's own records would prove
  neither. It is also what makes retire-orphan reachable: a slot is retireable
  precisely when it is host-only.

  Covers `vta/webvh/servers/{retire-orphan,remove}`. `remove` runs last, after
  `dids/delete`, because removing the server registration invalidates every path
  above it — the order an operator actually uses.

- **vta**: Refuse a swap-key without linkProof by name, not as malformed ([#1137](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1137))

Coverage 77 to 79 of 109, and a fifth request-side divergence.

- **vta**: Carry ecosystem-local capabilities under ext, not in the closed enum ([#1136](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1136))

Coverage 76 to 77 of 109, and a real conformance defect found by covering the
  device family.

  `device/register/0.2` put `credentialWrite` in the response's `capabilities`
  array. The published `Capability` enum does not define it, so the response
  failed its own schema. This was already known and half-fixed: a filter dropped
  `sign-trust-task` with a comment saying it is "absent from the wire schema's
  closed `Capability` enum". `CredentialWrite` was added later, the filter was not
  extended, and it went straight out.

  Fixed by carrying both under `ext["org.openvtc"].capabilities` rather than
  dropping them. Dropping is what the old filter did, and it is lossy in the
  direction that matters: omitting a capability from a listing is a safety claim,
  and it was not a true one — the device held `sign-trust-task` and the response
  said it did not. SPEC §4.5.1 provides the extension slot and `DeviceBinding`
  declares one, so no upstream change is needed; widening the framework's closed
  vocabulary with two ecosystem-specific concepts would be the wrong fix anyway.

  The filter is now positive: `PUBLISHED_CAPABILITIES` lists what the published
  enum defines and everything else is local, so a capability added tomorrow lands
  in `ext` by default rather than leaking one variant at a time.

  The local values are camel-cased at the source, because `wire_v0_2` re-cases
  kebab to camel only at declared enum field paths and an `ext` member is
  invisible to it — otherwise the response would answer `deviceAdmin` beside
  `sign-trust-task`, in two dialects at once.

  Two blockers recorded in earlier PRs turned out to be one line each.
  `passkey-vms/enroll-challenge` needs `public_url`, not a WebAuthn relying
  party — the RP is derived from the public origin. `device/*` needs one ACL
  row, not a provisioned integration — the entry is the enrolment the device is
  completing. Both notes were mine; a refusal that names a procedure reads as
  needing the whole procedure when it needs that procedure's residue.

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

- **vta**: Take keyId from the wire instead of minting one ([#1123](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1123))

First of the three stopgaps #1121 unblocked. `keys/create/0.1` publishes
  `keyId` as of trust-tasks-rs 0.12.1 (dtgwg-trust-tasks-tf#275), so the caller
  names the key and the binding no longer has to invent one.

  #1118 minted `internal-<uuid>` at the binding for an internal key. That was a
  deliberate deviation from a SHOULD I wrote in #275 — a maintainer offering
  internal keys and receiving no `keyId` SHOULD reject — taken because the
  alternative was a security feature nobody could use: an internal key has no
  derivation path to be named after, the operation layer refuses one without an
  id, and the wire had no member to carry it. The comment at that site said to
  delete it when the bump landed.

- **vta**: --internal creates an internal key ([#1118](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1118))

`pnm keys create --internal` printed a non-recoverable-key warning, required
  the operator to type "i understand this key cannot be recovered", and then
  created an ordinary seed-derived key — recoverable from the mnemonic, included
  in backups, exportable. The operator was told the opposite of what happened.

  `CreateKeyRequest` carries `internal`, `key_id` and `derivation_path`; the CLI
  set them and `VtaClient::create_key` built its wire body with `internal: None`
  hardcoded, `key_id` never read, and `derivation_path` as `unwrap_or_default()`
  — `""` for absent, which worked only because the operation layer reads `""` as
  absent. The operation layer was always right: `derivation_path` is an `Option`
  there that auto-derives, and `internal` short-circuits to a CSPRNG key.

  It could not have worked even with the flag forwarded. The spine rejected the
  document, because `keys/create/0.1` was `additionalProperties: false` with no
  `internal` member (fixed upstream in dtgwg-trust-tasks-tf#269, which also added
  `internal` to `KeyOrigin` — the value that makes the outcome checkable); and an
  internal key needs an explicit `key_id`, which neither the wire type nor the
  specification had (dtgwg-trust-tasks-tf#275).

  Forwards `internal` and `derivation_path`, makes `CreateKeyBody`'s
  `derivation_path` optional to match the specification and the operation layer,
  and mints a `key_id` for an internal key at the trust-task binding, which has
  no `keyId` member to carry one yet.

  That minting is a deliberate, temporary deviation from a SHOULD in the
  specification, taken because `keyId` needs trust-tasks-rs 0.12.1 and this
  workspace cannot move to 0.12: `affinidi-messaging-sdk` 0.19.12 pins
  `trust-tasks-rs ^0.11` and `vta_sdk::acl_setup` hands it a generated
  `MediatorAcl`, so two nodes in one graph fail to compile. The id is returned on
  the record and `keys/rename/0.1` can change it; the site says to delete the
  branch when the bump lands.

  `an_internal_key_is_actually_internal` asserts `origin == "internal"` — the
  check the CLI already made and that always silently failed.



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

- **deps**: Move VTI to trust-tasks-rs 0.17 ([#1144](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1144))

Every `trust-tasks-*` pin to 0.17, plus the TDK crates that had to publish
  first: `affinidi-tdk` 0.10, `affinidi-messaging-sdk` 0.21,
  `affinidi-messaging-test-mediator` 0.4 (affinidi/affinidi-tdk-rs#744). Two
  `trust-tasks-rs` versions in one graph fail to compile, so the messaging stack
  had to move before this could.

  Breaking for `vta-sdk` consumers, which is why the `!`. 0.17 marks the
  generated payload, response, component structs **and enums**
  `#[non_exhaustive]`, and those types sit in this crate's public API — a
  consumer that builds one with a struct literal, with or without
  `..Default::default()`, must move to the generated builder and to 0.17 in the
  same change.

  Struct literals become builders; matches gain a wildcard. That is what lets the
  registry add an optional member or an enum variant without breaking every
  consumer that spelled out the old list, and the cost is that "is every required
  member set?" moves from compile time to the builder's conversion. Every call
  site here sets its required members explicitly.

  The wildcard arms are decisions, and they went different ways:

  * `step_up`'s `evidence` match **refuses**. It chooses which cryptographic gate
    to verify, so falling through to the did-signed arm would check a gate the
    approver never presented and report the step-up satisfied on evidence this
    VTA did not understand.
  * `services/{enable,update,disable,rollback,get}` **refuse** an unknown service
    kind. Every arm mutates the DID document; picking one would write the wrong
    service. `get` additionally exists to tell "never configured" from
    "configured and disabled", which answering about another transport destroys.
  * `device/register`'s consumer kind, form factor and service kind **refuse**,
    and `wire_kind_to_internal` became fallible to say so. It writes an ACL entry
    and the kind is what policy keys off.
  * `push/wake`'s reply status **logs and continues** — the only one that does.
    Wake is best-effort with a mediator-queue fallback, and an unknown status is
    worth an operator's attention but not a failure. Named separately from `None`
    because the two say different things: "no status we could read" against "a
    status we read but do not know".

  `reason`, `deniedReason` and their siblings became bounded newtypes rather than
  `String`. Parsing them at the producer means an over-long value fails on the
  device that would otherwise sign a document the consumer must reject.

  **The response gate caught a live violation.** `passkey-vms/enroll-challenge`
  put the raw DID into WebAuthn's `userName`/`userDisplayName`, which 0.17 bounds
  at 64 characters — a `did:webvh` is ~85, so the response was unconformant.
  Worth stating that the schema is self-contradictory here: `userName`'s own
  description says "e.g. the DID" while its constraint makes any `did:webvh`
  unrepresentable. The constraint is the defensible half — WebAuthn L2 §5.4.3
  lets an authenticator truncate at 64 bytes, so the raw DID was already
  producing a picker entry cut mid-SCID, unreadable and identical between two
  DIDs on the same host. `userHandle` carries the DID-derived binding and is
  unbounded, so nothing is lost: `userName` now takes the operator's label, or
  the DID with its `did:<method>:<scid>:` prefix dropped, clamped on a char
  boundary.

  Coverage holds at 88/109 with zero response-conformance violations.

- **deps**: Trust-tasks-rs 0.12 and the TDK crates that carry it ([#1121](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1121))

Verified locally against a path-patched affinidi-tdk-rs before those crates
  published (affinidi/affinidi-tdk-rs#743); VTI's graph collapses to a single
  trust-tasks-rs 0.12.1 node and the workspace compiles.

  Bumps trust-tasks-rs 0.11.17 -> 0.12 with the four sibling crates that moved
  with it — capability-client 0.10 -> 0.11, https 0.10 -> 0.12, didcomm 0.10 ->
  0.12, proof 0.10 -> 0.11 — and the TDK crates whose public API carries
  trust-tasks-rs types: affinidi-tdk 0.8.5 -> 0.9, affinidi-messaging-sdk 0.19 ->
  0.20, affinidi-messaging-test-mediator 0.2 -> 0.3. They move together because
  two trust-tasks-rs nodes in one graph do not warn, they fail to compile:
  `expected MediatorAcl, found a different MediatorAcl`.

  One source change. `classify_git_trust_reply` gained a required
  `expected_thread_id` in capability-client 0.11, because acting on an
  uncorrelated reply lets whichever document arrives next decide the fate of a
  write it has nothing to do with. The `replies` registry already keys its waiter
  on `doc.id`, so this is defence in depth — and `correlation_thread` is the
  library's own SPEC §4.9 rule (`threadId` falling back to `id`) rather than this
  call site's guess at it.

  Three marked stopgaps become deletable once this lands, each of which names
  this bump at its site: the freshness stand-in from #1117 in favour of
  `FreshnessPolicy`/`validate_freshness`, the minted `key_id` branch from #1118
  in favour of the wire `keyId`, and `replay::check_and_record` in favour of
  `ReplayGuard`. They are left alone here so this change is a dependency move and
  nothing else.



### Test

- **vta**: Cover the did-templates and policy families ([#1128](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1128))

Coverage 48 -> 58 of 109 (44% -> 53%). Two families, one real defect.



## [0.21.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.20.0...vta-service-v0.21.0) — 2026-08-26


### Added

- **vta**: Framework 0.5.0 freshness bounds at the dispatch spine ([#1117](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1117))

Framework 0.5.0 Consumer Requirements item 13. A consumer MUST reject a
  document whose `issuedAt` is ahead of its own clock beyond its skew tolerance,
  and one whose `expiresAt` is at or before its `issuedAt`.

  Both are `malformedRequest`, never `expired`, and that distinction is the
  substance of the rule: `expired` names a document that was once acceptable and
  no longer is, so it tells the producer to wait when what it must do is reissue.
  Neither of these was acceptable at any instant.

  The rule makes the duplicate-execution record of item 11 implementable. That
  record is bounded only if every accepted document can be placed in a window,
  and both shapes escape every window while still looking acceptable: a future
  `issuedAt` sits in a window that has not opened and re-enters it as the clock
  advances, and an `expiresAt` at or before issuance describes an interval that
  never contained an instant.

  This is a stand-in and says so. `trust-tasks-rs` 0.12.0
  (dtgwg-trust-tasks-tf#274) ships `FreshnessPolicy` and
  `TrustTask::validate_freshness`, which implement these two rules identically —
  same 60s skew — and add the `max_age` window and the `ReplayGuard` item 11
  needs. The 0.12 bump is blocked on an external crate: `affinidi-messaging-sdk`
  0.19.12 pins `trust-tasks-rs ^0.11` and `vta_sdk::acl_setup` hands it a
  generated `MediatorAcl`, so two nodes in one graph fail to compile with
  `expected MediatorAcl, found a different MediatorAcl`. The four sibling
  trust-tasks crates have published 0.12-compatible releases; the messaging SDK
  has not.

  The module doc names the blocker and the replacement call, and the tests are
  written against behaviour rather than this implementation, so they survive the
  swap unchanged and are the check that it was faithful.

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

- **audit**: Make the audit destination a deployment choice, not a protocol one ([#1049](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1049))

`AuditLogEntry` is `{id, timestamp, action, actor, resource, outcome, channel,
  contextId, detail}` — no signature, no hash chain. The log corroborates what
  happened; it cannot prove it, and a compromised VTA can rewrite its own history.
  The canonical `AuditEnvelope` already names the members that would change that
  (`prevHash`, `entryHash`, `schemaVersion`) and records why this maintainer omits
  them: its log is flat and unchained.

  This does not add tamper-evidence, deliberately. It adds the seam, so an
  operator who needs a stronger guarantee implements one — an append-only file, a
  transparency log, a blockchain anchor, a hash chain filling in those three
  members — without the VTA committing to any scheme. Closes #1031.

  ## The shape

- **service**: Retire routes and Trust Tasks on evidence, not on a hand audit ([#1047](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1047))

Two gaps in how this workspace retires things, both surfaced while retiring
  `vta/discovery/capabilities/1.0` (#1043, #1044). Closes #1045.

  ## The superseded-route table had no guard

  `deprecation.rs` maps legacy REST routes to the Trust Task that supersedes them
  so that removal can be gated on observed usage dropping to zero. #1042 deleted
  `GET /capabilities` and left its row behind — a row matching a path that can
  never be hit again reads zero forever, which is exactly the signal the table
  exists to produce, emitted about something already deleted. It was noticed by
  accident and removed by hand in #1044, because nothing tied the table to the
  live router.

  `every_superseded_row_names_a_live_route` now walks the assembled router and
  asserts every row matches a live route. It asserts on `MatchedPath` rather than
  on a status code, because `MatchedPath` is what `mark_superseded` matches on: a
  row spelling a parameter differently — `/acl/{id}` where the router registered
  `/acl/{did}` — attaches no header and counts nothing while the route goes on
  answering, and a status-only probe reads green over that. The failure text says
  which way to fix it. The reverse direction is deliberately not asserted; a live
  route absent from the table is legitimate, and `deprecation.rs` already records
  which routes are excluded and why.

  ## Trust Task URIs had no deprecation path at all

  A task could be retired only by deleting it, and the only evidence available was
  a source audit — grep the repos we can see and reason about the rest. That was
  defensible for one task with zero consumers anywhere and does not generalise;
  the next retirement may be one somebody is calling.

  `SUPERSEDED_TASKS` gives them the route mechanism:
  `deprecated_trust_task_requests_total` labelled by URI, the successor named in
  the response so a client can act rather than guess, and removal on an observed
  zero. Seeded with the eleven dispatched URIs already carrying `#[deprecated]` in
  `vta_sdk::trust_tasks` — attributes that told a Rust caller to migrate, told a
  wire caller nothing, and left no instrument saying whether anyone was still
  sending them.

  Checked against the framework first. The *registry* has the concept
  (`status: retired` + `supersededBy`, how twelve `messaging/*` tasks were retired
  upstream), but `trust-tasks-rs` 0.11 exposes none of it: `schema_index` is
  URI → payload schema and nothing else, `Payload` carries no lifecycle constant,
  and `trust-task-discovery/0.1`'s expanded `supportedTypes` entry is closed over
  `{type, requiredExt}`. So this is invention rather than adoption; the vocabulary
  matches the registry's so that adopting a published signal later is a rename.

  The notice rides the response document's **top level**, not `payload.ext`. The
  framework envelope keeps unrecognized top-level members in `TrustTask::extra`
  and SPEC §7.1/§7.2 tells consumers to preserve rather than reject them, so a
  member there cannot break a client that has never heard of it. `payload` can
  make no such promise: every published payload schema is
  `additionalProperties: false`, the generated `Response` types are
  `deny_unknown_fields`, and the conformance sweep validates against both. This is
  the Trust-Task analogue of putting the REST signal in a header — beside the
  answer rather than inside it. A document carrying a `proof` is left untouched.

  ## Both tables are now pinned to what they describe

  `superseded_tasks_are_dispatched` refuses a row nothing routes (that reads zero
  forever, same defect as the dangling route row), `superseded_task_successors_are
  _served` refuses a successor this VTA does not serve (a notice that sends a
  migrating client onto an unsupported type), and
  `every_dual_accepted_spec_marks_its_0_1_form_superseded` pins
  `wire_v0_2::WIRE_SPECS_V0_2` against `SUPERSEDED_TASKS`, so a new dual-accept
  cannot land without an instrument on the form it replaces.

  Not covered, and said so in the source rather than papered over:
  `auth/passkey/login/{start,finish}/0.1` are deprecated but reach neither
  instrument. They are REST-routed on paths the route table excludes on purpose,
  and one path serves both versions with the delta inside the body, so separating
  them needs a counter in those two handlers.

  Two things the tests found rather than confirmed. The signal is attached in
  `dispatch_trust_task_inner` wrapping every exit out of the checks, not after
  them — the spine has a dozen early returns, and a URI going quiet because its
  callers are all being rejected before the hook would read as "nobody sends this
  any more"; the first version had exactly that hole and the rejection test caught
  it. And that split is `Box::pin`ed: the callee's state machine inlines every
  handler's future through `dispatch_typed`, and awaiting it by value overflowed
  the test-thread stack in `tests/mock_vta.rs` under `cargo test --workspace`,
  where feature unification builds more of vta-service than `-p vta-service` does.



### Fixed

- **vta**: Three of the four responses the conformance layer found ([#1114](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1114))

Closes three of the four violations #1113 reported. The fourth is the vault
  pair, blocked on trust-tasks-rs 0.11.16 (dtgwg-trust-tasks-tf#268).

  `vta/webvh/dids/get/1.0` carried its record under `#[serde(flatten)]` since
  #849, to make the folded task a strict superset of the two shapes it replaced.
  That superset was readable by no conforming client: the response is
  `additionalProperties: false`, so a flattened record fails on all eleven
  members and the `ext` slot is unreachable. Its sibling settles which side
  moves — `dids/list` carries the same component nested under `dids` and has
  always conformed, so flattening made `get` the outlier in its own family.

  Both SDK client methods decoded the flat shape straight into
  `WebvhDidRecord`, so the workspace compiled clean while the wire broke. They
  now project the envelope. `webvh_get_did_round_trips_after_the_get_log_fold`
  predicted exactly this in its doc comment and caught it.

  `provision/integration/0.2` sent `null` for `adminTemplateName` and
  `webvhServerId`, the only two of five `Option<String>` members without
  `skip_serializing_if`.

- **vtc**: Follow the spec on every auth response, and close the conformance gate ([#1112](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1112))

* test(vtc)!: make response conformance fail the build

  Until now the layer reported and a green suite was not evidence of
  conformance — #1107's own memory note said to grep the run rather than trust
  the exit code, which is a signal nobody has to obey.

  A violation outside the allowlist now returns 500 with the schema error, so the
  test that provoked it fails on its own status assertion and prints the reason.
  Chosen over panicking in middleware, which surfaces at the call site as a
  transport error and says nothing about which task or why.

  The allowlist is eight `auth/*` tasks with ALLOWED_COUNT asserted beside them —
  the same discipline as KNOWN_DRIFT_COUNT, because the cheapest way to make a
  failing check pass is to add a line to a list nobody watches. An allowlisted
  violation is still reported, pinned by a test: a list that suppressed the
  evidence would mean rediscovering each entry before it could be closed.

  Two existing guards caught mistakes of mine on the first run. The allowlist
  named login/{start,finish}/0.1 where the service binds 0.2 — built from the
  violation output rather than the route mounts — and the manifest guard flagged a
  fake `trusttasks.org/spec/` URI in a new unit test, correctly, since binding
  such a URI asserts the registry serves it.

  Also retargets relationships/{list,graph} to the 0.2s from
  trustoverip/dtgwg-trust-tasks-tf#266, and fixes a seeder that wrote
  `seed-{uuid}` into `vrcDigestMultibase` — unique per row, and so a suite
  structurally blind to digest format.

  The VTC family is now clean; every remaining violation is `auth/*`.

- **service**: Make AppStateParts non-exhaustive so adding a field stops being a break ([#1057](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1057))

`AppState` was marked `#[non_exhaustive]` in #1024 for a defect this struct
  has too, and the two are constructed side by side. `AppStateParts` is all
  public fields with no private field and no constructor guard, so any crate
  could write an `AppStateParts { .. }` literal — including the
  functional-update form — which made *adding a field* a source break under
  `constructible_struct_adds_field`.

  Not hypothetical, and recent: #1049 added `audit_sink`, and #1051 nearly added
  `app_state_locks` before the break was spotted and routed around by taking the
  value off the built `AppState` instead. That workaround was the right call for
  a feature PR, but it treated the symptom.

  Construction inside this crate is unaffected. Outside it, `Default` plus field
  assignment replaces the literal:

      let mut parts = AppStateParts::default();
      parts.audit_sink = Some(sink);

  `tests/audit_sink.rs` now does exactly that. It is worth noting *why* that file
  had to change: an integration test is a separate crate, so it was the first
  thing the attribute broke — which makes it a fair proxy for what a consumer
  has to do, and a standing check that the supported shape keeps working.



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



## [0.20.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.19.0...vta-service-v0.20.0) — 2026-08-22


### Added

- **discovery**: Serve canonical capability negotiation, drop the parallel REST route ([#1042](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1042))

* feat(discovery)!: serve canonical capability negotiation, drop the parallel REST route

  Clients had no way to ask a VTA which Trust Tasks it serves. Calling one it does
  not is a 30-second DIDComm timeout with no explanation — the failure mode
  `didhosting-083-retired-task-uris` describes.

  The answer already existed and we were not serving it. `trust-task-discovery/0.1`
  is a published family in the dtgwg-trust-tasks-tf registry, carried by the
  `trust-tasks-rs` we already depend on: a client sends slug-glob patterns (`*`,
  `acl/*`, or an exact slug) and gets back the Type URIs the responder serves plus
  the framework version it targets. Nothing needed inventing, and — unusually for a
  new family — nothing needed specifying upstream first.

  The VTA answers **from its own dispatch table**. `dispatched_uris()` was already
  generated by `dispatch_table!` from the same declarations that build the match
  arms; it is now available at runtime rather than only under `cfg(test)`. A
  hand-maintained list would be a second source of truth, and an overstated
  discovery response is worse than none: a client believes a task is available and
  finds out on a live call.

  **What this does not do.** It answers "do we both know this task, at this
  version". It does not answer "do we agree how its payload is spelled" — two peers
  can both serve `contexts/create/1.0` and still disagree about `basePath` vs
  `base_path`, which is what #1033 was. Said plainly on the SDK method, because the
  obvious misreading is that discovery makes wire skew detectable.

  ## GET /capabilities is gone

  Nothing consumed it: `VtaClient::capabilities` goes over `rpc_tt` like every
  other task, and no doc or downstream reads the route. A REST route running
  parallel to a Trust Task is precisely the shape #1020 removed everywhere else —
  the Trust-Task surface is already reachable over REST at
  `POST <base>/trust-tasks`.

  Removing it also dissolved the reason #1034 deferred folding
  `CapabilitiesResponse`: the hesitation was re-casing a public discovery endpoint
  whose readers nobody can enumerate. With the endpoint gone the only consumers
  left decode this very struct, so the fold is free and taken here.

  ## Both remaining inert aliases folded

  `UpdateRetentionBody` too, so `audit/update-retention` stops taking a snake_case
  request and returning a camelCase response — an asymmetry nobody chose, in one
  file, one screen apart. This is a request body, so the risk runs the other way: a
  client on this version sends `retentionDays` and an agent predating the change
  rejects it. That is the same trade #1000 made for every request body it folded;
  it is taken deliberately rather than inherited.

  `INERT_BY_DECISION` in the census is now **empty**, which is the intended end
  state rather than a coincidence.

  ## Notes for review

  - The `openapi_spec_describes_registered_routes` assertion was pinned on
    `/capabilities` as "the first route migrated to OpenAPI-aware registration".
    Re-pinned on `/auth/challenge` rather than deleted: what it actually asserts is
    that `routes!()` registration still lands operations in the served document,
    and that property did not leave with the route.
  - The two `capabilities_*` integration tests now drive the Trust-Task surface.
    The properties they assert — authenticated, reports features — are unchanged;
    only the door is.
  - A wrong assumption caught by its own test: ACL folded to the **top-level**
    canonical family, so the slug is `acl/grant/0.1`, not `vta/acl/grant/0.1`. The
    first draft of both the handler test and the conformance witness used the
    VTA-namespaced form. It fails silently — a wrong pattern returns an empty list,
    not an error — so the corrected test asserts the negative case too.



### Changed

- **discovery**: Retire vta/discovery/capabilities — every member had a better home ([#1044](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1044))

* refactor(discovery)!: retire vta/discovery/capabilities — every member had a better home

  #1042 reduced this task to `version` + `webvhServers` + `didCreationModes` and
  left a question: does what remains still earn a task? Audited each member. No.

  - **`version`** — `GET /health/details` already reports it, at the same auth
    level and from the same `env!("CARGO_PKG_VERSION")`. A duplicate, though a
    benign one: both read the same constant, so they cannot disagree.

  - **`webvhServers`** — a *lossy* duplicate of `webvh/servers/list/1.0`.
    `WebvhServerInfo {id, label}` against `WebvhServerRecord {id, did, label,
    createdAt, updatedAt}`, from the same `webvh_store::list_servers` call. The
    obvious objection is auth — a cheap summary for callers who cannot see the
    full list — and it does not hold: `list_webvh_servers` is commented "Any
    authenticated user can list servers", the same gate. No production code read
    it from here; `vtc-service`'s setup wizard already called the dedicated task.

  - **`didCreationModes`** — dead, and misleading. No consumer in this repo or
    OpenVTC. Derived entirely from `cfg!(feature = "webvh")`, which is the same
    species as the `features` booleans #1042 removed. Its vocabulary —
    `vta-built` / `template` / `final` / `user-specified-keys` — appears nowhere
    else in the codebase; it dates to #22 in April and predates `WebvhPathMode`,
    which is the axis DID creation actually turns on. The fixtures "covering" it
    asserted `["webvh"]`, a fourth vocabulary again, so its test coverage was
    fiction of the same kind #1033 was about.

  So the task is gone, along with the `discovery/1.0/*` DIDComm protocol beside
  it — which was routed unauthenticated, worth noting on the way out.
  `trust-task-discovery/0.1` ([#1042](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1042)) answers the one question this surface should
  have been answering.

  This also discharges the `UNSPECCED_DISPATCHED_URIS` entry by deletion rather
  than by a spec, which is the cheaper way to shrink that list when the answer is
  "this should not exist".

  ## Consumers

  `vta-mcp`'s `vta_capabilities` was the only one, and it becomes
  `vta_supported_tasks`. Not a rename: the old tool promised four answers, three
  better held elsewhere and one describing nothing. What an agent needs before
  calling an operation is whether the VTA serves it, and the tool description now
  says so — including that calling an unserved task fails as a transport timeout
  rather than a clear error, which is the reason to ask first.

  ## On retiring rather than deprecating

  `deprecation.rs` sets this repo's practice for removing a REST route: mark it,
  count usage, delete on an observed zero rather than a guessed date. There is no
  equivalent for Trust Task URIs, so that path was not available. The
  justification here is the audit — zero consumers across both repos, plus a
  vocabulary that corresponds to nothing — rather than a metric. Worth saying
  plainly, because it is a weaker instrument than the one the REST routes get.

  While there: the `GET /capabilities` row in that same table was left dangling by
  #1042, matching a route that no longer exists. Nothing catches that — no test
  ties the table to the live router — so it is removed by hand.

- **sdk**: One wire, one type — decode the agent's own bodies ([#1037](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1037))

#1033 fixed eleven Trust-Task call sites where the client's decode type had
  drifted from the agent's body, breaking every `pnm contexts` command, four `pnm
  keys` commands, seed rotate/list and the MCP surface. It fixed them with `serde`
  aliases, which restores compatibility without removing the hazard: the wire still
  had two structs, and either could move alone again.

  The audit behind it found the correlation was total. Of 61 call sites, the 50
  decoding a shared `protocols::**` type were all fine and all 11 with a private
  type in `client/types.rs` were broken. Not a coincidence to test around — the
  defect itself.

  Each of the eight duplicates is now a `pub use` of the body the agent
  serializes. The client-facing names are kept, so `get_context` still returns
  something called `ContextResponse`; what changed is that the name now refers to
  `CreateContextResultBody` rather than a copy of it. Two ends cannot disagree when
  there is one end.

  Two things fell out that a field-by-field mirror had been hiding:

  - **`vta contexts create --parent x` rendered no parent.** `bootstrap_cli.rs`
    carried an adapter whose comment said the two types were "identical on the
    wire". They were not: the client struct had no `parent`, so the adapter dropped
    it silently on every offline context render. Deleting the adapter fixes it, and
    the compiler found it — `missing field `parent`` was the first error after the
    re-export landed.

  - **`{:?}` on a key-secret response printed the raw private key.** The client's
    `GetKeySecretResponse` derived `Debug`; the agent's `GetKeySecretResultBody`
    hand-writes it to redact `private_key_multibase`, precisely so a caller cannot
    tracing-log it by accident. Sharing the type inherits the redaction.

  The ACL pair deliberately stays two types. `AclEntryResponse` renames `subject`
  to `did` and `scopes` to `allowed_contexts` and converts RFC 3339 to the epoch
  seconds the CLI speaks — it is an adapter with real logic, not a mirror, and it
  cannot be re-exported. It keeps its seam cases, which matters more now: an
  adapter that computes can be wrong in ways a copy cannot.

  Request builders also stay local. `CreateKeyRequest` and friends exist for
  ergonomics and *produce* the wire shape rather than describing it, so they cannot
  drift the same way.

  ## The tests shrink, on purpose

  Nine cases in `trust_task_decode.rs` are deleted. They serialized the agent's
  body and decoded it into the client's type; with one type on both sides that now
  asserts `serde` round-trips a type through itself — true of every type
  everywhere, and no longer a fact about this codebase. Keeping them as
  reassurance would be keeping exactly the kind of vacuous assertion that let
  `acl/update` ship broken through three PRs.

  What remains is the part that is still real: the ACL adapter, and the legacy
  snake_case direction. That second one is arguably stronger than before — it now
  exercises the intake aliases on the **agent's** types, which is where every
  consumer's backward compatibility comes from, not just this client's.

  `COVERED_BY_SEAM_TEST` in the census drops from nine names to one. That is the
  shape the census was built for: the list shrinks as duplicates are removed rather
  than growing as they are papered over. The census itself is unchanged and was
  re-verified against an injected duplicate after the collapse — it still refuses a
  new client-private decode type.



## [0.19.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.18.0...vta-service-v0.19.0) — 2026-08-21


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

- **service**: Make AppState non-exhaustive so adding a field stops being a break ([#1024](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1024))

`AppState` is 46 public fields, no private field, no constructor guard. Any
  crate could write an `AppState { .. }` literal, which made *adding a field* a
  source-breaking change under `constructible_struct_adds_field`. Twenty-nine
  commits have added at least one field; c93c7b57 added five.

  That break has never once been reported. `cargo semver-checks` cannot build
  this crate's baseline — the published ranges resolve two `trust-tasks-rs`
  versions into one graph — and a crate whose baseline fails to build is
  silently not compared rather than reported as unchecked.

  The version numbers came out right anyway, and it is worth recording why,
  because the reason is two coincidences rather than a working process:

    - at 0.x a break needs a MINOR bump, and conventional commits already force
      one for `feat:`;
    - every field addition since release-plz adoption happened to be a `feat:`.

  Neither holds in general. `refactor:`, `fix:`, `perf:` and `chore:` all yield
  a patch and can add fields just as easily — c93c7b57 is a `refactor:` and
  added five, which is the largest single addition in the file's history.
  Moving state between structs is what a refactor does, so the commit type most
  likely to add public fields is one of the types that yields a patch. And the
  alignment fails completely at 1.0, where a break needs a MAJOR and `feat:`
  gives only a MINOR: the cover expires exactly when the consequences become
  external.

  `#[non_exhaustive]` closes the class permanently instead of relying on any of
  that continuing to hold.

  Nothing outside the crate is affected. Both construction sites are in-crate
  (`build_app_state` and `test_support`), `MockVta` is the supported entry
  point for consumers, and `tests/app_state_single_construction.rs` already
  goes through `build_app_state` rather than a literal — that test is from the
  P1.1 work in c93c7b57, so a single canonical constructor was already the
  crate's intent. This makes it enforceable from outside rather than
  conventional.

  Marked `!` because it is one: outside this crate, `AppState { .. }` and
  exhaustive destructuring stop compiling. That is the point — it is the last
  such break this struct can have.

  cargo test --workspace: 145 suites, 0 failed. cargo check --all-features
  clean, zero warnings.



## [0.18.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.17.1...vta-service-v0.18.0) — 2026-08-20


### Added

- **service**: Retire an orphaned webvh slot, on evidence rather than assertion ([#1022](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1022))

`vta/webvh/servers/reconcile` names two divergences and repairs
  neither, deliberately — they want opposite remedies. This implements the
  remedy for one: the orphan, a slot a hosting server serves for this VTA
  that the VTA has no record of.

  Nothing could repair that state, and the reason is structural. Every
  delete addresses a DID through its local record, which is what says
  which server to talk to and which keys to sign with; an orphan is
  defined by that record's absence, so the lookup fails before a request
  leaves the VTA. Nor can the caller go around it — the VTA holds the host
  credentials. A slot both parties can see, and neither can remove.

- **service**: The vta/services task family, and the twenty routes it supersedes ([#1017](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1017))

* feat(service): the vta/services task family, one verb per task

  Eight handlers covering what twenty `/services/*` REST routes did. The
  operations are untouched — `operations::protocol::*` already implements each
  transport — so this is the parameterised door onto them, not new logic.

  `service` names the transport and `config` carries its settings, so the fan-out
  happens here rather than on the wire. That is what keeps a fifth transport to a
  config variant instead of four new specs.

  **The drain guard is the part that matters.** Tearing down a mediator discards
  whatever is in flight through it, so `disable`/`update`/`rollback` on didcomm
  pass a `DisableTransport` that decides whether the 1-hour floor applies. The
  REST route hardcodes `Rest` and the DIDComm handler hardcodes `Didcomm`,
  because each IS that path; a trust task is not, so it reads the arrival
  transport from the dispatch spine.

  The spine records confidentiality, not binding: DIDComm and TSP are both
  `EndToEnd` and it cannot tell them apart. `EndToEnd` therefore maps to
  `Didcomm`, which OVER-applies the floor to a TSP-carried disable that does not
  strictly need it. Deliberate: under-applying tears down the mediator a request
  arrived through and discards the reply to the very task asking for it, while
  over-applying only delays a teardown the operator can repeat. The ambiguous
  case takes the cheaper mistake.

  Three shapes the generated types forced, each documented where it lands:

  - `ServiceMutationResult` and `RollbackKind` are duplicated per family —
    identical shapes, distinct types. Mutation results round-trip through the wire
    form rather than being hand-copied three times; rollback kinds go through a
    macro that names the variants, so a divergence is a compile error.
  - Rollback may write nothing. Its `noOp` arm has no `logEntryVersionId`, which
    is why it has its own result type, and the witness uses exactly that arm.
  - `handshake_timeout_secs` is `NonZeroU64` — the schema's `minimum: 1` — so the
    default is constructed, not unwrapped.

  **Operation futures are boxed, and that is load-bearing.** These handlers fan
  out to four sizeable futures, awaited inside a dispatch match that already
  carries every other task's state machine. Inlining them grew the frame past the
  default 8 MiB stack and aborted an unrelated mock_vta test with a stack
  overflow — which reads as infinite recursion and is not.

- **vta**: Dedup keyed Trust Tasks on an idempotency key ([#1011](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1011))

A client that retries a timed-out request is doing the right thing. The
  dangerous case is the one where the VTA processed it and only the reply
  was lost, because the retry then produces a second durable effect —
  `webvh/dids/create` being the sharp example, where auto-assigned paths
  mean the retry mints a *different* DID and the first stays published
  with nobody holding a reference to it.

  The existing `trust_tasks::replay` layer cannot catch that. It keys on
  `(actor, envelope-id)` and every SDK path mints a fresh `urn:uuid:` per
  attempt, so a genuine retry sails past it. Its own module docs name this
  work as the deliberate follow-up.

  ## Built on the store that was already here

- **service**: Signal every superseded REST route, from one layer ([#1007](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1007))


### Documentation

- **service**: Record why a witness is typed or raw, and when that flips ([#1021](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1021))

The conformance sweep's witnesses are typed for some families and raw JSON
  for others, and nothing in the module said why. The reasoning lived only in
  #1015's PR body, where it does not reach anyone reading the table.

  The rule: typed when the spec preceded the type, raw JSON when it did not,
  and the second case is a debt.

  Typed is the stronger form — it proves our types conform rather than that
  someone can hand-write an acceptable body — but only when the type did not
  derive its shape from the same misreading that produced the witness. When
  the contexts/webvh schemas arrived, create_did_webvh was sending context_id
  against a schema naming contextId, and update_context was dropping
  contextPolicy entirely. Witnesses built from those types would have encoded
  both defects and passed green.

  Same principle scripts/check-bindings-conformance.mjs applies a layer down
  by re-implementing the binding rules instead of importing them.

  This also makes the retro-fit legible as a real step rather than tidying:
  converting the 22 to typed bodies is only sound now that #1015 corrected
  the types, and would have laundered the bugs before that.

  Docs only; no behaviour change.



### Fixed

- **sdk,service**: Serve and use the Trust-Task path the binding asks for ([#1020](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1020))

`trust-tasks-https` POSTs to `<serviceEndpoint>/trust-tasks`, where
  `serviceEndpoint` is what a VTA advertises on its service entry. Every
  deployment example advertises an ORIGIN — `https://trust.example.com`,
  `http://localhost:3000` — so a client built from the published binding asked
  for `/trust-tasks` and got a 404. Ours worked only because `vta-sdk` hardcoded
  `/api/trust-tasks` and this service happened to serve the same prefix.

  Two implementations agreeing by convention is not a contract; it hides the
  absence of one from the only people who would notice — which is why this
  survived until someone read the binding rather than the code.

  The underlying defect was never the path. Nothing defined what the advertised
  endpoint DENOTES, so the two clients composed it differently and both could not
  be right: the SDK appended `/api/trust-tasks`, the binding appended
  `/trust-tasks`. Settled, per Glenn: **serviceEndpoint is the Trust-Task base**,
  and the binding's suffix is the contract.

  - **The service serves both.** `/trust-tasks` alongside `/api/trust-tasks`, one
    dispatcher. This is what makes the change safe: for an origin-advertising VTA
    the Trust-Task base IS the origin, so every existing advertisement becomes
    conformant with no operator touching anything.
  - **The SDK moved to `<base>/trust-tasks`.** That is the half that makes the
    contract real rather than aspirational, and it is safe against any VTA that
    has taken the change above.
  - **`/api/trust-tasks` is marked superseded**, so the metric that governs every
    other retired route decides when it goes. Its successor is a PATH, not a task
    URI — the one row in that table where the successor is not a
    `trusttasks.org` URI, because what replaced it is a spelling rather than an
    operation.

  Moving the SDK surfaced a second hand-built call site: `backup_descriptors.rs`
  formatted `{base}/api/trust-tasks` itself instead of going through `rpc_tt`,
  which is exactly why it kept the legacy prefix after the shared path moved.

  Tests pin that both spellings reach the same dispatcher AND fail identically
  when unauthenticated — a divergence there would mean a conformant client and
  ours behave differently, which is the thing being fixed. 26 mocks across
  client_rest and auth_light_rest move with the client.

  Still to do, and deliberately not here: specifying what the Trust-Task service
  entry means, so this is a contract rather than a second convention. That is a
  spec-registry change.

- **tee**: Bootstrap 410 and vsock enotconn ([#1003](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1003))

* fix(tee): retry transient ENOTCONN on first vsock config-overlay read

  tokio-vsock can report a stream connected just before Nitro finishes the
  nonblocking handshake, so the very first read on a fresh vsock:5800
  connection to the parent config server can return ENOTCONN even though
  the parent is listening and ready. Retry only that specific transient
  error kind with a short delay; any other I/O error still fails closed
  immediately, and the existing overall READ_TIMEOUT deadline still
  bounds the whole fetch.

  Adds positive (retries ENOTCONN then succeeds) and negative (does not
  retry PermissionDenied) unit tests against the inner read loop.

- **sdk/service**: Take trust-tasks-rs 0.11, and fix the four defects it exposes ([#1015](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1015))

* build(deps): move to trust-tasks-rs 0.11 and affinidi-messaging-sdk 0.19.9

  trust-tasks-rs 0.11 carries the vta/services/* families this branch implements.
  The move needed affinidi-messaging-sdk to go first — acl_setup hands a
  MediatorAcl to TrustTasks::account_update, so two semver-incompatible copies of
  trust-tasks-rs made that a type error rather than a link. That landed as
  affinidi-tdk-rs#717 and published as 0.19.9.

  vta-sdk builds clean on this. The workspace does NOT yet: vtc-service still
  hits a duplicated TrustTask<Value> because the trust-tasks sibling crates
  (trust-tasks-didcomm, -https, -proof, -tsp, -capability-client, -didcomm-v1)
  changed their requirement to 0.11 without moving their own versions, so
  crates.io still serves tarballs built against 0.9. dtgwg-trust-tasks-tf's
  release/siblings-on-0.11 fixes that; this branch waits on it.

- **wire**: Emit canonical lowerCamelCase on Trust Task payloads, accept snake_case ([#1000](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1000))

* fix(wire)!: emit canonical lowerCamelCase on Trust Task payloads, accept snake_case

  SPEC §4.10 makes lowerCamelCase the wire contract for Trust Task payload
  members. 53 wire structs emitted snake_case, so every consumer generated from
  the published schemas disagreed with what this agent actually sends — and the
  disagreement was invisible until someone wrote a client against the spec.

  The fold is Postel's. `rename_all = "camelCase"` changes what is emitted;
  a per-field `alias` keeps the previous spelling accepted on intake, so a
  producer written against the old wire keeps working while it migrates. 126
  fields carry an alias.

  **Scope is deliberately narrow, and three exclusions are not oversights:**

  - **Config (`setup/from_toml.rs`)** is TOML, where snake_case is idiomatic and
    is not a wire at all.
  - **Persisted stores and the backup file format** (`backup_management/types.rs`,
    `drain_store.rs`) are read back from disk. Re-casing those would fail to read
    data already written — a worse bug than the one being fixed. Note that
    `WebvhDidRecord` *is* both wire and persisted: it is folded, and reads of
    existing snake_case records keep working precisely because of the aliases.
  - **`protocols/credential_exchange.rs`** carries OID4VCI and OID4VP structures
    (`vp_token`, `credential_offer`, `dcql_query`). §4.10 requires externally
    owned names to be carried verbatim, never re-cased. The conformance harness
    caught this when a first pass re-cased `vp_token`, which is exactly what that
    test is for.

  REST request/response bodies (`routes/`, `client/types.rs`, `protocol/`) are a
  further 54 structs with the same problem. They are left for a separate change:
  unlike task payloads, no published schema pins their casing, and changing what
  they emit breaks readers that have no alias to fall back on.

  Thirteen integration assertions read the old spelling and now read the new one.
  Full suite green: 823 lib, 119 api_integration, 90 conformance, plus the rest.

  * style: wrap the serde attributes the casing fold widened

  Adding a per-field `alias` pushed several `#[serde(...)]` attributes past the
  line width, so rustfmt wants them broken across lines. No semantic change —
  `cargo fmt --all` output, nothing hand-edited.



## [0.17.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.17.0...vta-service-v0.17.1) — 2026-08-18


## [0.17.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.16.1...vta-service-v0.17.0) — 2026-08-17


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

- **vta-service**: Present ISO mdoc credentials over OID4VP ([#993](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/993))

* feat(vta-service)!: present ISO mdoc credentials over OID4VP

  Completes mdoc support. A VTA could receive, verify and store an mdoc; it could
  not present one. This is the last piece, and it needed three things the other
  formats do not.

  An OID4VP session on the query wire. An mdoc's holder binding is a DeviceAuth
  signature over an ISO 18013-7 SessionTranscript, whose handover is
  [clientId, responseUri, nonce, mdocGeneratedNonce]. Two of those exist only in
  an OID4VP exchange, so a verifier that wants an mdoc supplies them; QueryBody
  gains an optional oid4vp_session carrying OID4VP's own field names, so a
  verifier can copy them out of its authorization request unrenamed.

  Absent, an mdoc is not offered at all rather than offered unbound. A DeviceAuth
  over invented handover values verifies nowhere and, worse, looks bound. The gate
  lives in match_held so matchable and presentable stay the same set: a
  matched-but-unpresentable credential bails the entire vp_token, not just itself,
  taking every other credential the verifier legitimately asked for with it. A
  mutation removing the gate fails the test that pins this.

  Holder identity that is key-shaped. ConsentGrant.holder_did becomes
  HolderIdentity::{Subject, DeviceKey}: every other format names a subject DID,
  while an mdoc names a device key discovered at receive. Both resolve to a
  did:key because ConsentRecord::verify_proof binds the proof's
  verificationMethod to the data subject — the variant records provenance that
  would otherwise be silently lost, not a different kind of value.

  A P-256 consent receipt. The device key signs its own receipt under
  ecdsa-jcs-2019 (affinidi-data-integrity 0.7.10), where every other format uses
  eddsa-jcs-2022. Signing the receipt with some other key would break the
  verificationMethod binding above; that is why the cryptosuite was added upstream
  rather than worked around here.

  Presentation itself is not a present_single arm: an mdoc vp_token entry is
  base64url CBOR of a DeviceResponse, not a W3C VP object, so present_mdoc sits
  beside it. Selective disclosure is by omission — only the [namespace, element]
  paths the query asked for are included.



### Chore

- **deps**: Track trust-tasks 0.9 across the workspace ([#996](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/996))

Moves all five `trust-tasks-*` requirements and `trust-tasks-capability-client`
  (0.5 -> 0.8) together, as the family requires: `trust-tasks-rs`'s core types
  cross the public API of `-https` / `-didcomm` / `-proof`, so a graph mixing
  majors does not type-check. Takes the `affinidi-messaging-*` releases built on
  0.9 (sdk 0.19.8, mediator 0.18.18, didcomm-service 0.3.26, test-mediator 0.2.51)
  in the same move, so the lockfile carries exactly one copy of everything.

  There are no `consume_inbound` call sites in this workspace, so 0.9.0's new
  `PayloadPolicy` argument costs nothing here, and nothing matches on
  `StandardCode`, so 0.7.0's `#[non_exhaustive]` costs nothing either. The
  `validate` feature stays enabled and unused, as before.

  What did change is the wire version of the error documents this stack emits.

  `trust-task-error` moved 0.3 -> 0.4 -> 0.5 upstream, each step for the same
  reason the 0.3 step happened: a new standard code that the older payload
  schema's `code` enum does not list and whose extended-code pattern does not
  match, so a document carrying it would not validate as the older version. 0.4
  carries `idConflict`, 0.5 carries `cancelled` (SPEC §8.3).

  Both services hand-write that version on their one unrouted path — where there
  is no request document to reject from, and so no framework call to ask —
  and both were left naming 0.3 while `reject_with` stamped 0.5 on every routed
  rejection. One service emitting two versions is a trap for exactly the consumer
  that pins one of them. `unrouted_and_routed_errors_agree_on_the_type_uri` exists
  in both services to catch precisely this, and it did: the bump failed those two
  tests rather than shipping two dialects. Constants updated, rationale extended.

  Two in-`src` VTC test fixtures that also named 0.3 now take the version from
  `framework_error_type_uri()` instead of repeating it, so they follow the emitter
  on the next bump rather than stranding a version behind. That also keeps
  `trust_task_manifest`'s unpublished-URI census at one URI for the family; the
  census is deliberately exact so the debt can shrink but never grow unnoticed,
  and raising the expected count would have been the wrong fix.

  Backward acceptance of an *older* error document keeps its coverage:
  `vtc-service/tests/registry_didcomm.rs` pins 0.1 on purpose, and is left alone.

  Per SPEC §5.2 forward-minor compatibility, a consumer still pinned to
  `trust-task-error/0.3` SHOULD accept 0.5. Marked `!` because this changes the
  version on the wire, not because any Rust signature moved.



## [0.16.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.16.0...vta-service-v0.16.1) — 2026-08-16


## [0.16.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.15.4...vta-service-v0.16.0) — 2026-08-16


### Added

- **vta-vault**: Bind an mdoc to the VTA key that can present it ([#990](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/990))

An mdoc's holder binding is a key, not a DID: the MSO carries a deviceKey, and
  only its private half can sign DeviceAuth. Nothing in the stored envelope said
  which VTA key that was, so a received mdoc could be stored and then turn out to
  be unpresentable — with the failure surfacing much later, at presentation, and
  nothing pointing at the cause.

  Receive now resolves that binding and refuses the credential if this VTA does
  not hold the key. Storing a credential you can never present is a trap, and the
  right moment to find out is the moment it arrives.

  mdoc_device_key_sec1 extracts the MSO deviceKey as a compressed SEC1 point —
  the same encoding the VTA stores its own P-256 public keys in — so the caller
  can compare without re-deriving either side. Extraction lives in vta-vault
  because it reads mdoc internals; the matching lives in vta-service because that
  is the layer that can see the keyspace. vta-vault does not depend on vta-keys,
  and this keeps it that way.

  find_key_by_public_multibase is a linear scan: the keyspace is indexed by key
  id, not by public key, and a reverse index for one receive-path caller is not
  worth the write amplification on every mint. It takes no AuthClaims because it
  answers a factual question, not an authorization one — the caller gates on the
  returned record's context_id, because binding a credential to a key in a
  context the caller cannot act in would be a cross-tenant escape.

- **vta-service**: Accept ISO mdoc over the credential-receive Trust Task ([#989](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/989))

Everything shipped for mdoc so far — the format identity ([#984](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/984)), receive-side
  verification ([#986](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/986)) and the IACA trust anchors ([#987](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/987)) — was reachable only
  through the library. handle_receive was hardcoded to the Data-Integrity path:
  a JSON credential, an issuer DID resolved through the DID cache, no format
  parameter. An mdoc could not arrive at the VTA at all. This connects it.

  ReceiveBody gains an optional format tag and a credentialBase64 carrier, since
  an mdoc is CBOR and cannot travel as JSON. Absent format still means
  Data-Integrity, which is the shape every existing client sends, so a deployed
  wallet is unaffected — pinned by a test that parses a pre-existing body and
  asserts it still routes to the DI path. Exactly one of credential or
  credentialBase64 must be present; both, or neither, is a malformedRequest.

  The mdoc arm is where the two credential families genuinely diverge. A DI
  credential names its issuer as a DID and the key is resolved through the cache;
  an mdoc names its issuer as an X.509 Document Signer, so the credential is
  decoded first to read its x5chain and the key comes from the configured IACA
  anchors instead. That asymmetry is the whole reason the anchors exist.

  AppState carries the parsed anchors, built once in build_app_state from
  [vault] mdoc_iaca_trust_anchors. A malformed certificate fails the boot rather
  than surfacing as a puzzling rejection on the first mdoc that arrives. Empty is
  legal and means this VTA accepts no mdoc issuers; the resolver fails closed on
  it, so wiring the wire surface does not by itself make any VTA start trusting
  mdocs — an operator still has to configure anchors deliberately.

  No schema change: vault/credentials/receive/0.1 is in UNSPECCED_DISPATCHED_URIS,
  so there is no published payload schema to update and dispatch validation is a
  no-op for it either way.

  Note for a follow-up, not changed here: test_support.rs constructs an AppState
  literal directly, so build_app_state is not in practice the single constructor
  its doc comment claims. Adding a field has to be done in both places.



## [0.15.4](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.15.3...vta-service-v0.15.4) — 2026-08-16


### Added

- **vta-vault**: Verify and store ISO mdoc credentials on receive ([#986](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/986))

#984 gave mdoc a CredentialFormat identity but receive still refused it, because
  affinidi-mdoc had no way to turn a stored body back into an IssuerSigned. 0.2.6
  added that codec, so receive can now do the real work.

  Verifies three things per ISO 18013-5 S9.3.1, rejecting-without-storing on any
  failure: the issuerAuth COSE_Sign1 over the MSO, every item digest against the
  MSO valueDigests (a good signature over an MSO whose digests do not match means
  the items were swapped after signing), and the validityInfo window.

  issuer_pub is the caller-resolved Document Signer key — deliberately the same
  shape as the DI path's issuer key, and for the same reason: deciding *which*
  key to trust is policy that belongs to the wire layer. That seam matters more
  here, because mdoc anchors issuer trust in an X.509 chain (x5chain, COSE label
  33, rooted in an IACA) while this stack is DID-rooted end to end. Taking a
  resolved key keeps that unresolved question out of the storage layer instead of
  quietly settling it.

  ES256 only, checked explicitly before the signature so a mismatched algorithm
  is refused by name rather than failing as an opaque bad signature. ISO 18013-5
  and the EUDI profiles mandate ES256, which the VTA already has via
  KeyType::P256, so no new curve enters the graph.

  subject_did and issuer_did are left None: an mdoc binds to its holder through
  the MSO deviceKey, not a subject DID, and carries no issuer DID. Inventing
  either would put an unverifiable identifier into a secondary index.

  coset and time are declared as direct dependencies rather than used
  transitively through affinidi-mdoc — the receive path names their types, and
  depending on a transitive is how an unrelated version bump breaks a crate.

  DCQL matching and presentation are deliberately NOT in this change. dcql_format
  still returns None for mdoc: admitting it without a present_single arm trips
  formats_admitted_for_dcql_are_all_presentable, and that guard is right — a
  matched-but-unpresentable credential bails the entire vp_token, not just itself.
  Presenting an mdoc needs DeviceResponse::to_cbor_bytes (affinidi-mdoc 0.2.7,
  under review as affinidi/affinidi-tdk-rs#712), so matching and presentation land
  together in a follow-up.

- **vta-vault**: Give ISO mdoc a first-class CredentialFormat identity ([#984](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/984))

An mdoc arriving at the credential vault previously deserialised into the
  `Other(String)` escape hatch, so every downstream `match` treated one of
  the two eIDAS-mandated credential formats as an unknown vendor tag.

  Adds `CredentialFormat::MsoMdoc`, tagged `mso_mdoc` — the OpenID4VP
  `CredentialQuery.format` spelling, explicitly renamed rather than taking
  the enum's kebab-case `mso-mdoc`, so storage and protocol agree on one
  token. A test pins the exact bytes, not just the round-trip.

  Receive refuses an mdoc rather than storing a body it cannot re-read, and
  `dcql_format` returns `None` for it, keeping the existing matchable-implies-
  presentable invariant true. Both carry the reason: affinidi-mdoc 0.2.5 has
  no CBOR codec for `IssuerSigned` (it derives only Debug + Clone, with no
  Serialize/Deserialize and no to/from_cbor_bytes), so the body cannot be
  decoded, verified, or re-encoded for presentation. Wiring receive, DCQL
  matching and presentation is blocked on that codec landing upstream.

  The invariant guard in credential_exchange enumerates formats by hand, so
  MsoMdoc is added there too — otherwise a new variant is silently uncovered.



## [0.15.3](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.15.2...vta-service-v0.15.3) — 2026-08-14


### Added

- **nitro**: Un-bake tenant config, deliver to the enclave over vsock ([#939](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/939))

* feat(nitro): un-bake tenant config, deliver to the enclave over vsock

  The Nitro enclave image no longer bakes tenant config.toml into the EIF, so one image (one PCR0) serves every tenant. The entrypoint fetches a versioned config envelope from the parent over vsock:5800 (bounded connect/read timeouts, 1 MB size cap, version check), fails closed unless VTA_ALLOW_DEFAULT_CONFIG=true, and writes /etc/vta/config.toml before start. Adds jq to the runtime; documents the KMS-policy isolation requirement and the tee-mode enforcement floor.



## [0.15.2](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.15.1...vta-service-v0.15.2) — 2026-08-14


## [0.15.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.15.0...vta-service-v0.15.1) — 2026-08-14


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



### Fixed

- **trust-tasks**: Stop emitting two versions of the framework error document ([#973](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/973))

* fix(trust-tasks): stop emitting two versions of the framework error document

  Both services routed their rejections through `TrustTask::reject_with`, which
  stamps whatever version `trust-tasks-rs` emits — `trust-task-error/0.3` since
  the framework's own 0.3 release. But each service also has one *unrouted* path,
  for a body that never parsed into a Trust Task at all, and with no request
  document to reject from it had to write the Type URI out by hand. Both wrote
  `0.1`.

  So a single service spoke two dialects, distinguished only by whether the
  request happened to parse. That is a trap for exactly the consumer that pins a
  version, and it is not hypothetical: a client enumerating `0.1`/`0.2` read every
  `0.3` rejection as a **success**, because an unrecognised error document falls
  through to the success branch and its payload is returned as the operation's
  result (OpenVTC/vta-browser-plugin#115, affinidi/affinidi-webvh-service#160).
  The version a service emits is wire contract; emitting two is worse than
  emitting the wrong one, because whichever a consumer pins is right half the time.

  `trust-tasks-rs` keeps `trust_task_error_type_uri()` `pub(crate)`, so the value
  cannot be read from the framework. Each service now names it once, in
  `framework_error_type_uri()` beside the unrouted builder, and a test compares
  that against the Type URI a real `reject_with` produces. A framework bump now
  fails a test instead of silently re-splitting the service in two. A second test
  asserts the bytes on the wire carry it, not just the value we compute.

  Test fixtures that stood in for a peer's rejection were built at `0.1` — a
  version no peer on trust-tasks-rs 0.4 sends. They now use what a peer actually
  emits. Those assertions pass either way (the matchers key on the slug, which is
  the right way to match), but a suite that exercises a wire nobody speaks is how
  the client-side version pin survived this long unnoticed.

  Left alone deliberately: `vtc-service::messaging`'s `.unwrap_or(…/0.1)` default,
  which labels an inbound document that carries no `type` at all. It is not an
  emitted document, and every consumer of that label matches on the slug.

- **webvh**: Sign with the update keys in force, not the ones the head restated ([#972](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/972))

A DID whose most recent log entry did not restate `updateKeys` could not be
  updated again. Every attempt died with

      webvh library error: log entry has no update_keys — DID is deactivated or malformed

  about a DID that was neither deactivated nor malformed, and the operator reads
  that as lost keys. Nothing was lost. The keys were never consulted.

  webvh parameters are a delta: an entry that omits `updateKeys` leaves the
  previous entry's in force. `didwebvh-rs` models that as two fields —
  `update_keys` is what the entry *declared* (`None` when it declared nothing) and
  `active_update_keys` is the effective set validation carried forward
  (`parameters/mod.rs`, the `None =>` arm: "If absent, keep current updateKeys").
  Only the second answers "which key signs the next entry". The orchestrator read
  the first, got an empty list, and handed it to `load_active_update_key`, whose
  first line rejects an empty list — so the DID's real update key was never looked
  up in the handle cache, never re-derived from the seed, never tried.

  The head entry that triggers it is one this code writes itself: for a
  metadata-only update with no pre-rotation, `set_update_keys` is `None` (nothing
  forces a key reveal, and rotating on a no-op change would be wrong), so the
  entry lands as `"parameters": {}`. One such update and the DID is permanently
  un-updatable by this VTA. Found on a live hosting-server DID whose v3 was
  exactly that; v1 declared the keys, v2 rotated them, v3 declared nothing.

  `next_key_hashes` needs no equivalent change: the library inherits that one into
  the field itself, so the pre-rotation path was always reading the effective set.
  That is also why the failure looked so selective — a DID whose head happens to
  restate its keys, which every document-changing update does, works fine.

  Regression test drives the real sequence: create, metadata-only update, then
  update again. It asserts the intermediate entry really does omit the parameter,
  so it cannot pass for the wrong reason if the write path ever changes. Reverting
  the one-line read reproduces the production error verbatim.

- **cli**: Make `dids list` show the DID, and plan errors say what failed ([#967](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/967))

Two unrelated fixes to the same delegated-update path, found chasing a
  `webvh/dids/update` that failed after its consent gate passed.

  **`pnm dids list` rendered a wide name beside an unreadable DID.** A
  ratatui `Table` lays out exactly as many columns as it has width
  constraints — a widths list shorter than the row is not padded, it
  truncates. `dids list` builds its header and its rows with a conditional
  Name column but built the widths without one, so every width landed a
  column to the left: Name inherited the DID's flexing `Min`, the DID
  inherited Context's fixed 16 (`did:webvh:Qm0M8Cr`, cut mid-SCID) and
  `Created` fell off the right-hand end. The servers table above it had the
  same shape of bug from the other direction — its widths were written
  against a different column order, and their own comments still said so.

  Header and widths are now returned together from `did_list_columns`, so
  the two cannot drift, and the DID column starts at 46 columns: `shorten_did`
  abbreviates only the SCID and keeps host and path in full, which is what
  makes the value copyable.

  **Every webvh dry-run failure became `internalError`.** The planner runs
  on the consent path and only there, so that flattening applied to exactly
  the report an approver-gated update produces: a DID the VTA does not hold,
  a context the requester cannot act in, and a genuine signing bug all
  arrived as one opaque internal error — while the *ungated* execution of
  the very same task answered `taskFailed: did not found: …`. Turning
  consent on made the diagnosis worse than leaving it off.

  Dry-run failures now route through the existing
  `From<UpdateDidWebvhError> for AppError`, so plan and execute answer with
  the same variant for the same cause, with `webvh update dry-run:` framing
  the message. The Forbidden-collapses-to-NotFound rule that stops a
  dry-run being used to probe for DIDs in unseen contexts is preserved, and
  pinned by a test.



## [0.15.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-service-v0.14.37...vta-service-v0.15.0) — 2026-08-13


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

- **did-webvh**: Let a minted DID advertise TSP at the VTA's mediator ([#959](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/959))

A VTA-minted DID could never advertise TSP, whatever the VTA's own config
  said. `add_mediator_service` publishes the VTA's mediator as a
  `DIDCommMessaging` service and nothing else, so a caller wanting `#tsp`
  had to hand-build the service entry and pass it through
  `additional_services` — which means knowing the mediator DID, the one
  thing `add_mediator_service` exists so a caller does not have to know.
  Nobody did, so every persona-shaped identity is DIDComm-only by
  construction, and the both-ends transport rule can never resolve to TSP
  for one. TSP could be enabled end to end and the intersection would still
  be DIDComm.

  Surfaced by OpenVTC #211, where a join failed at the mediator and the
  applicant persona's document turned out to carry exactly one service
  entry.

  Adds `add_tsp_service` to the create-DID wire, honoured by
  `with_tsp_service` in `did_webvh/document.rs`. The entry points at the
  same mediator the DIDComm entry names — TSP advertises a mediator DID,
  not a transport URL (D8) — using the fragment and type the setup path and
  the runtime `services tsp enable` patcher already emit, so a document
  minted here, minted at setup, or patched later are the same shape.

  Two gates, neither redundant. The caller's flag is opt-in and
  deliberately not implied by `add_mediator_service`: a DID advertising a
  transport its holder cannot decode is unreachable over that transport,
  and only the caller knows whether the client behind the DID reads TSP
  frames. Ours is `[services] tsp` plus a configured mediator: a VTA whose
  own stack does not run TSP must not mint documents claiming it does,
  which is the failure this prevents rather than spreads. A caller-supplied
  `TSPTransport` entry wins over the injected one — matched on the service
  `type`, never the `#id` fragment.

  Additive on the wire in both directions: `skip_serializing_if` on the
  request and `Option` on the body, so an unset field serialises exactly as
  before and a VTA that predates it ignores the key.

- **vta-service**: Add --mediator-did to create-did-peer for DID-routing mediators ([#952](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/952))

`vta create-did-peer` could only advertise a URL-style DIDComm service, built
  from `--mediator-url`. A new `--mediator-did` produces the **DID-style** shape
  instead — a single `DIDCommMessaging` service whose `serviceEndpoint.uri` is
  the mediator's own DID.

- **vta-service**: Import an external Ed25519 key for a deterministic did:key ([#953](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/953))

`vta create-did-key` always derived a fresh key from the VTA seed off a
  counter-allocated BIP-32 path, so the resulting `did:key` changed on every run.
  A new `--private-key-file` imports caller-supplied Ed25519 key material
  instead, making the `did:key` deterministic in those bytes: a redeploy onto a
  fresh volume reproduces the SAME DID. That is what lets a vault signing entry
  stay bound to a persona DID whose key is held off-box.

  The key is stored exactly like any other imported key — `KeyOrigin::Imported`,
  no derivation path, secret encrypted at rest under the VTA seed via
  `keys::imported::store_secret`. `key_id` is derived from the key material, so a
  re-run overwrites the same record with the same value rather than conflicting.

  Handling of the secret follows the discipline
  `vta_sdk::protocols::backup_management` already applies to this material:

  * It is read from a **file**, not an argv flag value. A secret on the command
    line is visible in `ps`, in shell history, and in container / CI process
    listings.
  * The file text, the decoded bytes, and the 32-byte key are all `Zeroizing`, so
    none of them outlive the import.
  * A group- or world-readable key file warns (mode is printed); it does not fail,
    since the operator may be mid-pipeline.

  With `--admin` this grants admin to a DID whose private key lives outside the
  VTA, so the flag help says so plainly. The command remains behind the existing
  `check_seal` gate.

  Tests cover the determinism property the feature exists for, and the file
  reader's accept/reject paths (trailing newline, wrong length, bad hex, missing
  file).

  Split out of #843 (third of three), rebased onto current main. Reworked from
  the original `--private-key-hex` flag per review: file input, zeroization,
  permission warning, and coverage of the import path rather than only the pure
  id-derivation helper.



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



### Fixed

- **vta-service**: Share one key derivation with the interactive DID preview ([#954](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/954))

`vta create-did-webvh` without `--url` still minted a DID advertising keys
  the store could not sign with. #945 fixed that for `--url` by dropping the
  preview; interactive cannot drop it, because the operator has to see and
  edit the document before it is created.

  So both sides derived. `derive_entity_keys` allocates a fresh BIP-32 path
  index per call, and `create_did_webvh` derives unconditionally whenever
  `signing_key_id` is `None` — before the `did_document` match, regardless of
  a caller-supplied document. The preview took indices n, n+1 and built its
  document from them; the operation then took n+2, n+3 and stored those. The
  published DID named one key, `get_key_secret` served another, and nothing
  noticed until a verifier rejected a signature.

- **vta-service**: Stop create-did-webvh minting a DID whose keys the store doesn't hold ([#945](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/945))

* fix(vta-service): prevent double key derivation in non-interactive create-did-webvh

- **provisioning**: Verify the bootstrap VP as received, not re-serialised ([#946](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/946))

`vta bootstrap provision-integration` and `POST /bootstrap/provision-integration`
  rejected a validly-signed request from any holder on vta-sdk < 0.21.11:

      Error: verify BootstrapRequest: proof verification failed:
      verify VP: signature invalid for cryptosuite EddsaJcs2022

  Both called `BootstrapRequest::verify()`, which re-serialises the typed
  struct and re-imposes this crate's casing on the bytes the holder signed.
  #917 flipped `ask.type` to the 0.2 camelCase tag (`templateBootstrap`),
  so a 0.1 holder's `TemplateBootstrap` — accepted on the way in by the
  serde alias, then re-emitted camelCase on the way to the verifier — no
  longer matched its own signature. The failure is indistinguishable from
  a forgery, which is what makes it expensive to diagnose in the field.
  did-hosting `VTI-Cypress-RC-1` pins vta-sdk 0.21.9 and hits this on
  every offline provision.

  #917 fixed exactly this defect at the Trust-Task handler and the DIDComm
  handler already did the right thing; the offline CLI and the REST route
  were the two surfaces left behind. Both now go through `verify_value`
  over the bytes as received, which is what its own docs require of any
  surface taking a request from elsewhere. The REST body consequently
  carries `request` as raw JSON — deserialising it into the typed struct
  at the extractor is what discarded the signed bytes. `deny_unknown_fields`
  still rejects smuggled fields, one layer in, inside `verify_value`.

  Tests cover the direction that was missing. #917's fixture signed the
  0.2 casing against a 0.2 maintainer; nothing exercised an *older* holder
  against a current one, which is the far commoner deployment shape. Added
  a PascalCase-signed fixture at both layers, plus a test pinning that
  `verify()` breaks such a request — so a call site reverting to it fails
  rather than shipping.

  Note for follow-up: the relayer has the same defect one layer up.
  `ProvisionIntegrationRequest.request` is a typed `BootstrapRequest`, so
  `pnm bootstrap provision-integration` re-serialises a request file before
  sending it (both transports), and the maintainer never sees the signed
  bytes. `provision_integration_didcomm`'s doc comment already claims the
  VP is "left byte-identical either way", which the code does not honour.
  Fixing it changes a published vta-sdk struct field, so it is deliberately
  not bundled here.


