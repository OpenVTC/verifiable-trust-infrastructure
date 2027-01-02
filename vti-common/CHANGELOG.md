# Changelog

Notable changes to the published crates. Generated from conventional commits by
[git-cliff](https://git-cliff.org) when a release is cut — do not edit by hand.
## [0.101.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.101.0...vti-common-v0.101.1) — 2027-01-02


## [0.101.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.100.0...vti-common-v0.101.0) — 2027-01-02


### Added

- Stop a VTA or VTC whose store refuses every write ([#3648](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3648))

* feat: stop a VTA or VTC whose store refuses every write

  After a failed flush or journal write fjall refuses every write until the
  database is reopened, which only a new process does. /livez reports it, but
  systemd, launchd and plain Docker call no probe, so the service stayed up,
  unable to write, until someone restarted it.

  The VTA and the VTC now look at their own store every 5 seconds. Once it has
  been poisoned for 30 seconds they log what happened and what to do, shut down
  as on SIGTERM, and exit with code 1; a shutdown that takes over 60 seconds is
  cut short. No other storage failure stops them. A VTA in an enclave or
  embedded in another application is left running: nothing would restart it.

  The watch has a thread of its own and never waits for the log, so a log held
  up by the same disk cannot keep the process running.



### Changed

- **vta**: Remove the step-up that any of several approvers could answer ([#3643](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3643))

* refactor(vta)!: remove the step-up that any of several approvers could answer

  Nothing has created such a step-up since the step-up floors were retired:
  both places that create one name a single approver. The flag on the stored
  record, the parameter that set it and the check behind it are removed.

  A step-up is answered only by the approver it was sent to. A stored record
  that names no approver is answered by nobody.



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

- **vti-common**: A store opens again after this process closed it on a slow disk ([#3686](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3686))


## [0.100.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.99.0...vti-common-v0.100.0) — 2026-12-31


### Added

- **keys**: Warn when an SSHSIG signature rests on the general sign right alone ([#3622](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3622))


### Chore

- **deps**: Move to affinidi-messaging-sdk 0.62, affinidi-tdk 0.64 and trust-tasks-rs 0.49 ([#3624](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3624))


### Fixed

- **cli**: Mark every line break that a value brings, on a terminal alone

The print macros count the line breaks of their format string. If a finished
  line has more, a value brought one: each further line begins with a bar. Text of
  several lines of our own is built with `own_text!`.

  - What goes to a file or a pipe is the text as it is. Each of stdout and stderr
    is looked at by itself. A log is cleaned wherever it goes, and has no colours.
  - A signing request, a policy module, an event log and a DID log are written
    without the mark on a terminal as well, since a person copies them. So are the
    commands of `vta room-floors`.
  - The services report the error that ends them to their log. The exit code stays
    1.
  - The SDK refuses a bundled DID log if any entry names witnesses, in whatever
    form.
  - A test over the sources lists each place that goes around the macros, with its
    reason.

  BREAKING CHANGE: `vta_cli_common::commands::acl::format_entry_attestation_grants`
  is gone.
- **cli**: Keep a value in a listing on its line

The line-based listings of pnm, cnm, vta and vtc, the status of the services and
  the set-up dialogues show each name, label, DID and description on one line.
  Tables and JSON are unchanged. A report of an error keeps no colours, and its
  further lines begin with a bar.
- **cli**: Print text from others as plain text

pnm, cnm, vta and vtc print through one filter. The crate roots define
  `println!` and its kin, and clippy refuses the standard ones, so a new command
  uses the filter without asking for it.

  - The screens on which somebody approves or confirms, those of the offline
    commands too, also clean each value (`shown`, `shown_json`) and are printed
    with `tell!`, which marks the rows a long line goes on in. A row is measured
    so that it fits terminals that draw a ligature or an emoji with a modifier as
    separate characters.
  - `vta_sdk::untrusted_text` holds the one list of characters, with the line and
    paragraph separators and the characters that show nothing or look blank.
    Running text keeps the two joiners and the emoji selector.
  - JSON on stdout stays valid JSON, one-line events and starter files included.
    A DID log or a calendar file is written to a file or a pipe as it is.
  - `shown` cuts a value after 8192 characters and says how many more there are.
    Names in the questions of the prompt library have at most 60.


## [0.99.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.98.0...vti-common-v0.99.0) — 2026-12-30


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



## [0.98.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.97.0...vti-common-v0.98.0) — 2026-12-29


### Added

- **vta-service**: Keep a record of who holds and who owns each DID's keys ([#3575](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3575))

* feat(vta-service): keep a record of who holds and who owns each DID's keys

  A key change can only wait for a service if the VTA knows which service holds the keys. The VTA recorded that a DID's keys had left it, not to whom.

  - Record the credential each release went to, beside the ACL's own rows, which now also keep when keys were first released and what the holder last proved.
  - Record which party changes a DID's keys. While that is another VTA or a service, every change here is refused with vta/dids:notOwner.
  - Add 'vta holders list', 'clear' and 'set-owner', offline and audited, to look at the record and correct it.

  A build from before this one ignores a recorded owner. did:webs identities are not covered yet.



### Fixed

- **vta**: An access entry moves to a new key at most twice in ten minutes

- `acl/swap-key`, claiming a bootstrap entry and an administrator that
    provisioning mints in place of another count as moves. A further one is
    refused until the older of the last two is ten minutes old, and the refusal
    says when that is.
  - A request that names a DID whose entry has moved is refused. A caller who may
    read the entry is told the DID it has now, also by `vta acl` on the host.
  - A DID that an entry left holds no other entry while that entry exists. The
    entry itself may move back.
  - An administrator that provisioning mints in place of another carries over the
    capabilities of the one it replaces only when it is the first to replace it.
  - Disabling or wiping a device finds its entry again when it moved meanwhile.

  The moves are stored in rows of their own beside the entries, `moved-at:` and
  `moved-to:`. An entry without them has never moved.

- **vtc-service**: Config.toml holds only what belongs in the file

- A value from an environment variable is not written to the file, and the file
    keeps its own.
  - The VTC warns at start when a variable and the file both hold a secret, and
    when others can read a file that holds one. It does not change the file's mode.
  - `vtc keys refresh` requires a bundle it can store.

- **auth**: A session answers only to its own token and subject

- An access token is accepted only for the subject of its session, and only
    while it is the token that session issued.
  - A login, and a refresh, store the session together with its token.
  - The assurance level is read from the session. A step-up counts only while its
    window is open.
  - A signed sign-in document must name its signer as the issuer.
  - A signed Trust Task is verified as its issuer's by default. The check that
    returns only the signer has a name that says so; the old name is deprecated.



## [0.97.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.96.0...vti-common-v0.97.0) — 2026-12-27

### Changed

- No functional change. Moves to the new versions of the workspace crates it depends on.

## [0.96.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.95.0...vti-common-v0.96.0) — 2026-12-27


### Added

- **vta-service**: VTI-KEY-152 — receivers accept anoncrypt(sign); opt-in post-quantum signed DIDComm replies ([#3527](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3527))

VTI-KEY-152, as amended by trustoverip/dtgwg-vti-spec#227. **Stacked on #3516** (messaging SDK 0.60, mediator 0.72.0): review and merge that first, then this one retargets to `main`.

  ## Why
  No post-quantum KEM authenticates a sender (RFC 9180 §5, draft-ietf-hpke-pq §7.2). Authcrypt authenticates its sender with its classical ECDH-1PU step, even inside the hybrid `ECDH-1PU+MLKEM1024` envelope. Where a sender's authentication has to resist a quantum adversary, the spec has it sign with a post-quantum key first and then encrypt anonymously: `anoncrypt(sign(plaintext))`.

  ## Receiving (on)
  - `vta_sdk::didcomm_policy::unpack_policy()` is the SDK default plus `AnoncryptSignPlaintext`.
  - The VTA's main messaging session, every `SessionHub::new` session and `vti_common::host_session` now unpack under it.
  - Messaging SDK 0.60.2 (affinidi/affinidi-tdk-rs#1285) reports such a message as from its `from` only when both hold:
    - a verified signature is by a key `from` lists under `authentication`;
    - the receiver is named in `to`.

    Otherwise the message has no authenticated sender, and the inbound gate refuses it as it refuses anoncrypt.
  - `bind_authcrypt_sender` (REST `/auth`, vault unseal) still accepts authcrypt only.

  ## Sending (off by default)
  - `vti_common::didcomm_pack::pack_anoncrypt_signed` signs with a named `authentication` key, then anoncrypts.
  - The authcrypt-only census now also fails on a signer named anywhere outside that module.
  - `[crypto] pq_signed_didcomm` (default `false`) packs the VTA's DIDComm replies this way, both live and held, using its own ML-DSA-65 `authentication` key (`self_keys::pq_authentication_key`).
    - Under it, a reply the VTA cannot sign with that key is not sent. It is never authcrypted instead.
    - Boot warns, with `security_alert`, when the own DID lists no such key.
  - It stays off by default for two reasons:
    - the signature is transferable proof that the VTA sent the reply;
    - the browser wallet's DIDComm library cannot unpack this wrapping yet.

  ## Not in this PR
  - Other senders (VTC, collector, push engine, room host) still send authcrypt.
  - The VTC's own receiving session is not widened. Neither are the collector, watch-address and transient-handshake sessions.
  - The browser wallet / JS DIDComm library cannot unpack `anoncrypt(sign)` yet.

  ## Tests
  - `didcomm_policy` unit test.
  - `didcomm_pack`: a packed message is anoncrypt over a JWS; the default policy refuses it; the VTI policy unpacks it with the signer as `from`; a signer other than `from` is refused.
  - `[crypto] pq_signed_didcomm` defaults off and round-trips.
  - The own identity's posture test asserts `pq_authentication_key` finds no key under classical and the ML-DSA-65 key once hybrid.
  - Census.
  - Locally: 101 targeted tests pass; clippy `-D warnings` is clean on vta-sdk, vti-common and vta-service; the workspace check and `check-docs.py` are clean.

- **vta-service**: Context-did-create lets a service set a minted DID on a context with none (VTI-CTX-043) ([#3536](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3536))

A service owner, or a sub-service it delegated to, holding the new additive
  capability context-did-create may make the did:webvh (or did:scid) identity a
  create mints its context's primary DID, on a context in its reach that has no
  primary DID, without an administrator. Only when the VTA derives every key from
  the context's own base and builds the document itself: a create naming a key,
  document, log or template is refused. A sub-service holds it only while every
  writer up to the service root does (service::chain_holds). The set is a
  compare-and-set on the context record and audited context.primary_did_set
  before the write; refusals are audited context.did_create_denied with a
  security alert. Changing or clearing that DID stays administrative.

  Entry-bound, delegable in a service, listed additive in vti-common and vta-sdk;
  pnm's service-owner notice says what it adds.

- Receipts only to senders with standing, on messaging-sdk 0.60, affinidi-tdk 0.62 and delivery 0.4 (VTI-TRN-061) ([#3516](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3516))

Prerequisite for VTI-KEY-152 (signed-anoncrypt senders), split out by decision: this PR moves the stack and installs the receipt policy; KEY-152 builds on it.

  ## What

  `affinidi-messaging-delivery` 0.4 sends **no** delivery receipt until the node installs a `ReceiptPolicy` (VTI-TRN-061: a receipt goes only to a transport-authenticated sender holding an ACL entry or a relationship of the kind VTI-NTF-030 / NTF-034 counts, charged to its VTI-TRN-029 bound; allow-all is forbidden). Every messaging service now installs one.

  | Service | Policy | Standing |
  |---|---|---|
  | VTA main session, collector persona sessions, watch addresses | `messaging::receipt_policy::VtaReceiptPolicy` | live ACL entry by the sign-in rule (disabled/wiped device: none); membership or relationship credential in force, any context; `[notifications] accept_from`. **Not** `accept_any`. |
  | VTC | `notifications::inbox::VtcReceiptPolicy` | the NTF-034 policy: live ACL entry, acknowledged network membership, relationship in force with the community DID |
  | vta-sdk `DIDCommSession` | `PeerReceiptPolicy` | the peer node the session is for, compared as an identity |
  | VTA transient handshake | none | its only peer is the VTA itself |

  Budget (VTI-TRN-029): a sender with a live ACL entry, or (VTA) one named in `accept_from`, is answered without any lookup charge. The credential or relationship lookup for any other sender is charged to the bound of senders without standing *before* the lookup. A standing found that way is remembered for 60 s (`vti_common::standing_cache`, positive answers only, 4,096 parties at most), so a community pushing to a member's VTA is not charged to that shared bound on every receipt and strangers asking for receipts cannot starve it. The receipt itself is charged to the sender's own share. A refused charge declines the receipt.

- **vta-service**: Services — service-owner, reach, sub-service delegations, context-messaging-release (VTI-CTX-039 – 042, 044, 045) ([#3509](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3509))

* feat(vta-service): context-messaging-release releases a context DID's messaging keys alone (VTI-CTX-044)

  Adds the additive capability `context-messaging-release` (spec #227,
  VTI-CTX-044): through `vta/contexts/secrets` 2.0, the private keys the
  key-role record gives the `messaging` role and whose only relationship is
  `keyAgreement` — never a key that signs, never the update authority.

  - Bound exactly as `context-secrets-release` (VTI-CTX-031 via VTI-CTX-044):
    `RELEASE_CAPABILITIES` drives the one-context scope check, the change
    authority, the hand-off exclusion, the holder-of-record lifecycle and the
    backup restore check for both.
  - Every other key is left out before any refusal reads it, so a DID with no
    messaging key (a level-1 identity) is answered with an empty `secrets`
    array, never `failedPrecondition` (VTI-CTX-044 item 2).
  - Precedence `key-export`, then `context-secrets-release`, then this
    (VTI-CTX-044 item 4); audit rows name the authority relied on.
  - Reuses the release path, the decryption hold and the holder rows.

  Service-owner reach (VTI-CTX-040) follows once writer departure
  (VTI-ACL-074 - 079) lands.

- **acl**: A removal that is not a revocation suspends under removed, never revoked (VTI-ACL-078) ([#3529](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3529))

* build(vti-specs-core): pin acl/show 0.6, acl/list 0.7, acl/revoke 0.5 and acl/suspended/list 0.2

  The AclEntry 0.6 versions (trustoverip/dtgwg-trust-tasks-tf#1685), fetched
  from the published registry with `trust-tasks update` for these slugs only,
  beside the versions already pinned. AclEntry 0.6 adds the suspension causes
  `removed` and `authorityRemoved` (acl/_shared/0.6 CONVENTIONS §15 item 8).
  The registry marks the older acl/list, acl/revoke, acl/show,
  acl/suspended/list and acl/swap-key bundles superseded; those bundles are
  refreshed in place.

  acl/swap-key/0.4 is not pinned: it extends 0.3, which this VTA does not
  serve (a single-use, audience-bound object or string `linkProof`, the
  `claimLapsed` refusal), and serving it would claim those.



## [0.95.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.94.0...vti-common-v0.95.0) — 2026-12-26


### Added

- **acl**: A context's creator record is a dependant of its creating entry (VTI-CTX-029, VTI-ACL-074 – 079) ([#3518](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3518))

A context created under `context-create` now records its creator by entry
  id, in the ACL keyspace (`acl-ctx-creator:<context>`, `vti_common::acl::
  CreatorRecord`), bound to the context's base path. Kept beside the entries,
  it is transferred or suspended in the same batch that removes its creator
  (VTI-ACL-075), with its departure event (VTI-ACL-079).

  - The creator check (`is_provisioner_of`) asks for the caller's stored entry
    by entry id, an unsuspended record bound to the context as stored, and a
    standing entry that still holds `context-create`. A rotation keeps the
    creator; a re-enrolled subject is not it; a departed creator is the creator
    of nothing even before its record is rewritten.
  - A departure lists the record as a `creatorRecord` dependant, transfers it
    to an adopter whose act scope covers the context's parent
    (`could_adopt_creator_record`), and suspends it otherwise.
  - `acl/suspended/list/0.1` discloses a suspended record to administrators
    covering the context; `acl/suspended/re-establish/0.1` re-establishes it;
    the sweep withdraws it after the review period.
  - Creation claims the context row, then writes the record bound to the
    creator's row as read; deletion removes the record, then the context. A
    gap between the two writes leaves a context with no creator, never a
    creator who should not be one.
  - Legacy `ctx_provisioner:` rows (creator by DID) are migrated at boot:
    bound to the entry under that DID only where it existed before the
    context, recorded suspended otherwise. Until migrated they confer nothing.
    `store_new_provisioned_context` and `context_provisioner` are deprecated.

- **acl**: Transfer or suspend what a departing writer wrote (VTI-ACL-074 – 079) ([#3515](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3515))

* build(vti-specs-core): pin acl/revoke 0.4, acl/show 0.5 and acl/suspended/* 0.1

  The When-a-writer-departs tasks (trustoverip/dtgwg-trust-tasks-tf#1663),
  fetched from the published registry with `trust-tasks update` for these
  slugs only. The registry also marks the older acl/list, acl/revoke and
  acl/show bundles superseded; those bundles are refreshed in place.

  acl/list 0.6, acl/grant 0.5, acl/update 0.6 and acl/swap-key 0.3 are not
  pinned: they need AclEntry 0.5 delegations and expectedVersion, which this
  VTA does not yet serve.

- **vta-service**: Context-secrets-release, the authorization layer for vta/contexts/secrets 2.0 (VTI-CTX-030 – 037) ([#3476](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3476))

Serves `vta/contexts/secrets/2.0` (trustoverip/dtgwg-trust-tasks-tf#1659, pinned here) and adds the additive capability `context-secrets-release` (trustoverip/dtgwg-vti-spec#211, VTI-CTX-030 – 037). With the capability, a provisioner can fetch the keys of one context's DID for the service that runs as that DID, without being an administrator and without `key-export`.

  This replaces the original "creator = owner" design.

  ## What 2.0 does

  - **Sealed keys.** The keys are sealed with sealed transfer v3 (ML-KEM-1024, HKDF-SHA384, AES-256-GCM) to the fresh `sealingKey` the request names, under `PinnedOnly`. They never travel in the clear. The response carries `did`, `bundleVersion`, `bundleDigest` (SHA-256 of the RFC 8785 form of the sealed `secrets`) and `sealedSecrets`.
  - **Recipient order (Conformance items 1 – 7).**
    1. The signer is checked first: a caller whose DID document lists ML-DSA authentication methods must sign with one of them. Then the `sealingKey` (FIPS 203 §7.2 check, single use).
    2. Entitlement and binding.
    3. `notFound`, `failedPrecondition`, `notReleasable`.
    4. The capability's own conditions.
    5. `responseTooLarge`, bounded from the planned keys' types before any key is loaded. If a key can't be measured, that is an internal error, not `responseTooLarge`.
  - **Single-use `sealingKey`.** Its SHA-256 is recorded (`sealing-key:` in `sealed_nonces`) against the first document `id` it arrives with. Any other document presenting the same key gets `sealingKeyInvalid`. The record also lists the bundle ids sealed to the key. The record and the matching `sealed-nonce:` rows are kept until the document can no longer be accepted (its `expiresAt`, or the freshness window, plus the skew), then the storage thread sweeps them.
  - **Duplicates.** A duplicate is dispatched again (`reissued_on_redelivery`). It re-checks entitlement and answers from the DID's current keys, sealed to the same key. No response is kept (`Discloses::Secret`).
  - **`bundleVersion`.**
    - The decision proposes a version, read-only.
    - It is raised only after the size check and the seal succeed.
    - At that point the DID's key state is read again and must match the state the decision read. The raise is a compare-and-set against the row that was read, so an older state can never take a higher version.
    - A release that loses the compare-and-set is discarded as an internal error, and the producer retries.
  - **Cleartext handling.** The cleartext (`ContextSecretsSealed`) zeroizes every private key when dropped. Each key is copied into it exactly once and moved into the seal, never cloned. The canonical form the digest is computed over is held in `Zeroizing`.
  - **Policy gate.** 2.0 goes through the policy gate, so an approval rule on its URI applies on top of the entry's `stepUp`.

  ## Two authorities (VTI-CTX-030 item 3)

  - **An entry `key-export` entitles for the context** gets a VTI-VTA-003 export over 2.0. This holds whether or not the entry also holds the capability.
    - Its scope must cover the context, and the task's own refusals apply in order.
    - Each key passes the export door, which checks `key-export` again. Each key's audit row and the summary row name `authority=key-export`.
    - The DID is recorded as exported, as 1.0 records it. No holder of record is recorded by the entry.
    - It gets the DID's `active` keys only.
    - It is not refused over HTTPS: the seal protects the keys (2.0 *Security*).
  - **An entry holding only `context-secrets-release`** is decided under the capability.

  ## The capability

  ### Granting and keeping it (VTI-CTX-031)
  - Granting it needs unrestricted act authority. No role, no `context-create` and no creator record implies it.
  - It is held only by an entry acting in exactly one context. A later change to that entry's act scope, expiry, `stepUp`, key narrowing or role also needs unrestricted authority, unless the change drops the capability.
  - It follows a rotation of the entry. A hand-off never carries it, and a new entry for the same DID does not get it back.

  ### Authorization (VTI-CTX-034 order)
  1. **Entitlement, before the context is looked up.** The check reads the stored entry. It must be live and identified, hold the capability and name exactly the context asked for. The request must be 2.0, and the binding must be end to end (TSP or DIDComm). Then the entry's `stepUp` applies.
  2. **The task's refusals.**
     - `notFound`.
     - `failedPrecondition`: no DID, the DID is deactivated, or every key is withdrawn.
     - `notReleasable`: a never-exportable, internal or non-exportable key, or the log's update authority.
  3. **The capability's conditions (VTI-CTX-033).** Each one is answered with the same `permissionDenied`, carrying the text of the caller's own `key-export` refusal.
     - The DID is durable (`did:webvh` or `did:scid`), its log is held by this node, and it is not the node's own DID.
     - Each key backs a method in this node's records, with the published public key.
     - Each key is derived strictly under this context's own base (VTI-CTX-037).
     - Each key is in force and within the entry's key narrowing.
     - No identifier of the DID or of any key is an ACL subject.

  The reason for every refusal goes only to the audit trail (`key.secret_export`, `denied`, `condition=…`) and the log.

  ### Accepted residual risk
  A released level-1 key is one of the head entry's `updateKeys`. It can't extend the log, but it could sign a replacement for the head. This is recorded in vti-spec, which recommends witnesses for a released DID.

  ### Holder of record (VTI-CTX-032, VTI-CTX-035)
  - Before any key is loaded, the entry is recorded as a holder of record by its `entryId`, beside any other holders. Staged keys go only to a holder of record, as `state: staged`.
  - Every write that removes the entry or the capability (update, delete, revocation, expiry, context deletion, hand-off) removes these records in the same batch. It also records the removal, which reaches the audit trail as `acl.context_secrets_release.removed`, and raises an alert recommending rotation.
  - The held-key guard counts these records. `prune_holders` is the backstop.

  ### 1.x
  1.x carries keys in the clear, so it is refused to an entry that holds the capability without `key-export`.

  ## Not done

  - **Decryption hold (VTI-KEY-236, VTI-CTX-033 item 4; trust-tasks-tf #1666, vti-spec #226).** A removed `messaging` key a holder of record holds stays `retiring` until the removing entry's cache horizon. The activation that retires its record records `role_hold:<key id>` (its `holdUntil` and the holders' entryIds at publication) in the same batch. Until `holdUntil` it goes to a holder of record named there, as `state: retiring`, for decryption only; never after, never to a later holder, never under `key-export`; a revoked key never. A rotation's `messaging` predecessor past its switch carries its planned hold (`overlapUntil` + horizon) until removal is published. Retiring signing keys and keys under a `retire_pending:` mark stay withheld. Custody admits the hold only under `InForce::DecryptionHoldToHolder`, pinned by `tests/it/decryption_hold_census.rs`. `vta/contexts/secrets/changed/0.2` is pinned but no notice is sent yet (phased change not implemented); `role_keys::decryption_hold` is the value its `retire` notice will state.
  - **Restore.** A restore rolls back `bundleVersion`, the holder-of-record records and the sealing-key records. The module docs say so and recommend rotating the keys of every DID released since the backup was taken.
  - **SHOULD items left out.** The SHOULD warning when a later ACL entry names a released key or DID identifier (VTI-CTX-033) is not implemented. Second-party consent on the grant is left to approval rules.

  ## Tests

  `vta-service/src/trust_tasks/context_secrets_release_tests.rs`, run against real identities:
  - **Every condition above**, through the decision and delivery layers.
  - **The 2.0 handler:**
    - the seal and digest;
    - the `sealingKey` checks and single use;
    - the declared codes;
    - HTTPS refused under the capability;
    - `key-export`-only and both-authority answers;
    - staged keys going to the holder of record only;
    - `responseTooLarge` after entitlement, with nothing loaded and no version raised;
    - the ML-DSA signer refused before the key is decoded;
    - sealing-key and nonce rows swept after acceptance;
    - a key state that changes before the commit raising nothing.
  - **Through the dispatch spine:** a duplicate dispatched again and answered from the current keys, with nothing kept in the accepted-document record; a denying policy rule applied before the handler.

  Results at b04f466cc:
  - **Workspace nextest:** 11214 of 11216 pass. Two tests timed out under full-suite load, `restore_tests::every_backed_up_keyspace_survives_a_round_trip` and `audit_coverage::every_consequential_task_records_an_audit_entry`. Both pass when run alone (63 s and 80 s).
  - **VTC:** 4353 of 4353 pass.
  - **Also clean:** doctests, clippy `-D warnings`, fmt, `check-docs`, and `cargo check -p vta-service --no-default-features --features rest,didcomm`.

  A held `messaging` key is not destroyed when its `holdUntil` passes; the divergence from `vta/dids/keys/retire` 1.5 Conformance item 4 is recorded in Appendix F (trustoverip/dtgwg-vti-spec#229).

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



### Fixed

- **approvals**: Scoped approval rules, approver authority, witness-change caps (VTI-APV-001/006/009, KEY-182, KEY-199) ([#3502](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3502))

* fix(key-assurance)!: cap level 3 on an unauthorized witness change (VTI-KEY-199 items 3, 5)

  VTI-KEY-199 item 3 caps a level-3 version at level 2 where the witness set was
  altered or the witness threshold lowered from the previous version's, unless
  the previous recovery key (t members, for a threshold custodian) authorized it
  or it carries verifiable evidence of the VTI-KEY-181 quorum. Item 5 keeps every
  later version at most level 2, and disregards approvals from witnesses that
  change admitted, until a version the recovery key authorizes restores the set.
  Neither was implemented: a compromised VTA could swap in its own witness and
  stay at level 3.

  - `VersionFacts` gains `witness_set`, `witness_approvals` and
    `quorum_evidence`; `Cap` gains `WitnessChangeUnauthorized` and
    `WitnessChangeUnrestored`.
  - `establish_levels` applies the condition between consecutive versions that
    both declare level 3, carries the cap forward, and judges "witnessed" (item 3
    `NotWitnessed` and the commitment-change condition) without the admitted
    witnesses while it holds. Only the recovery key in force before the change
    restores, so a commitment the admitted witness let through cannot.
  - The did:webvh adapter reports the configured witness set and each governing
    witness whose proof on the entry, or a later one, verifies; it reports no
    quorum evidence, which a did:webvh log does not carry.

  VTI-KEY-201 is unchanged: an artefact still takes the lowest level among the
  versions binding its key, which now reflects the new caps.

- **vta**: Harden ACL bootstrap, step-up writes and auth challenges (VTI-ACL-059, ACL-053, SES-005/007, AUD-001, LNK-145) ([#3499](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3499))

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



## [0.94.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.93.0...vti-common-v0.94.0) — 2026-12-23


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

- **vti-oob-server**: Hold refused auth/oob proves to a floor and read a key-role node's keys by role only ([#3473](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3473))

Two weaknesses every host of the shared crates inherited, found reviewing
  did-hosting's move onto vti-oob-server.

- DIDComm replies are authcrypt only, never sign-then-encrypt ([#3452](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3452))

affinidi-messaging-sdk up to 0.55 ignored `pack_encrypted`'s `sign_by`; from
  0.57 ([#3377](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3377)) it honours it, so every VTA, VTC, room-host and host-session reply
  that passed its own DID as signer became authcrypt(sign(plaintext)): a JWE whose
  plaintext is a JWS with no `from`. The browser wallet (vti-didcomm-js) binds the
  plaintext `from` to `skid` and refused every such reply ("authcrypt from
  (undefined) is not the DID of skid").

  DIDComm v2.1 makes authcrypt(plaintext) the default that SHOULD be used and says
  authcrypt(sign(plaintext)) SHOULD NOT be emitted; non-repudiation, where ever
  needed, is anoncrypt(sign(plaintext)).

  - `vti_common::didcomm_pack::pack_authcrypt` packs authcrypt and never signs;
    every production sender goes through it (vta-sdk, which cannot depend on
    vti-common, passes `None`), including the held-reply redelivery.
  - A census in both test binaries fails on any pack call that names a signer, on
    an unknown arity of a signing function, and reads every production file
    unless it gates itself test-only.
  - Receivers still accept signed authcrypt from older peers; nothing in the
    workspace relied on the signature. Outbox rows packed signed before the deploy
    are replayed signed until they expire.



## [0.93.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.92.0...vti-common-v0.93.0) — 2026-12-20


### Added

- **vta-sdk**: 8,192-character DID task versions (trust-tasks-tf #1648) ([#3439](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3439))

* feat(vti-specs): pin the 8,192-character DID versions (trust-tasks-tf #1648)

  Pins auth/authenticate 0.5, auth/revoke-session 0.4 and keys/sign-document
  0.6 in vti-specs-core, and vta/dids/get 0.3 and vta/dids/resolve 0.3 in
  vti-specs-vta. Each raises its DID members to 8,192 characters;
  authenticate 0.5 keeps sessionKey at 4,096. The older bundles gain only
  their 'superseded by' deprecation notes.

- **vta-service**: Attestation grants on initiator entries, bounded by their writing entry (VTI-ACL-111, VTI-ACL-112) ([#3419](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3419))

Implements trustoverip/dtgwg-vti-spec#200 (VTI-ACL-111, VTI-ACL-112, Appendix C.2) and the `vta/dids/attest/0.1` *Authorization* prose from trustoverip/dtgwg-trust-tasks-tf#1642. The bundle digest is unchanged, so there is no re-pin (`trust-tasks -C vti-specs-vta check` passes).

  ## What changes

  **1. `initiator` may hold a grant (VTI-ACL-111, Appendix C.2).**
  - A DID-qualified `sign-attestation` grant is now accepted on `initiator` entries as well as `application` ones. It is still refused on `reader`, `monitor` and `admin`, and an unqualified grant is still refused.
  - This applies at create, at update and at change of role. A change between `initiator` and `application` keeps the grant. A change to `reader`, `monitor` or `admin` that would keep a grant is refused. A write that changes the role and removes the grants together is accepted.
  - The shared rule is `operations::attestation_grants::require_grants_admitted`. It replaces `require_attestation_grants_on_application` and the `Role::Application` check in `acl_v0_3::qualified_attestation`.

  **2. The writer is an entry, not a subject (VTI-ACL-112).**
  - `AclEntry` gains `entry_id`. It is assigned at creation and carried unchanged by rotation (`swap_acl` clones the entry). A hand-off rollover passes it to the successor (`prepare_handoff`), and the successor also records the marker's bound in `AclEntry::handoff_bounds` (VTI-ACL-055).
  - `AttestationGrant` gains `writer_entry` (the writing entry's id) and `writer_unbound`.
  - A grant stated anew takes the writing party's stored entry as its writer. A party with no stored entry is refused when it writes, because its grant could never be honoured.
  - `did_attest::authorize` now checks the writer at every use, for every identity, not only the VTA's own. The check (`attestation_grants::writing_entry` and `holds_sign_attestation`) finds the writing entry by id, first under the subject that wrote the grant and then across the ACL if the writer has since rotated. The grant is honoured only while that entry is live, is an administrator holding `sign-attestation`, and reaches the identity's context; for the VTA's own identity it must have unrestricted act authority. Every hand-off bound on the entry must pass the same test.
  - A removed entry is never found again, so its grants stay dead. A re-enrolled subject gets a new id, so it does not revive them. An entry renewed by `acl/update` after it expired also takes a new id (VTI-ACL-087, 088).
  - `writer_is_unrestricted` (which looked the writer up by DID) and `may_confer_own_identity` are removed.

  **3. Rewrites by another party (VTI-ACL-053, VTI-ACL-112).**
  - `update_acl` and `change_role` now call `require_rewriter_holds_every_grant` on the resulting entry, inside their compare-and-swap loop. It refuses the write unless the writing party holds `sign-attestation` for the identity of every grant the entry will carry.
  - A grant the entry already held stays unchanged and keeps its writer. A grant for a new identity takes the writing party as its writer. Which is which is decided inside the compare-and-swap loop, against the row that attempt actually read (`attestation_grants::reconcile_stated_grants`). A retry after a concurrent removal therefore states the grant anew with the writing party as writer; it never puts back the removed grant with its old writer.
  - These are never refused: a write that only removes grants, an `acl/revoke` narrowing (`revoke_from_params`), removal of the entry, and the offline local-CLI principal.
  - `acl/change-role/0.3` now builds an `AttestationGrantWriter`.

  **3a. Restoring a grant that is not honoured.**
  - Under #200, "stated anew" means a grant for an identity the entry did not carry before the write. Restating a grant the entry already carries keeps it unchanged, writer included. Restoring a dead grant therefore takes two writes: remove it, then state it again.
  - `pnm acl update` gains `--remove-attestation-grant <did>` (repeatable). It reads the entry's grants, drops the named ones, and writes the rest. Naming a grant the entry does not hold is refused, not written as a no-op.
  - Only a true no-op is refused (`Forbidden`, VTI-ACL-112): an update that states exactly the grant set the entry carries (the same identities, the same count), changes nothing else, and restates a grant that is not honoured. The refusal prints the two exact commands.
  - Every other write is never refused for a dead grant it keeps. That includes removing one dead grant beside another, re-adding a grant beside a dead one, adding a new grant, and any narrowing. Such a write is judged only by the remove-only exemption and the rewriter check, and the kept grant is logged at `warn`.
  - A grant whose identity the caller cannot see is treated as unknown, never as dead.
  - **Remove-only means a grant actually goes.** The resulting grants must be a strict subset. So a no-op restatement is judged by the rewriter check (VTI-ACL-112: the party must hold every grant the entry carries) and is not exempt as vacuously remove-only.
  - A kept dead grant is logged (best effort, never refusing) before the remove-only return, so a removal that keeps one reports it too.
  - `reconcile_stated_grants` keeps an identity stated twice only once, so `[A, A]` over a stored `[A, B]` reads as a removal of B, not as the same grant set.
  - The same two commands are given by the boot alert and audit detail for an unbound grant (`server.rs`), by the `vta/dids/attest` refusal (`did_attest.rs`), by the community node's fixes (`vta_access.rs`, a new step before the seal command), and in `docs/03-vtc/community-rooms.md` and `docs/02-vta/did-templates.md`. All of them use `attestation_grants::restate_advice`, apart from the community node and docs, which spell out the same commands.
  - **Visibility.** The pinned AclEntry has no member for a grant's standing, so `render` still lists the grant as `sign-attestation@<did>`. It now also adds `ext["org.openvtc.unbound-attestation-grants"]`, which lists the grants with no writing entry. The wire shape is unchanged: this rides in `ext`, like the rooms and presentation-lifetime members. `AclEntryResponse::unbound_attestation_grants` reads it, and `pnm acl get`/`list`/`create`/`update` show such a grant as `NOT HONOURED`, followed by the two commands. One limit is documented: a grant whose writer lapsed *later* (expired, removed or narrowed) is not marked. Only a use, or a restating update, shows it.

  **4. Storage migration.** See *Migration* below.

  **4a. Smaller fixes from review.**
  - Offline `vta acl update --role` now applies `require_grants_admitted` (VTI-ACL-111), like the service does.
  - `AttestationGrant::legacy` is `#[cfg(test)]`.
  - Stale `may_confer_own_identity` references in `vta-cli-common` and `client_round_trip.rs` are removed.
  - `writing_entry` is not cached. Its docs say why: a stale index would honour a removed writer, and the common case is a single read.

  **5. Community node.**
  - `vtc-service/src/rooms/vta_access.rs` and `docs/03-vtc/community-rooms.md` now name the community's seal (`--attestation-grant <vtc-did>`) beside the room capabilities on its one `initiator` entry. They give the exact `pnm acl create … --role initiator … --attestation-grant <vtc-did>` command, plus `pnm acl update <vtc-did> --attestation-grant <vtc-did>` for an existing entry. For a grant that is not honoured, they give `pnm acl update <vtc-did> --remove-attestation-grant <vtc-did>` first.
  - `vta-cli-common`'s `cmd_acl_create` used to refuse `--attestation-grant` on any role but `application`. It now accepts `initiator` (`role_admits_attestation_grant`), and the refusal text names both roles. The `pnm` help text is updated to match.

  ## Migration (fails closed)

  Existing rows record a grant's writer by DID only. `vti_common::acl::bind_attestation_grant_writers` runs once at boot, before anything is served (`server.rs`, beside `state_purposes_on_every_entry`):

  1. Every entry without an `entry_id` gets a fresh one.
  2. A legacy grant is **bound** to the entry stored under its writer's DID only if all of these hold:
     - that entry is live;
     - it is not the grantee itself;
     - it was **created strictly before the grant was written** (`created_at < granted_at`).

     Otherwise the grant is settled as **unbound** (`writer_unbound = true`) and is never honoured until an administrator holding the capability states it anew. That covers: no entry under the DID (the writer was removed, rotated, rolled over, or was an offline or configured writer), an expired writer, and an entry created at or after the grant (the DID was removed and enrolled again, so it is a different entry).

  Why this choice:
  - A DID maps to at most one stored entry. The creation-time test excludes the case a row can show, re-enrolment after the grant, and the use-time check still re-reads the bound writer every time.
  - **Residual pre-upgrade cases.** A legacy row cannot show these, so a binding in these cases may name an entry that did not write the grant:
    - a writer that expired and was renewed by an update before this upgrade (the row keeps its `created_at`);
    - another entry rotated onto the writer's former DID (`swap_acl` keeps `created_at`);
    - clock skew between the grant's and the entry's time stamps.

    In each case the bound entry is an administrator that holds `sign-attestation` for the identity at every use, so the grant is never honoured beyond what that live entry could write itself. Legacy rows carry no renewal or rotation marker, so these cases cannot be tightened cheaply. They are recorded in the `bind_attestation_grant_writers` docs.
  - Settling is recorded on the grant, so a later boot can never bind it to an entry enrolled afterwards. The same applies to one renewed after expiry, which keeps its `created_at`.
  - `AttestationGrant::new` (the no-writer constructor) settles the grant as unbound immediately, so an offline-written grant is never bound by DID later.
  - Each unbound grant is logged at `warn` with `security_alert = true` and audited as `acl.attestation_grant.unbound` (outcome `denied`, with the reason and the two restoring commands in `detail`). Each bound grant is audited as `acl.attestation_grant.bound` (outcome `success`), so an operator can review every binding the migration made, not only the refusals.
  - If the migration itself fails, legacy grants have no writing entry and are not honoured. This follows the standing rule that anything retired or revoked is refused at every use.

  ## Deliberately stricter than the specification (not divergences)

  - **Flagged for a spec note.** Only an **administrator** writes a grant (`holds_by_role` requires `Role::Admin`). Appendix C.2 and VTI-ACL-112 ask only that the writer "holds `sign-attestation`". This check matters: `create_acl` admits an `initiator` through `require_manage`, and an initiator may now hold a grant. Without the check, a community's service process could create an `application` entry that carries its own seal, a re-delegation that VTI-ACL-053 and VTI-ACL-073 do not ask a node to admit. Test: `vti_acl_112_an_initiator_never_passes_its_grant_on`. Documented in `docs/02-vta/did-templates.md`. A successor or writer later reduced to a non-admin role stops counting as a writer.
  - A grant written by a rollover's predecessor stays bounded by the marker's recorded authority, including its recorded expiry, even if an administrator later widens the successor.

  ## Divergence register (Appendix F.1)

  This PR closes every divergence in the F.1 row for VTI-ACL-111 / VTI-ACL-112 / Appendix C.2 (observed 2026-12-19 at 25740d64a), so a spec PR can move it to F.7:

  1. **Closed.** The grant was refused on any role but `application` at create, update and change of role, so an `application` entry could not move to `initiator`. Now `initiator` admits the grant, and a change between the two keeps it.
  2. **Closed.** The community node's guidance gave its entry `initiator` and the room capabilities with no way to hold its seal too. The guidance now names the grant on the same `initiator` entry, with the exact command.
  3. **Closed.** The writer was re-checked at each use only for the VTA's own identity. Now every grant is checked, for every identity.
  4. **Closed.** The writer was recorded by subject, so it was not followed through its rotation. It is now an entry id carried by rotation and handed to a rollover's successor, bounded by the marker.
  5. **Closed.** A grant for the VTA's own identity whose writer was removed counted again if that DID was enrolled again. Removal and expiry are now final; a re-enrolled DID is a new entry.
  6. **Closed.** A grant kept unchanged by a later write of the grantee's entry was not checked against the party making that write. Such a write now needs the capability for every grant the entry keeps.

  ## Breaking changes

  - `vti-common`: `AclEntry` gains the public fields `entry_id` and `handoff_bounds`. It is not `#[non_exhaustive]`, so this is breaking for struct literals. `AttestationGrant` is `#[non_exhaustive]`; its new fields are additive.
  - `vta-service`: `update_from_params`, `change_role_by_subject` and `acl_v0_3::change_role` take an `Option<&AttestationGrantWriter>`. `did_attest::may_confer_own_identity` is removed.
  - Additive: `vta-sdk` gains `UNBOUND_ATTESTATION_GRANTS_EXT_MEMBER`, its `ext` helpers and `AclEntryResponse::unbound_attestation_grants`. `vta-cli-common` gains `attestation_grants_without` and `format_entry_attestation_grants`.
  - **Follow-up:** make `AclEntry` `#[non_exhaustive]`, so that the next field is not breaking. It is left out of this PR to keep its scope.

  ## Tests

  - **Review fixes:**
    - `vta_keys` end to end, through the write path, for the own identity and a non-own one:
      - a legacy unbound grant; restating it is refused with both commands;
      - remove it, then state it anew, through `update_from_params`;
      - the stored writer is the new entry, and `vta/dids/attest` honours it.
    - `acl_v0_3`:
      - a retry after a concurrent removal (injected by `write_hook`) states the grant anew with the writing party;
      - an initiator holding a grant never writes one, for its own identity or any other;
      - a grant with no writer is marked in `ext` and read back by the SDK.
    - `attestation_grants`:
      - `reconcile_stated_grants`;
      - a removal that restates the role's ceiling as a list is still only a removal.
    - `client_round_trip`: an entry-written grant is not marked.
    - Re-review: `vti_acl_112_a_dead_grant_never_blocks_a_change_of_the_grants` and `vti_acl_112_a_scoped_administrators_removal_is_not_refused`:
      - with two dead grants A and B, the no-op restatement is refused;
      - removing A, then B, lands;
      - re-adding A beside a dead B lands, with the writing party as A's writer;
      - adding C beside a dead B is refused only by the rewriter check (scoped admin) and otherwise lands;
      - a scoped admin's removals, including a grant for an identity it cannot see, land.
    - Third review:
      - `vti_acl_112_an_unseen_identity_reads_as_unknown_not_dead` pins `grant_is_honoured`'s `None` for an unseen identity, and that a scoped admin's no-op over one is refused by the rewriter check, not as a restatement;
      - `vti_acl_112_a_no_op_restatement_is_judged_as_a_rewrite`: refused for a party lacking the capability, passes for one holding it;
      - `vti_acl_112_a_repeated_grant_is_kept_once`;
      - the remove-only unit test covers keeping every grant.
  - **vti-common:** legacy binding (bound / re-enrolled / expired / missing / self-written, and a second run after re-enrolment binds nothing); a grant names its writing entry or none.
  - **`attestation_grants` (unit):** role admission (initiator and application admitted; reader, monitor and admin refused); the writer test (scope, own identity, expiry, narrowing, demotion); hand-off bound; the removal-only exemption.
  - **`acl_v0_3`:**
    - qualified grant on initiator and application, beside the room powers on initiator;
    - every role-change case: initiator↔application keeps the grant with its writer; to reader, monitor or admin is refused; a role change with the grants removed passes;
    - third-party rewrite refused without the capability (relabel, change of role, no-writer path), while remove-only, act-scope revocation and entry removal pass;
    - a grant stated anew takes the writing party, and an unchanged one keeps its writer;
    - an entry renewed after expiry takes a new id, while a live one keeps its id.
  - **`vta_keys`, end to end through `vta/dids/attest`, for both the own identity and a non-own one:**
    - an initiator grant is honoured;
    - it follows the writer's rotation;
    - it lapses when the writer is narrowed (and counts again when restored), expired or removed;
    - re-enrolling the writer's DID does not revive it;
    - an offline-writer grant is never honoured;
    - a hand-off rollover's successor carries the grant, and a successor narrowed past `sign-attestation` lapses it.
  - **`vta-cli-common`:** `--attestation-grant` is accepted on initiator and refused on admin, reader and monitor.
  - **`vtc-service`:** the room fixes name the seal command.

  ## Local runs (at 3e41bcc13)

  - `cargo fmt --all -- --check` and `cargo clippy --workspace --all-targets -- -D warnings` are clean. `python3 scripts/check-docs.py` passes.
  - `cargo nextest run --workspace --exclude vtc-service --exclude vtc-client`: 10,410 of 10,412 passed.
    - Two hit the 300 s cap under load, the same two as on every earlier run: `vta-backup` `restore_tests::every_backed_up_keyspace_survives_a_round_trip` and `vta-service` `audit_coverage::every_consequential_task_records_an_audit_entry`.
    - The audit test passes on its own under `cargo test` (23 s). The backup test passed on its own on an earlier commit (191 s); this PR doesn't touch `vta-backup`.
  - `cargo nextest run -p vtc-service -p vtc-client`: 4,266 of 4,266 passed.
  - Doc tests (workspace and VTC) pass.
  - The `release bump is large enough` check is a known misfire (`RELEASE_BOT_LOGINS` names the PR author). It is accepted, and no version is bumped.



### Fixed

- **vti-voting-service**: Refuse a run without --config, and log what a refusal is about ([#3438](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3438))

A bare `vti-voting-service run` started a test did:key over HTTPS only, with
  no mediator session, while the provisioned identity's TSP/DIDComm traffic
  queued at its mediator for days. `run` now needs `--config`, or `--data-dir`
  named explicitly for the test did:key, and logs the configuration file it
  loaded, the ballot box DID and its mediator at startup.

  A ballot-box refusal now logs the community and election the request named,
  and the proven signer — never for a cast, whose signer is the voter's
  one-time key (VTI-VOT-004). Named values are logged escaped. Before this, an
  `electionUnknown` gave no clue which election or community was asking.



## [0.92.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.90.0...vti-common-v0.92.0) — 2026-12-18


### Added

- **vta**: Turn on [crypto] posture = "pq" now that proof sets verify ([#3404](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3404))

* feat(vta): turn on [crypto] posture = "pq" now that proof sets verify

  PQ_POSTURE_AVAILABLE is on. The compile-time assertion that held the
  blanket pqRequired refusal to the switch is replaced by the real check:
  under posture = "pq", posture/set and dids/create 1.5 require the
  request to carry a proof set with an ML-DSA member that verifies — every
  member verified, all or nothing (trust_tasks::received::pq_protected).
  A request with only an Ed25519 proof is refused pqRequired.

  VTA replies stay a single Ed25519 proof.



## [0.90.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.89.0...vti-common-v0.90.0) — 2026-12-17


### Fixed

- **vti-common**: Compact fragmented store keyspaces and raise the open-file limit before opening the store ([#3384](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3384))

A keyspace written in ascending key order, such as audit_checkpoint, gets
  one table per memtable seal, and fjall's leveled compaction moves such
  non-overlapping tables down a level without merging them. The flusher's
  five-minute idle seal therefore added one table for good each time. A VTA's
  audit_checkpoint reached 911 tables of about 740 bytes, its open files
  passed the process limit of 1024, and the flush workers failed with
  "Too many open files" and poisoned the store. Audit rows written after
  that were lost. On restart, opening the same tables used up the limit
  again, so the HTTP client could not read its CA roots.

  - The flusher major-compacts every keyspace of more than 32 tables and at
    most 64 MiB at start and with each hourly size report, and logs a larger
    fragmented one at warn.
  - Opening the local store raises the soft RLIMIT_NOFILE towards the hard
    limit (capped at 65536), warns when it stays under 4096, and caps fjall's
    descriptor cache at half of it.



## [0.89.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.88.0...vti-common-v0.89.0) — 2026-12-17


## [0.88.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.87.0...vti-common-v0.88.0) — 2026-12-16


### Added

- **vta**: Keys/sign-http-message — RFC 9421 HTTP message signatures from a VTA-held key ([#3341](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3341))

Serves keys/sign-http-message/0.1 (trustoverip/dtgwg-trust-tasks-tf#1574,
  pinned from its branch until it merges): an RFC 9421 HTTP message signature
  over a request or response, from an Ed25519 (`ed25519`) or P-256
  (`ecdsa-p256-sha256`) key that never leaves the VTA. These are the only two
  key types this VTA holds that the HTTP Signature Algorithms registry names.
  There is no P-384 key type, and ML-DSA has no registered algorithm, so any
  other key is refused as keyTypeUnsupported.

  The task is constrained, not opaque (VTI-VTA-004/005/007). The producer sends
  each covered component's identifier and its canonicalised value. The VTA:

  - checks each component: its name, the message type, its parameters,
    duplicates and the form of its value;
  - requires `@authority` or `@target-uri` to be covered, otherwise
    originNotCovered;
  - writes `created` from its own clock, and writes `expires`, `alg` and
    `keyid` itself (by default `keyid` is the key's DID URL);
  - builds the signature base itself, and signs it as ProtocolDefined through
    the audited chokepoint.

  Content is covered only through `content-digest` (RFC 9530). The audit row
  names the algorithm, origin, component names, tag, `created` and the SHA-256
  of the base, and never a component's value (VTI-VTA-006).

  - vta-signing: `http_sig` (prepare / finish / sign / verify). It reproduces
    RFC 9421 B.2.6 and the specification's example byte for byte, and verifies
    B.2.4. FormatRefusal gains ComponentInvalid { index, reason } and
    OriginNotCovered. FormatRefusal is exhaustive on purpose, so this is
    breaking.
  - vti-common / vta-sdk: new Capability::SignHttpMessage (`sign-http-message`,
    upstream `signHttpMessage`). Every role that derives `sign` derives it, and
    it is a persona-signing capability. `sign` is not accepted in its place,
    as with sign-jws.
  - vta-sdk: TASK_KEYS_SIGN_HTTP_MESSAGE_0_1 (classified ReadOnly),
    protocols::key_management::sign_http_message, and
    VtaClient::sign_http_message / sign_http_message_with.
  - vta-service: the operation, the handler with its declared refusal codes
    (componentInvalid carries `details.index`), dispatch, key-name and
    vocabulary lists, and conformance.
  - vti-mcp-common: keys/sign-http-message is Sensitive.
  - vti-specs-core: pins keys/sign-http-message/0.1 and re-pins device/list/0.3
    and device/register/0.2, whose shared Capability enum now registers
    signHttpMessage (appended), so a device listing publishes it rather than
    carrying it under ext. The re-pin also brings in trust-tasks-tf #1571's
    signAttestation, which is now published instead of being carried under
    ext.

- Serve vta/dids/attest/0.1 and route attestation signing through it (VTI-VTA-009) ([#3337](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3337))

Serve vta/dids/attest/0.1 (tf#1568) and route every attestation signature
  the VTA makes through it (VTI-VTA-009, VTI-VTA-006, VTI-KEY-080, VTI-KEY-103):
  parse the artefact, sign with every active attestation key as one proof set,
  record and audit before answering. Register sign-attestation (vti-spec#189
  Appendix C.2). At key assurance level 2 or 3, credentials/issue and
  provisioning sign as their caller, so provisioning needs unrestricted act
  authority or a DID-qualified grant written by one. The internal key loaders
  refuse attestation and update keys.

- **vta**: [crypto] pq_hybrid_didcomm on by default ([#3329](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3329))

Mediator 0.64 opens ECDH-1PU+MLKEM1024+A256KW envelopes for a local
  recipient, so the VTA's own DID now advertises didcomm/v2;env=pq-hybrid
  by default when it lists an ML-KEM-1024 key-agreement key the VTA holds.
  Takes effect on the next own-DID update; nothing is republished.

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



## [0.87.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.86.0...vti-common-v0.87.0) — 2026-12-15


### Added

- **vta-sdk**: Sealed transfer v3 over ML-KEM-1024 ([#3270](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3270))

Adds sealed transfer v3: recipients over pure ML-KEM-1024 HPKE (KEM 0x0042), HKDF-SHA384 and AES-256-GCM, info `vta-sealed-transfer/v3`. v3 openers refuse v1/v2 bundles and vice versa.

  New `[crypto_policy] min_sealed_transfer_version` floor, checked before the bundle id is consumed and applied by the offline producers too; `3` is refused at boot until a Trust Task carries a v3 key. Golden vectors in `vta-sdk/tests/fixtures/sealed_transfer_v3.json`.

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



### Fixed

- **vta-sdk,vta-signing**: ML-DSA did:keys use the #vm verification method (did-key-spec#78) ([#3315](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3315))

w3c-ccg/did-key-spec#78 gives an ML-DSA (and SLH-DSA) did:key the
  base64url header and the fixed #vm verification method. The TDK
  releases that implement it (affinidi-encoding 0.2.4, affinidi-did-common
  0.6.5, affinidi-data-integrity 0.11.1, didwebvh-rs 0.10.2) refuse a
  base58btc ML-DSA did:key, so:

  - vta-signing PublicKey::to_did_key writes ML-DSA in base64url; new
    to_did_key_vm and did_key_vm name the method (#vm for u, #<key id>
    otherwise); did_key_methods uses them.
  - vta-sdk did_key_to_vm and JwsKey::did_key follow the same rule.
    JwsKey::from_did_key reads an ML-DSA key in base64url, and still in
    base58btc, which is how a VTA stores the keys it minted.
  - check_did_key_method accepts the fragment did:key fixes for the key
    type (the legacy #<key id> of a PQ key included) and nothing else.

- **key-roles**: A did:scid VTA's own rotation is remote-first and completed in-process (VTI-KEY-125) ([#3298](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3298))

* fix(key-roles): a did:scid VTA's own rotation is remote-first and completed in-process (VTI-KEY-125)

  A did:scid VTA is configured as its did:scid; its records and log are
  named under the did:webvh log that carries the same SCID, and its live
  secrets are held under the did:scid's method ids.

  rotate_did_webvh_keys, the update's completion and the boot recovery
  compared the configured DID with the record's DID as strings, which
  never matched. As a result, the rotation was taken for another DID's.
  Its successors were swapped at the commit, before any publish, into the
  log's ids, which nothing signs under, so the replaced keys stayed live.
  An unconfirmed rotation was also promoted at boot unheld. #3292 made the
  completion refuse such a rotation until a restart.

  All three sites now compare own_identity_key. The completion is run as
  the configured DID: it finds the log, then locks it. It reads the log's
  published marker, staging records and published document under the
  log's DID, and signs as the did:scid.

  The swap and the completion map the log's method ids to the ids the VTA
  holds, through own_identity::live_secret_ids and as_live_secrets.
  self_secret_ids moved there from server.rs. With this mapping, the
  session end, the push re-issue and every gate reach the keys the
  signers read. The "stays refused until restart" fallback is removed.

  OWN_PUSH_REISSUE_DUE is keyed by identity. The named-material cache is
  keyed by the new KeyspaceHandle::cache_scope as well as the ticket, so
  two stores in one process never share a scan.

  The stub webvh host verifies a did:scid issuer against the log it
  serves, read under the did:scid. The new tests cover:
  - the hosted rotation, followed by an update the successor signs;
  - a lost reply: the refused key signs nothing, then the rotation is
    completed in-process;
  - a failed boot recovery, then completion in-process;
  - the id mapping and the identity-keyed re-issue.



## [0.86.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.85.0...vti-common-v0.86.0) — 2026-12-14


### Added

- **key-roles**: The live mediator session follows a rotation of this VTA's own keys, and no copy of it sends again (VTI-KEY-125, step 10d) ([#3284](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3284))

* feat(key-roles): the live mediator session follows a rotation of this VTA's own keys (VTI-KEY-125, step 10d)

  A rotation of this VTA's own keys (did:webs's, and the legacy
  webvh/dids/rotate-keys of its own did:webvh) takes the replaced keys out
  of every holder through own_identity::replace_own_secrets, but left the
  mediator connection authenticated by a replaced key until it next
  reconnected. A retired key is used for nothing, a session it opened
  included (VTI-KEY-125).

  replace_own_secrets now ends the live session once the replaced keys
  are gone, still under OWN_SECRETS_LOCK (OwnSecretHolders::end_sessions,
  DIDCommBridge::end_session): the session's wiring is unpublished and its
  end signal cancelled. connect_once starts that signal with the session's
  install under the same lock (DIDCommBridge::begin_session), so the
  session ended is the one installed. The supervisor's inbound loop
  (run_inbound_loop_until) returns on it and the supervisor tears the
  session down as for any ended session, stopping the old socket before it
  connects again: one socket per DID, one reconnect loop.

  A reconnect copies the own keys held then (own_identity::session_secrets):
  the successors after the did:webvh rotation; after a did:webs rotation,
  which loads none until the restart, the connect refuses rather than
  authenticate with nothing or come up unable to decrypt, retrying at the
  capped backoff until the restart.

  Across the gap sends fail fast and guaranteed sends wait in the outbox,
  as for any reconnect (R1.1); the connection state goes false with the
  socket (R6.2).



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



## [0.85.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.84.0...vti-common-v0.85.0) — 2026-12-13


### Added

- **acl**: Keep a revocation record and refuse to re-enrol a revoked subject ([#3263](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3263))

Revoking an ACL entry used to delete the row and nothing else, so the same
  DID could be enrolled again by any path that writes an entry. That is how
  #3248 happened: `pnm bootstrap open --out` reused a revoked key as the
  hand-off successor and `exercise_handoff` re-enrolled it.

  Revocation now writes a durable record (VTI-ACL-083 - VTI-ACL-089, spec
  trustoverip/dtgwg-vti-spec#186) under `acl-revoked:<DID>` in the ACL
  keyspace, in the same batch that removes the entry:

  - Scope: the contexts the revoked entry reached (act scope joined with
    approve scope; `all` when either is unrestricted, or when a non-admin
    entry names no context). Overlap is segment-aware in both directions. A
    second revocation widens the record.
  - Refusal: create, move (rotation, hand-off successor) and a widening update
    whose reach overlaps the record are refused with `AppError::SubjectRevoked`
    (403, REST `error: subjectRevoked`), audited as `refused`. A subject with a
    live entry is still a conflict. An unreadable record refuses (fail closed).
  - Only revocation writes a record: rollover, rotation, expiry, context
    deletion and an undo of one's own write do not.
  - Lift: offline `vta acl lift-revocation <did> --reason ...`, sealed like
    the other writes, audited before it commits, and writing no entry.
    `vta acl revoked` lists records. The offline delete writes the record too
    and its undo restores both.
  - Wire: the pinned acl/grant 0.3, acl/update 0.3 and acl/swap-key 0.1 answer
    `permissionDenied` with `details.reason: "subjectRevoked"`. The SDK reads
    that, the REST body, and a future `<slug>:subjectRevoked` code as
    `VtaError::SubjectRevoked`, with a suggested fix.

  Behaviour change for operators: after `acl delete` / `acl/revoke`, granting
  the same DID again in the same scope is refused until the record is lifted.
  `AppError` and `VtaError` are `#[non_exhaustive]`, so the new variants are
  additive.

  Blocked on the Trust Tasks release of trustoverip/dtgwg-trust-tasks-tf#1554:
  pinning acl/grant 0.4, acl/update 0.4, acl/swap-key 0.2 (declared
  `subjectRevoked` codes) and acl/lift-revocation 0.1 (the online lift).

- **dids**: Serve vta/dids/{get,resolve}/0.2 for 4,096-character DIDs ([#3255](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3255))

* fix(sdk): resolve post-quantum did:keys through the workspace resolver

  No ML-DSA did:key resolved through any resolver the workspace builds, for
  two reasons:

  - the cache SDK's default `max_did_size_in_bytes` is 1,000, and an ML-DSA
    did:key is 1,804 (ML-DSA-44), 2,678 (-65) or 3,552 (-87) characters, so it
    was refused before parsing;
  - affinidi-did-common 0.6.2's did:key document builder refused the ML-DSA
    codecs ("Unsupported key codec"); 0.6.3 builds the single-key document
    (no keyAgreement).



### Fixed

- **common**: Admit 4,096-character DIDs (post-quantum did:key) ([#3266](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3266))

* fix(common): admit 4,096-character DIDs (post-quantum did:key)

- **vti-common**: Collect a missed live push on the mediator's resync signal ([#3245](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3245))

When the mediator cannot queue a live push to a connected socket it keeps
  the message in the inbox and sends the socket an unthreaded Message Pickup
  3.0 `status` reporting how many messages wait (mediator 0.52 onward,
  `deliver_live` -> `resync`). The messaging SDK hands it to the application,
  and the VTA's router, the VTC's dispatcher and the host-session services
  (witness, voting) all dropped it, so the message waited for the inbox
  watch.

  The inbox watch could not collect it either. It asked for redelivery by
  sending live-delivery-change `true`, and the mediator redelivers the
  stored inbox only when live delivery turns on: a `true` on a socket already
  live is ignored ("a client repeating it must not be able to re-dump its
  inbox each time"). So the VTI-50 catch-up asked for nothing, logged the
  backlog as frames this node cannot unpack, and a missed push waited for
  the next socket reconnect.

  - `redeliver_inbox` turns live delivery off and then on, on the one
    socket, which is what makes the mediator push the stored inbox again.
    Used by the periodic catch-up and by the resync path.
  - `InboxWatch::note_mediator_status` takes an inbound pickup status and,
    when `is_resync_signal` holds, asks `run_inbox_watch` to redeliver now.
    The signal is a hint only: it must be unthreaded (a threaded status
    answers a request of ours, the live-delivery change included), its
    transport-authenticated sender must be the profile's own configured
    mediator, `message_count` must be above zero and `recipient_did`, if
    present, must be this node's DID. Nothing else in it is used.
  - Requests coalesce (a flag and a wake-up, not a queue) and redeliveries on
    the signal are at least `RESYNC_MIN_INTERVAL` (5 s) apart, matching the
    mediator's own floor, so a burst of signals costs one redelivery and a
    congested socket cannot make the two chase each other.
  - Wired into the VTA (`messaging::service::handle_didcomm`), the VTC
    (`messaging::dispatch`) and `host_session`.

  Measured in the harness (`vta-test-support/tests/inbox_resync.rs`): a frame
  stored without its live push is collected about 6 ms after the resync
  signal. With the signal still dropped but redelivery fixed, the periodic
  check took 30 s; with the old redelivery it was not collected in 150 s.

  Follow-up for the messaging SDK: act on the unsolicited status in the
  websocket transport itself, so every SDK user collects a missed push.



## [0.84.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.83.0...vti-common-v0.84.0) — 2026-12-12


### Fixed

- **vta-service**: Keep the VTA's own mediator account open across reconnects, on the transport the mediator speaks ([#3203](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3203))

The VTA opened its mediator account (`[messaging] setup_acl`) with the
  fire-and-forget DIDComm call on a second profile built on the auth ATM,
  once per supervised session. Three gaps, the ones the VTC had until
  #3196:

  - A TSP-only mediator answers no DIDComm-issued account/update, so the
    account was never opened there.
  - The SDK reconnects the socket inside a session without the supervisor
    noticing; a mediator that restarted without persistent storage left the
    account closed until the session itself ended.
  - A refused or unanswered update was logged at debug only.

  The VTC's fix ([#3196](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3196)) moves to vti-common as `mediator_account`, behind
  the new `mediator-account` feature, and both services use it: the arm is
  read from the mediator's DID document (matched on service type), the
  update goes out on the session's own profile, again on every reconnect
  the session's connection state reports, and a failure is a warning. The
  VTA's task ends with its session.

- **vtc-service**: Honour [messaging] setup_acl and open the VTC's own mediator account ([#3196](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3196))

* fix(vtc-service): honour [messaging] setup_acl and open the VTC's own mediator account

  The VTC parsed `[messaging] setup_acl` but never read it, so it never
  opened its own account on its mediator. On a mediator whose
  `global_acl_default` keeps new accounts closed, messages forwarded to the
  VTC were refused and its DIDComm requests timed out. The VTA, pnm and cnm
  all open their own account; the VTC was the one component that did not.

  With `setup_acl = true` the VTC now calls
  `vta_sdk::acl_setup::set_client_acl_on_connection` once its mediator
  session is up, as the VTA does: fire-and-forget, a failure is logged and
  startup continues. The mediator keys the ACL on the DID, not on a
  transport, so the one update covers TSP delivery too. The default stays
  `false`.



## [0.83.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.82.0...vti-common-v0.83.0) — 2026-12-08


### Added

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

- Retire a cryptosuite by configuration (VTI-KEY-013) ([#3099](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3099))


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
- **rooms**: Validate index builds against writes; fix(store): flush only replayed bytes at start ([#3128](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3128))

Two intermittent CI failures.

  1. Journal-seqno tests saw one record too many (vti-common
     moves_commit_as_one_journal_record, vtc-service
     an_entry_and_its_index_commit_as_one_journal_record, vta-service
     a_write_commits_its_record_and_index_as_one_journal_record).

     The flusher measured "what the journal replay put back" on its own
     thread, after #3103's first disk-use report. A thread scheduled late
     counted the caller's own first writes as replayed and sealed them;
     when fjall's flush worker registers the new table it allocates a
     sequence number (lsm-tree upgrade_version), so the database seqno moved
     between a test's two reads of it. The startup figure is now read in
     Flusher::spawn, before the caller has the store. Every journal_seqno
     test opens a fresh store, so none sees a flush any more.

  2. vti-rooms vti_b158_an_unlocked_head_during_writes_is_over_one_state
     (a real bug in the VTI-B158 fix). An unlocked head() reaches ensure(),
     whose build() listed the records, then read the leaf keys in a later
     snapshot and removed every leaf the listing did not account for, with
     no precondition. A record written between the two (the writer having
     indexed the room itself) lost its leaf and version rows for good, and
     every later head left it out. A build now claims the head row with a
     `building` marker before listing, and every batch it writes requires
     that marker: a write (which always replaces the head row), a forget or
     a migration stops a stale build. Callers finding a build under way
     finish it under the same marker; readers treat the marker as unindexed.

- **store**: Report stalled flushes and each keyspace's disk use ([#3103](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3103))

fjall frees unflushed bytes only when a flush worker finishes. When
  flushes stop finishing (a stalled disk, or a failed flush that poisoned
  the database) every later flusher pass seals nothing new, the backlog
  stays in memory and the journal grows on disk, and the flusher logged
  only at debug. On the VTA Farm on 6 Dec 2026 a store reached 24.49 MiB
  unflushed against a 16 MiB limit before it was poisoned; the only sign
  was the replay at restart. fjall also names keyspaces only by numeric
  id, so the logs could not say which keyspace held the disk.

  The flusher now:

  - logs at error once unflushed bytes have stayed at or over the limit
    for FlushPolicy::stall_after (60 s), with the queued flushes and
    journal files, and at warn when they come back under it. A pure
    StallWatch decides when, and is tested by itself;
  - logs one line at start and every FlushPolicy::report_every (1 h)
    naming each keyspace with fjall's id, disk use and table count,
    largest first, plus the journal's size and file count. size_report
    is public for callers that want the numbers.

  FlushPolicy gains stall_after and report_every (it is non_exhaustive).

  Not changed: the enclave proxy's copy of the flusher
  (deploy/nitro/enclave-proxy/src/flusher.rs), which needs the same.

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



## [0.82.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.81.0...vti-common-v0.82.0) — 2026-12-06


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



### Security

- **vtc**: Encrypt the delivery outbox at rest and warn when the storage key is cleartext (SEC-4254) ([#3096](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3096))


## [0.81.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.80.0...vti-common-v0.81.0) — 2026-12-06


### Added

- **vta**: Move a hardened VTA's store to hidden keys at boot ([#3076](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3076))

* feat(vti-common): switch a store to hidden keys and migrate rows into the hidden form

- **vta-keyspaces**: Declare every VTA keyspace's key layout and attach it at store open ([#3068](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3068))

* feat(vti-common): attach declared key layouts by keyspace name

- **vti-common**: Store key layouts, a key-hiding codec and the VAE2 envelope ([#3055](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3055))

* feat(vti-common): store key layouts, a key-hiding codec and the VAE2 envelope

  The machinery for hiding the VTA's store keys (post-quantum-vta design
  note, section 5.1.1). Nothing is switched on yet: no keyspace declares a
  layout, and nothing enables hiding.

  - store::key_layout: per-keyspace key families, each a literal head
    followed by segments that are hidden, order or literal. A hidden
    segment becomes a 16-byte token, HMAC-SHA-384(k_idx, keyspace,
    family, output so far, segment), chained so that equal segments under
    different parents do not link. Order segments stay plaintext so
    ordered scans keep working. A key that matches no family is hidden
    whole, behind 0xFF. A scan prefix must end on a segment boundary or
    inside an order segment. k_idx = HKDF-SHA-384(storage key,
    "vti-store-key-index/v1").
  - encryption: VAE2 = nonce || AES-256-GCM(len || logical key || value)
    with AAD = keyspace || on-disk key. A hiding keyspace reads only VAE2,
    so there is no downgrade path.
  - store::codec: every local read and write now goes through one codec,
    which maps logical keys and values to disk in three modes: plain,
    encrypted (VAE1) and hiding (tokenised keys, VAE2). Scans give callers
    back logical keys, so the store API does not change.
  - with_layout attaches a keyspace's layout. In debug builds every key
    written and every scan prefix is then checked against it: the census.
    with_key_hiding turns hiding on. It needs an encryption key and a
    layout, and is refused on a vsock (TEE) handle (D10).



### Changed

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



### Security

- Close remaining low findings in wipe, vault retry, room head, auth challenge and counters (SEC-4254) ([#3080](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3080))

- VTI-B029: memory wipe re-lists after each delete pass (at most 4 passes)
    and fails naming the survivors if the context is still not empty.
  - VTI-B062: vault/upsert/0.4 is classified Keyed, not RetrySafe, so it is
    never blind-resent after a lost reply and is deduped on the idempotency key.
  - VTI-B158: the room head scan is validated against the head row (the
    room's sequence lock) and rescanned if a write landed during it.
  - VTI-B142: the unenrolled-challenge warning is bounded by a process-wide
    windowed budget, with a summary line per window.
  - VTI-B143: unenrolled subjects take the per-DID cap lock, make the same
    pending-challenge read and an empty take_session claim, so both paths do
    equivalent store work. Nothing is persisted.
  - VTI-B191: counter allocation locks per counter key (weak-reference map)
    instead of one process-wide mutex, with concurrency tests.
  - cnm-cli: the config-session warning prints sessions_path(), which fixes
    the dead-code clippy failure and the wrong path on macOS.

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

- **vti-common**: Wipe the audit HMAC key when an AuditKey is dropped ([#3062](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3062))

AuditKey holds the 32-byte HMAC key that hashes audit actors. Copies of it
  live in the store's decoded row, the key store's cache and every clone
  handed to a hasher, and each copy was left in freed memory. AuditKey now
  zeroizes its key on drop (post-quantum-vta design note, section 5.8.5).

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

- **trust-task-server**: Refuse unusable document ids and store keys (SEC-4254) ([#3046](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3046))

One Trust Task with `"id": ""` could take a node down for good. The
  duplicate-id record (VTI-OPS-025) keys a store row by the document's `id`,
  and `lsm-tree` under fjall asserts that a key is non-empty and at most
  65,535 bytes. A key outside those bounds panicked inside the store, the
  panic poisoned the database for every later request, and the failed write
  was replayed at startup, so the node did not come back either.

  What changes:

  - The spine refuses a document whose `id` is not a usable identifier as
    `malformedRequest`, right after parsing, on every path (signed or not),
    before anything keys a record by it or echoes it as a `threadId`. A usable
    id is 1 to 256 bytes of printable ASCII with no whitespace
    (`vti_common::trust_task::acceptance::is_acceptable_document_id`), which
    holds every form Trust Tasks SPEC 4.2.1 names: UUIDs, URNs, DID URLs and
    content addresses. `StoreAcceptedIds` and `InMemoryAcceptedIds` apply the
    same check, as the new `AcceptedIdsError::InvalidId`.
  - `vti_common::store` refuses an empty key or one longer than
    `MAX_KEY_LEN` (65,535 bytes) as `AppError::Validation` on every key-taking
    `KeyspaceHandle` / `LocalKeyspaceHandle` method and in `Batch::validate`,
    before the key reaches fjall or the vsock proxy (`store::check_key`).
    Prefixes and range bounds are not keys and are not checked.
  - The Nitro enclave proxy checks keys again on its side of vsock, so the
    parent's store does not depend on the enclave's framing to stay alive.
  - `vti_trust_task_server::http::routes` now holds `POST /v1/trust-tasks` to
    a request rate across all callers: by default 200 requests a second, bursts
    of 400 (`RequestLimit::DEFAULT`). It refuses the excess before reading the
    body, as a retryable `unavailable` with `Retry-After`. A service changes or
    disables it with `TrustTaskService::request_limit`. It is a backstop
    against floods, not a fairness policy. The new `BudgetCharge::charge_unsigned`
    lets a service charge unsigned documents to its operation budget
    (VTI-TRN-029). Its default admits everything, as before.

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



## [0.80.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.79.0...vti-common-v0.80.0) — 2026-12-05


### Added

- **push**: Resend an unsettled TSP attempt when its recipient comes back on TSP ([#3032](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3032))

A TSP attempt at a push that waits for an answer, handed off with no
  evidence, is sent again at once when its recipient sends a TSP frame at
  least RESEND_AFTER_RECONNECT after the attempt was queued: once per
  attempt, as a fresh re-signed document on the same thread, inside the
  attempt's window. A TSP frame from such a recipient wakes the VTA's push
  sweep (VTI-TRN-042).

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



### Fixed

- **auth**: Count pending challenges from the per-DID index ([#3036](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3036))

count_pending_challenges scanned every session: row on each
  unauthenticated /auth/challenge, so a stranger could make every request
  cost as much as the whole session table. It now reads the per-DID
  pending-challenge index, which every ChallengeSent row is written with in
  one batch, so the cost is bounded by that DID's own outstanding
  challenges (at most the cap).



### Security

- **vta**: Keep secret material out of core dumps and same-user debuggers ([#3037](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3037))


## [0.79.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.78.0...vti-common-v0.79.0) — 2026-12-04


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



## [0.78.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.77.0...vti-common-v0.78.0) — 2026-12-03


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



## [0.77.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.76.0...vti-common-v0.77.0) — 2026-12-02


### Added

- **vta**: Sign checkpoints over the audit log's hash chain ([#3001](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3001))

The VTA's audit log is a hash chain, and an unkeyed one: anyone who can
  write the store can restamp it after an edit, or cut its tail and leave a
  shorter chain that still verifies. The VTC already signs checkpoints over its
  log ([#708](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/708)); the VTA did not. Every HCP event is a row of this log, so the HCP
  audit log stood at HCP 8.7's `hash-chained` level.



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



## [0.76.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.75.0...vti-common-v0.76.0) — 2026-12-02


## [0.75.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.74.0...vti-common-v0.75.0) — 2026-12-01


## [0.74.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.73.0...vti-common-v0.74.0) — 2026-12-01


### Added

- **hcp**: Revoke a grant and notify the client (A5) ([#2871](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2871))

HCP V0 task A5 (docs/05-design-notes/hcp-tasks.md; hcp.md §8; decisions 8
  and 21; the suite's hcp/grants/revoke 0.1 "Repeated requests" and
  hcp/grants/revoked 0.1 "Delivery rules carried from HCP").



### Fixed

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



## [0.73.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.72.0...vti-common-v0.73.0) — 2026-11-28


## [0.72.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.71.0...vti-common-v0.72.0) — 2026-11-28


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



## [0.71.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.69.0...vti-common-v0.71.0) — 2026-11-24


## [0.69.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.68.0...vti-common-v0.69.0) — 2026-11-24


## [0.68.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.67.0...vti-common-v0.68.0) — 2026-11-24


## [0.67.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.66.0...vti-common-v0.67.0) — 2026-11-18


## [0.66.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.65.0...vti-common-v0.66.0) — 2026-11-15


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



## [0.65.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.64.0...vti-common-v0.65.0) — 2026-11-14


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

- **vtc**: Vtc-audit leaf crate, one regorus engine, typed error codes, trust_tasks split, AdminActor ([#2728](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2728))

* refactor(vti-common)!: move the VTC's audit-event vocabulary to a new vtc-audit leaf crate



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

- **rooms**: Indexed record reads, per-room locks, commits outside the host lock, per-election ballot boxes ([#2712](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2712))

* perf(vti-common): per-bundle chunk lock and a progress bitmap apart from the plan

  A chunked transfer's lock is striped by bundle id, so one bundle's finalize
  (a whole-file hash) no longer stalls every other transfer ([#2596](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2596)). Progress
  is a bitmap row beside the immutable plan, read from a per-process cache, so
  a chunk no longer re-reads and rewrites a plan of up to 4,096 digests ([#2597](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2597)).
  A bundle opened before the bitmap row existed keeps the progress its plan
  recorded; get_plan still returns the plan with its progress.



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



## [0.64.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.63.0...vti-common-v0.64.0) — 2026-11-12


### Added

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

- **vtc-service**: Passkey ceremonies expire and are bounded, and a sign-in naming a subject answers alike whether or not it is enrolled ([#2693](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2693))

In-flight WebAuthn ceremony state (`vti_common::auth::passkey::store`)
  had no expiry and no bound. A sign-in challenge stayed redeemable however
  old it was; the browser's 60 s timeout is advisory only. Every
  unauthenticated start wrote a row that nothing removed.

  Ceremony state now:
  - carries an `expiresAt` five minutes out (`CEREMONY_TTL_SECS`). A take
    or read of a lapsed row answers `None`, and the take deletes it exactly
    once. Rows written before this change are treated as lapsed.
  - is swept by the retention task in the console's and the member
    portal's passkey keyspaces, together with the portal registration pin
    and the revocation target pin. Each delete is conditional on the row
    being unchanged, so a row a finish has just taken is never deleted a
    second time.
  - is counted per owner. That is the authenticated DID that started it, or
    one shared anonymous owner for an unauthenticated sign-in. The bounds:
    8 pending per DID (429), 1,000 pending anonymous sign-ins (503) and
    2,000 in all per keyspace (503). Lapsed rows are swept before a start
    is refused. `store_registration_state` and `store_auth_state` take the
    owner; `store_pending` / `take_pending` / `get_pending` /
    `sweep_expired_ceremonies` are new.

  `POST /v1/auth/passkey-login/start` with a `subject` and no session
  refused a subject without passkeys (403) and challenged one with
  passkeys (200). It now answers 200 for both. An unenrolled subject gets a
  stand-in credential set derived with HMAC-SHA256 from the subject under a
  community-held random key. The set is stable per subject, goes through
  the same webauthn-rs start, and is stored as a ceremony that no
  authenticator can finish. `passkey-login/finish` answers every failure
  before a registered credential is found with the same 401 body ("passkey
  authentication failed"). The detail is logged.

  A `429` from the Trust Task door's pre-verification ceiling for
  documents claiming a known signer now reports the anonymous limiter's
  name and message, so it no longer says whether the named DID is known.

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



## [0.63.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.62.0...vti-common-v0.63.0) — 2026-11-10


### Added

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


## [0.62.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.61.0...vti-common-v0.62.0) — 2026-11-09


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

- **vtc**: Member badges — the vtc/badges/* 0.1 family, badges backed by badge groups, awards accepted by the member, kudos (VTI-BDG-001 – 095) ([#2477](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2477))

The backend of member badges (phase 1 of docs/05-design-notes/vtc-badges.md):
  the 24 pinned `vtc/badges/*` tasks served on the dispatch spine.

  - A community badge is a badge group: `create` mints the group as
    `vtc/groups/create` does and records `badge_id` on it; its managers are the
    badge's owners, its members the holders; requests and owners reuse the groups'
    own tasks; retiring deletes the group. A badge group never carries authority
    and is not listed among the community's groups (VTI-BDG-010 – 014).
  - An award is an offer until accepted: `awards/offer` and `kudos/give` record
    `offered` and admit, issue and show nothing; `mine/accept` has the VTA sign
    an Open Badges 3.0 `OpenBadgeCredential` as the group's DID, with the
    community as the Achievement's creator and one evidence entry per award,
    before the membership is recorded (VTI-BDG-020 – 024, 060). The groups'
    credential issuer branches to it for any badge group, so admission by
    request, by rule and renewal issue the same profile.
  - Hidden is portal-only (VTI-BDG-030): walls, holder lists and counts leave a
    hidden holder out while owners see the mark and nothing is revoked.
  - Kudos: any active member gives a kudos badge to any other within the
    community's limits, each giving counted (VTI-BDG-040 – 044); `promote`
    turns one into a community badge, offering every holder.
  - Settings (`settings/show`, `settings/update`: `vtc.config.admin` + a bound
    step-up); a community badge's `retire` takes the step-up too.
  - Pictures reuse the directory's picture pipeline over a `badge_images`
    keyspace. New keyspaces `badges` and `badge_images` (backed up), capability
    `vtc.badges.admin`, audit event `BadgeChanged`, `vtc/badges` in the portal
    signing scope, departure and sweep hooks.

  Inside-only credential regime only: `shareableOutside` is refused until the
  community-owned status set is served (VTI-BDG-062). Console and portal pages
  follow in the next PR.



### Fixed

- Did:webs (and any JWK-published DID) in approver distinctness, re-rotation and SIOP login ([#2519](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2519))

An audit of the places VTI decides which DID methods it accepts, or how it
  finds a DID's key, after did:webs resolution and rotation landed.

  - Step-up approver distinctness read a subject's keys with
    `get_public_key_bytes`, which reads only Multikeys. A subject publishing
    its keys as JWKs (did:webs, did:jwk, a JWK did:web) had them all dropped,
    so every approver looked distinct: a subject could enrol its own key as
    its approver. Keys are now read with `decode_public_key` (Multikey or
    JWK); a method with no key (a ConditionalProof2022) is skipped, and one
    whose key cannot be read fails closed.
  - Member rotation verified the old DID's signature as a did:key only, so a
    member who had rotated onto did:webvh, did:scid or did:webs could never
    rotate again. Both signatures now go through one per-method verifier
    (VTI-MEM-041).
  - SIOP id_token login read only `publicKeyMultibase`; it now reads a JWK too,
    keeping the Ed25519 codec check (an X25519 JWK is refused).

  Left as they are, by the spec: node identities (VTI-KEY-001), client
  bootstrap and ephemeral keys (VTI-KEY-002), key-role identities
  (VTI-KEY-173), and foreign protocols (swiyu, BBS).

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



## [0.61.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.60.0...vti-common-v0.61.0) — 2026-11-05


### Added

- **vti-common**: Host sessions send Trust Tasks and await their answers ([#2465](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2465))

* feat(vti-common): host sessions send Trust Tasks and await their answers (host_session::Requester)

  A host service reached through its own mediator session (the witness, the
  ballot box, and now the VTN) could only answer. `IdentitySession::with_requester`
  hands it a `Requester` that sends a signed Trust Task document to a DID over
  DIDComm, authcrypted as the identity in the binding envelope, and waits for the
  answer. The waiter is registered under the request document's `id` before the
  send. An inbound envelope completes it when its DIDComm `thid` or its document's
  `threadId` names that id and it comes from the DID the request went to; it is
  then not dispatched to the `Responder`. A send is "handed to the mediator",
  never "delivered": no answer within the window is `RequestError::Timeout`, and
  no live session is `NotConnected`. DIDComm only; TSP requests are not sent yet.



## [0.60.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.59.0...vti-common-v0.60.0) — 2026-11-05


### Added

- **boards**: Appoint a board's facilitators (VTI-BRD-090 – 093) ([#2459](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2459))

Serves vtc/boards/facilitators/{add,remove,list}/0.1. Any facilitator of a board
  appoints an active member to facilitate it: a resource grant of vtc.boards.manage
  at board:<boardId> on the member's own entry, beside their role, delegated by and
  bounded to the signer's own holding, so a member with no administrative role can
  run one board and nothing else. A facilitator steps down; only a holder of
  vtc.boards.manage unqualified ends someone else's appointment. When the appointer
  departs or stops facilitating the board, the appointment goes to an
  acl.grants.review item (boardGrants) and is withdrawn on decline or at the
  deadline; deleting the board withdraws every appointment to it. Every change is
  audited as BoardChanged by entry, never DID.

  The grant/review/withdraw machinery of group managers moves to
  acl::appointment and now serves both kinds; ResourceGrant::confers answers
  vtc.boards.manage for the exact board only.



## [0.59.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.58.0...vti-common-v0.59.0) — 2026-11-05


## [0.58.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.57.0...vti-common-v0.58.0) — 2026-11-04


## [0.57.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.56.0...vti-common-v0.57.0) — 2026-11-04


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



## [0.56.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.55.0...vti-common-v0.56.0) — 2026-11-04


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

- **vtc-service**: Community boards — members propose ideas and leave notes, each accepted idea is its own election (VTI-BRD-001 – VTI-BRD-080) ([#2420](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2420))

* build(vti-specs-vtc): pin vtc/boards/*/0.1

  The thirteen Community Boards tasks (VTI-BRD-001 – VTI-BRD-080): create, update, list and show a board; propose, update, withdraw, decide and select ideas; add, list, withdraw and hide notes. Resolved against a local build of dtgwg-trust-tasks-tf feat/vtc-boards — re-pin against trusttasks.org once that publishes.



### Fixed

- **vtc,voting**: Recover a TSP relationship the peer forgot ([#2427](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2427))

A ballot box restarted under a live community stopped answering it: the
  voting service kept TSP relationships in memory, so after a restart (or
  a reconnect, which builds a fresh ATM) it held none with the community
  and, by TSP §7.2.2, dropped every frame unanswered. The VTC's durable
  half still read "related", so it never re-invited, and every election
  registration timed out for good.

  Both halves are fixed:

  - vtc-service: `PeerTasks::exchange` resets the TSP relationship on a
    reply timeout (D4 of tsp-relationship-recovery.md, as the registry
    client already does), so the caller's next attempt re-forms it through
    `send_reestablishing`. Repair only; the caller's backoff stays the one
    retry owner.
  - vti-common: `IdentitySession::with_relationship_store` lets a host
    service keep its relationships in a durable store.
  - vti-voting-service: keeps them in `data_dir/store` (`tsp_relationships`)
    and runs the store's maintenance loop once per process.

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



## [0.55.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.54.0...vti-common-v0.55.0) — 2026-11-03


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

- **vtc**: A community's side of Verifiable Trust Network membership ([#2399](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2399))

* feat(vti-specs-vtc): pin vtc/networks/* 0.1

  list, show, join, repudiate, leave, groups/register, notice and evidence
  (trustoverip/dtgwg-trust-tasks-tf#1014): a community's side of
  Verifiable Trust Network membership.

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

- **store**: A templated test store copies the template's empty directories too ([#2388](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2388))


## [0.54.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.53.1...vti-common-v0.54.0) — 2026-11-02


### Added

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



## [0.53.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.53.0...vti-common-v0.53.1) — 2026-11-01


### Added

- **voting-service**: GET /health and /health/ready ([#2366](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2366))

The voting service served only `POST /trust-tasks`, so an operator had
  no health path, and nothing showed whether the mediator session —
  how communities register, close and cancel elections — was up.

  - `vti_common::host_session::supervise_reporting`: `supervise`, also
    reporting on a `watch` whether the identity is reachable through its
    mediator. True only while a session is served and its socket reports
    `ConnState::Connected`; false again on a socket drop, a lost session,
    or return. Driven by the transport's own state, never latched (R6.2).
    `supervise` is unchanged and delegates to it.
  - `GET /health`: always 200 while serving, with `messaging` in the body.
    For a proxy's upstream check: casts arrive over HTTPS and keep working
    while the mediator is away, so this never pulls the cast door.
  - `GET /health/ready`: 200 only while the mediator session is connected,
    503 otherwise (and always without an `[identity]`). For alerting.



## [0.53.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.52.0...vti-common-v0.53.0) — 2026-10-30


## [0.52.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.51.0...vti-common-v0.52.0) — 2026-10-30


### Added

- **vtc**: Move a community role with vtc/members/role/set/0.1 and stop serving acl/change-role/0.1 ([#2347](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2347))

* feat(vtc)!: move a community role with vtc/members/role/set/0.1 and stop serving acl/change-role/0.1

  The community-role move (member, moderator, issuer, admin, custom roles) is
  now `vtc/members/role/set/0.1`; `acl/change-role/0.1` is no longer served,
  sent or pinned. `acl/change-role/0.2` still moves the administrative role.

  The handler makes the specification's checks 1-7 in order, each with its
  declared code: vtc.roles.assign (permissionDenied), no self-move in either
  direction (VTI-OPS-050, VTI-ACL-052), notFound, roleNotRecognized
  (details.offendingRole) / roleNotAssignable (`application` onto or off),
  stateMismatch (details.currentRole), the requester covering the entry
  (VTI-ACL-050), and fromRole == toRole answered `changed: false` with no
  gesture and no write (SPEC 7.2).

  The role-change ceremony carries items 8-18: authority follows the role
  only where it is exactly the one the current role implies;
  delegationExceedsGranter (axes); lastRoleAssigner checked before the policy
  and again under the write's lock (VTI-APV-009); the policy sees whether the
  move confers or withdraws authority and may not choose a different role
  (deniedByPolicy); the bound step-up and parked consent (VTI-OPS-051,
  VTI-APV-018/019); the compare-and-swap re-checked under LAST_ADMIN_LOCK
  (item 14); the role credential returned as roleVac; and a new
  CommunityRoleSet audit event (from/to, authority before/after, approval,
  action id, reason).

  The response is the generated type: subject, role, previousRole, changed,
  approval, entry (AclEntry 0.2) and roleVac. vtc-client's acl_change_role
  becomes members_role_set; `cnm access change-role` and the admin console
  send the new task. Approver summary templates are added for the new task
  (server and console pins); the 0.1 templates stay for history.

- **auth**: Answer step-ups with auth/step-up/approve-response/0.7, and stop serving 0.4 and 0.6 ([#2346](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2346))

Every step-up answer moves to approve-response 0.7
  (trustoverip/dtgwg-trust-tasks-tf#983). A user-verified WebAuthn assertion
  by the approver's own registered passkey is evidence on its own, so the admin
  console answers unsigned. A delegated key's proof never counts as the
  approver's. A didSigned or approverSigned answer, and every denial, still
  needs the approver's own proof.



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

- **vtc**: Approve-response 0.4 only for the console's unsigned answer; drop the unused acl/revoke 0.1 OpenAPI wrapper ([#2333](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2333))

The superseded auth/acl Trust Task versions, narrowed to what still needs
  them.

  auth/step-up/approve-response/0.4 (superseded by 0.6). The VTC now hears 0.4
  only as the admin console's unsigned session-passkey answer. Every signed
  answer — a member's step-up passkey beside their own proof, a refusal, a
  wallet's approver statement — is 0.6, and a signed 0.4 is refused with a
  pointer to 0.6. The 0.4 document is checked against 0.4's schema and then
  handled as the 0.6 payload it is wire-identical to, so
  `bound_step_up::approve` and everything past the door read 0.6 only. The
  console's Decline now sends 0.6.

  0.4 itself stays: approve-response 0.5 onward require the approver's own
  assertionMethod proof, and the console holds only a delegated key, which
  auth/signing-key/enroll/0.2 item 7 refuses as an approver's attestation. The
  console's unsigned answer has no successor in the specification yet.

  acl/change-role/0.1 (superseded by 0.2) stays as the community-role door,
  as #2323 kept it: 0.2 moves an AclEntry 0.2's administrative role, and the
  community role (member <-> admin, role-VAC re-mint, promotion serialisation)
  has no 0.2 task. Its uses now carry a per-item #[allow(deprecated)] naming
  that gap.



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



## [0.51.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.50.0...vti-common-v0.51.0) — 2026-10-28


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

- **git-ns**: Serve and send only the current git-ns/* versions ([#2314](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2314))

trust-tasks-rs 0.35 deprecates every superseded Trust Task version and
  withdraws each about 90 days later. Every current git-ns version is already
  in 0.35, so the VTC moves to it and stops serving the old ones (refused
  `unsupportedVersion`).

  Served now, at the current version only:
  - git-ns/namespace/bind 0.2 (from 0.1), namespace/reseat 0.4 (from 0.3)
  - git-ns/repo/adopt 0.3, repo/archive 0.3, repo/transfer 0.3 (from 0.1),
    repo/create 0.4 (from 0.3)
  - git-ns/right/grant 0.4 and right/revoke 0.4 (from 0.3),
    right/break-glass 0.2 and right/ratify 0.2 (from 0.1)
  - git-ns/drift/resolve 0.4 (from 0.1 revert-only and 0.3)
  - git-ns/roles/reproject 0.2 (from 0.1)
  - git-ns/view 0.6 (from 0.1, 0.2, 0.4 and 0.5): one handler for the member's
    view and `scope: administrator`
  - the administrator's reads: namespace/list 0.2, repo/list 0.2,
    right/list 0.3, right/issued-by-departed 0.3, bridge/job/list 0.4 (from
    0.1 and 0.2), projection/show 0.3, account/list 0.2, activity/list 0.3
  - git-ns/right/break-glass-notice is sent at 0.2 (from 0.1)

  On the wire: a record's `breakGlass.at` is `recordedAt`
  (git-ns/_shared/0.6), a break-glass notice's `at` is `occurredAt`, an
  activity item's `at` is `occurredAt`, and a repository's `lastCheck.at` is
  `concludedAt`. Ratifying names `breakGlassAt` as before, read from
  `breakGlass.recordedAt`.

  Nested repository paths (git-ns/_shared/0.6): a repository resource is
  `<forge-host>/<owner>/<repo-path>` with 1 to 21 path segments of up to 255
  characters, so `gitlab.com/acme/platform/tools/cli` is one repository of the
  namespace `gitlab.com/acme`. A repository contains only itself: a right on
  `gitlab.com/acme/platform` is no right on `gitlab.com/acme/platform/tools/cli`.

  The bridge's own tasks keep their older versions beside the current ones,
  because the released bridge (OpenVTC/verifiable-git-infrastructure
  `vgi-bridge` v0.25.0) still speaks only them: it sends `git-ns/bridge/event`
  0.3 by default (0.1, 0.2 or 0.4 as configured) and `git-ns/bridge/result`
  0.1, and takes `git-ns/bridge/job` 0.4 and 0.5. So the VTC now accepts
  bridge/event 0.1 to 0.5 and bridge/result 0.1 and 0.2, and sends each job
  as the newest bridge/job version the bridge lists in `trust-task-discovery`
  — 0.6, else 0.5, else 0.4 — and a job naming a repository only 0.6 can
  carry to no bridge without 0.6 (bridge/job 0.6, *Changes from 0.5*). Those
  older bridge versions go once a bridge release speaking the current ones is
  deployed.

  One divergence kept, not introduced here: git-ns/drift/resolve 0.3 and 0.4
  read an unreported role map as the default one; this VTC still refuses an
  adopt with `git-ns:roleMapUnknown` until the bridge reports its map,
  failing closed.

  Clients move with it: the admin console (Repos plugin, member portal,
  openapi.json and wire.ts regenerated, list-limits.json), `cnm git`, and
  vtc-client, whose `git_ns_view` now takes `administrator` and `break_glass`
  and replaces `git_ns_view_v2`, `git_ns_view_v4` and `git_ns_view_v5`;
  `git_ns_drift_resolve` (0.4) replaces `git_ns_drift_resolve_v3` and the
  deprecated 0.1 form, and `GIT_NS_DRIFT_RESOLVE_TYPE` replaces
  `GIT_NS_DRIFT_RESOLVE_V3_TYPE`. vta_sdk::openapi's `GitNsView01*` wrappers
  are `GitNsView06*`.

- **vtc**: Serve only the current vtc/rooms, storage, groups, directory, registry and relationships tasks ([#2308](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2308))

trust-tasks-rs 0.35 deprecates every superseded Trust Task version and
  withdraws each about 90 days later. Every current version below is already
  in 0.34, so the VTC moves to it now and stops serving the old one.

  Served now (old versions refused `unsupportedVersion`):
  - vtc/directory/entries/list 0.2, vtc/directory/export 0.2,
    vtc/directory/notes/list 0.2 (from 0.1)
  - vtc/groups/list, vtc/groups/members/list, vtc/groups/requests/list 0.2
    (from 0.1)
  - vtc/registry/records/list 0.2, vtc/registry/sync-jobs/list 0.2,
    vtc/registry/sync-jobs/retry 0.2 (from 0.1)
  - vtc/relationships/list 0.3 (from 0.2), vtc/relationships/revoke 0.2
    (from 0.1)
  - vtc/rooms/community/create 0.4 (from 0.1-0.3), get 0.3 and list 0.3
    (from 0.1-0.2), update 0.3 (from 0.1-0.2), members/remove 0.2 (from 0.1)
  - vtc/rooms/get 0.3 (from 0.1-0.2), vtc/rooms/list 0.2 (from 0.1)
  - vtc/storage/configs/get and list 0.2 (from 0.1)

  On the wire: a paged response's `nextCursor` is absent on the last page,
  never null; a hosted room's `createdAt`, `updatedAt` and `epochExpiresAt`
  are RFC 3339 strings (vtc/_shared/0.3/room-storage); sync-jobs/retry
  reports an in-flight job `inFlight` (was `notFailed`). A community room is
  always created with its profile written into it, and a removal always
  withdraws the member at an open or attributed room's host.

  Clients move with it: the admin console (openapi.json and wire.ts
  regenerated), vtc-client, and `cnm rooms`, which no longer falls back to
  older versions and tells the operator to upgrade a VTC that does not
  serve the current one. vta_sdk::openapi drops the superseded wrappers.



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



## [0.50.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.49.0...vti-common-v0.50.0) — 2026-10-27


### Added

- **vtc**: Serve the current vtc/auth, list, manifest and resend versions only ([#2298](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2298))

The VTC stops serving superseded Trust Task versions in the vtc/auth,
  join-requests, members, endorsements, endorsement-types and vetting
  families, and every in-repo sender (admin console, member portal,
  vtc-client, cnm-cli) moves to the current version:

  - vtc/auth/admin-session 0.1 -> 0.2: `expiresAt` is an RFC 3339
    date-time, not Unix seconds.
  - vtc/auth/recognise/challenge 0.1 -> 0.2: `expiresAt` RFC 3339.
  - vtc/auth/recognise 0.2 -> 0.3: `data.accessExpiresAt` RFC 3339.
  - vtc/{members,join-requests,endorsements,endorsement-types}/list
    0.1 -> 0.2: `nextCursor` is absent on the last page, never `null`.
    Fixed at the cause: `vti_common::pagination::Paginated` now omits a
    `None` cursor (no list schema requires the member, so 0.1 lists
    still conform).
  - vtc/join-requests/manifest: 0.3 no longer served (0.4 only); the
    0.2/0.3 generated vocabulary types (VettingRequirements,
    CommunityBranding, RequestedAttribute, Criterion) are replaced by
    0.4's throughout, including vta_sdk::openapi wrappers
    (JoinManifest04*), vtc-client and cnm-cli.
  - vtc/vetting/vetters/resend 0.1 no longer served (0.2 only);
    VETTING_VETTER_RESEND_TYPE now names 0.2 and the *_0_2_* constants
    are removed. A non-administrator naming `memberDid` is refused
    permissionDenied (0.2 Conformance item 2).

  vtc/install/claim/{start,finish} 0.2 is deliberately left served: 0.3
  is a different ceremony (claim under a DID the founder already holds,
  with a step-up approver), and its own specification says "a passkey
  install keeps using 0.2". Retiring 0.2 would remove passkey install.

  admin-ui openapi.json and wire.ts regenerated.



## [0.49.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.48.0...vti-common-v0.49.0) — 2026-10-26


### Added

- **vta**: Did:scid:vh:1 identities, create/1.2, and VTA/VTC presentation config ([#2257](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2257))

* feat(vta-sdk): did:scid:vh:1 identity rules and did:scid secret kids (VTI-KEY-160 to VTI-KEY-164)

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

- **vtc**: Move a room's files to another storage config (rooms/storage/migrate) ([#2261](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2261))

Serves vtc/rooms/storage/migrate/0.1 (data-rooms-files.md §7.3, phase P10):
  a holder of vtc.rooms.admin moves a hosted room's existing blobs onto the
  storage config it is assigned to. Each blob is copied, read back from the
  target and checked against every chunk digest and the whole-blob digest of its
  committed manifest, and only then switched; the old copy is deleted by the
  collection pass after the orphan grace window. No key is involved and readers
  notice nothing.

  The engine is vti_rooms::blobs::migrate, shared host code over the blob index:

  - the switch is one atomic store batch (entry, the old copy's `moved:` row,
    counters, plan row, migration record), applied only while the blob's entry
    is byte-for-byte what it was when the copy began; a blob orphaned,
    collected or rewritten meanwhile is skipped and its copy discarded;
  - the bytes to move are reserved on the target (and the host's storage) at
    start, so capacityExceeded is answered before anything is copied; each
    switch converts its reservation, and the old copy keeps counting against
    its config until it is actually deleted (§6.1), so a draining config does
    not retire early (ConfigHoldings counts pending old copies);
  - a pending old copy of the same blob on the target is reclaimed under the
    lock before the copy is written, so collection never deletes what a switch
    is about to name;
  - progress is persisted (record, plan rows, blob in flight and its copy), so
    a restart resumes; tests stop a step after choosing, copying and verifying
    and check the blob stays readable and the end state is exact.

  vtc-service runs one migration at a time (rooms::migration), the one retry
  owner: capped exponential backoff with full jitter on a failed copy, then
  `paused` after eight in a row. Re-issuing the task resumes a paused migration
  without parking again, and a running or paused one is always the answer
  (item 5). A copy that does not verify is `failed` (item 3). A new migration is
  parked as Act::ChangeStorage (kind rooms.storage.migrate, template pinned in
  the server and the console); single-administrator mode waives it as for
  assign. A room with nothing to move completes at once and parks nothing
  (item 7). Each start, resume, completion, pause and failure is a
  RoomStorageChanged audit row with the requester, approvers, room, configs and
  reason (item 8). A store error kept or audited is scrubbed of URL queries and
  long tokens.

  vtc/rooms/get reports storage.migration; the rooms live-channel fingerprint
  includes each migration's state, and the console polls a running one. A
  restored backup brings a running migration back paused; the blob in flight is
  verified again on resume. New optional config: [rooms.files]
  migration_max_bytes_per_second (default 8 MiB/s), which a request's
  maxBytesPerSecond can only lower.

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

- **vtc**: Group grants — capabilities a group provisions onto its members' entries (VTI-DIR-100 – 102) ([#2236](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2236))

The first half of grant and role bindings (P5): the access-control model and
  its one writer. `vtc/groups/bindings/add` still refuses a grants or role
  binding `kindNotServed`; the tasks that take the consent such a binding needs
  (VTI-DIR-104) follow, so nothing here can be reached from the wire yet.

  - `VtcAclEntry.groupGrants` (`acl::group_grant`): one row per capability and
    binding, naming the group as its source and the binding's delegator
    (VTI-ACL-072). Two groups conferring a capability make two rows, so it goes
    only when its last source does (VTI-DIR-101).
  - `VtcAclEntry::can` reads the rows beside the role. A row counts only inside
    the ceiling of the member's administrative role, and only while the entry may
    act — at every read, so narrowing the role inerts it at once (VTI-DIR-102,
    VTI-DIR-105). Rows confer nothing to approve (VTI-ACL-040).
  - `VtcAclEntry::conferring` counts the rows, and `newly_conferred` /
    `lost_conferring` read it: a role change that brings a group's grant into
    force is a conferral the role change's own consent sees (VTI-APV-018).
  - `groups::authority::provision` makes one entry's rows what its groups say:
    every capability of an active grants or role binding of a closed group the
    subject is a member of, that the binding's delegator holds **other than
    through a group** — a group cannot manufacture a capability nobody behind it
    held, or keep alive one its binder gave themselves through it. Under the
    git-namespace write lock; the binding reconciler runs it for every affected
    entry each pass. A suspended member keeps their rows.
  - `acl/*` writes keep the rows as stored, as they keep resource grants; the
    entry's `ext["org.openvtc"].groupGrants` shows each with its group and
    whether it is in effect. A key rotation re-points rows and bindings.
  - `AuditEvent::GroupGrantsChanged` records each change by reference: group,
    binding, member entry, capabilities.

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

- **vtc**: Community group membership — vtc/groups/members/{add,remove,list}, join, leave, requests/{list,decide}, and each member's group credential ([#2216](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2216))

Membership for static groups (design §9), built on the group lifecycle.

  - members/add and members/remove are for the group's managers; members/list
    is for whoever the group shows its members to.
  - join and leave are for an active member, for themselves: `open` joins where
    the `groups` policy allows, and `request` records a request. requests/list
    and requests/decide are for managers, and nobody decides their own request.
    An approval re-checks that the requester is still an active member and the
    group still takes requests.
  - Where the group issues credentials, admitting a member first has the
    community's VTA sign, as the group's DID through `keys/sign-document`, a DTG
    `MembershipCredential` to the member's membership DID. It is offered with
    the group's authority credential on the credential-exchange path, and only
    then is the membership recorded. A VTA that does not answer or refuses
    records nothing. There is no status list per group (VTI-CRD-014): expiry is
    the revocation.
  - members/list projects each member's fields exactly as
    `vtc/directory/entries/show` does for the caller. Pending members go only to
    managers, and `credentialValidUntil` only to the member and managers. A
    request's note goes to managers only, and a declined requester never sees
    the reason. Every list cursor is bound to its caller and filters.
  - The directory's `groups` audience now counts the groups both belong to
    whose member list the viewer may see, so a group hiding its members never
    reveals them through somebody's card. Groups now fill `Viewer.groups` and
    `Subject.groups`.
  - Departure ends every membership and withdraws pending requests, before the
    card's own departure. Deleting a group withdraws its pending requests.
  - The member portal's sign-in key may sign `vtc/groups` as the member
    (`signingScope`).
  - New `GroupMembershipChanged` audit event, by reference only.

  Four more declared codes are baselined until dynamic groups or authority
  bindings exist, raising the error-code census ceiling from 11 to 15:
  `members/add:dynamicGroup`, `members/add:exceedsRoleCeiling`,
  `members/remove:dynamicGroup` and `leave:alreadyOptedOut`.

- **vtc**: Community groups — vtc/groups/{create,update,delete,list,show}/0.1, each group with its own VTA-held identity ([#2215](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2215))

* build: trust-tasks-rs 0.32.3, which carries the vtc/groups/* family (trust-tasks-tf #831, #833)

- **vtc**: Administrators' notes and the directory export — vtc/directory/notes/{append,list,export}, vtc/directory/export (VTI-DIR-030 – 033) ([#2203](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2203))

Administrators can keep notes about a member and export the directory, as the
  member-directory design's P4 sets out.

  Notes (`directory::notes`) are kept apart from cards and never reach a card or
  any projection (VTI-DIR-030). They are append-only: a redaction is a later note
  naming the one it withdraws, and a redacted note's text is withheld from every
  later read (VTI-DIR-031). A new capability, `vtc.directory.notes`, sits in the
  community-admin ceiling only. Each append, list and export is audited
  (`DirectoryNoteAccessed`) before it answers, by reference and never by text. A
  departed member's notes are purged with their card under `Disposition::Purge`,
  and otherwise kept for the retention period and then erased by the directory
  sweeper.

  `notes/export` gives a member's notes back to them whole. It takes an
  operation-bound step-up and is audited `Critical` (`DirectoryExported`,
  VTI-DIR-032). `vtc/directory/export` (`vtc.directory.admin`) pages every entry
  as JSContact, using the external card's fixed mapping over every field. The
  step-up is taken on the first page, the cursor is bound to the caller, and the
  export is audited once, `Critical`, with its count (VTI-DIR-033).

  The console gains a notes card on the member page and an export on the
  directory's Entries tab. Disclosure now states `adminNotes: true`.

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

- **vtc**: Directory pictures and external cards — images/upload, images/get, card/publish, card/public (VTI-DIR-046, VTI-DIR-120) ([#2199](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2199))

Members can now put a picture on their directory card, and publish their card beyond the community as a card they signed themselves (trust-tasks-tf #826, #827, #830).

  Pictures (`directory::images`):
  - `images/upload` stores the community's own encoding, never the bytes it was sent. It decodes the picture, applies its orientation, scales it to at most 512 px and encodes it afresh, so no metadata block survives and the digest links nothing across communities (VTI-DIR-051).
  - It reads PNG, JPEG and WebP through the `image` crate, pure Rust, with decode limits. A picture that claims more pixels than are decoded is `tooLarge` (tf #829).
  - An upload belongs to its writer: a member's entry, or the directory's administrators. `card/update` and `card/assert` accept only a picture the writer uploaded, or the one the field already holds, so a digest seen on another card never puts that picture on yours.
  - An upload no card takes up within 24 hours is erased, and so is a picture no card holds any longer.
  - `images/get` projects the entry for its caller exactly as `entries/show` does. A caller the directory does not answer is the public, answered only a picture on a published external card. Every refusal is the same `notFound`.

  External cards (`directory::external`):
  - `card/publish` accepts a JSContact card only when it is exactly the member's public values in the fixed mapping and names their membership DID as `issuer`. It must be signed by that DID for `assertionMethod`. A delegated portal key never publishes, and the member needs registry-publication consent.
  - The card is stored exactly as received and served by `card/public` to anyone, signed or not.
  - `cardDigest` covers the card with its proof. `dtg_credentials::digest_multibase_json` strips the proof, so it is not used here.
  - The recognition record carries `context.directoryCard` (purpose, entry, digest, `readWith`). The syncer reads the card at dispatch time, and the audit tail queues a re-publication on every publication and withdrawal.
  - A card is never served stale. Every serving path reconciles it against the member's current public values first; a changed value withdraws it to `awaitingSignature`. Card writes, field changes and the hourly directory pass reconcile too, so a policy change or a suspension is caught, and the pass re-queues a recognition record whose pointer is wrong.
  - Withdrawal stops serving and erases at once, then removes the pointer. It happens when the member turns `external` off, when they withdraw registry consent (`members/update`), and before anything else at departure (VTI-DIR-120).
  - `[directory] external_cards` (default true) lets an operator turn publication off. The disclosure statement reads it together with the dispatch table.
  - The default `directory` policy gains a route for the one public question, what an external card may carry. A shipped default without that route is replaced at boot while it is still the workspace's own row.

  Member portal:
  - Members choose a picture on Your card; the portal scales it down in the browser before sending.
  - Other members' pictures are shown only once their bytes match the digest the card names.
  - The portal shows where an external card stands and offers Stop publishing.
  - Fixed: saving Your card used to send `external: false` unconditionally. It would have withdrawn a published card on every save; it now sends the card's own value.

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

- **vtc**: Audit every document the portal's sign-in key signs as the member, naming the key and the grant ([#2249](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2249))

* fix(vtc): audit every document the portal's sign-in key signs as the member, naming the key and the grant

  `auth/oob/grant/0.2` consumer item 7: the VTC MUST audit every document
  accepted under a portal sign-in delegation against the member, naming the
  starter key as the acting credential and the grant `id` as the authority.
  Nothing did — the directory, groups and git-ns paths resolved the member
  through `delegation::member_for` and wrote no row, and the delegation did
  not keep the grant's id.

  - The delegation records the grant's `id` at `redeem` (`Delegation.grant_id`).
  - `delegation::accept` resolves the member and writes
    `AuditEvent::MemberPortalKeyUsed` (`member`, `startKey`, `grantId`,
    `taskType`, `documentId`) before the document takes effect. Without an
    audit writer, or when the row cannot be written, the document is refused
    — a delegated document is never unaudited.
  - The three acceptance sites — the directory and groups tasks and git-ns's
    `reader_as` — call `accept`. The admission budget and the size gate keep
    `member_for`: they only ask whether a key stands for a member and accept
    nothing, so they audit nothing.

  `AuditEvent` is `#[non_exhaustive]`, so the new variant is additive.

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



## [0.48.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.47.0...vti-common-v0.48.0) — 2026-10-18


## [0.47.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.46.0...vti-common-v0.47.0) — 2026-10-18


### Added

- **vtc**: Runtime community themes — a checked stylesheet editor, built-in themes, a no-write preview, and decisions the theme cannot reach ([#2181](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2181))

* feat(vtc-admin-ui): community themes — built-in themes, a checked stylesheet editor, and a preview of the console and portal that writes nothing

  The browser half of vtc/community/theme/* (trustoverip/dtgwg-trust-tasks-tf#811);
  storing a theme for the community follows once the tasks reach the daemon.

  Theme card (Community profile page):
  - Six built-in themes (Default, Forest, Ocean, Slate, Sunset, High contrast),
    upload a .css, edit in place, download.
  - Checked against the theme profile (P1-P8) as you type; the first thing
    outside it is named by line, column and profile item.

  Theme profile checker (lib/theme-profile.ts):
  - Tokens on :root (light/dark, prefers-color-scheme media only); on elements,
    colours, gradients, bounded borders/radius, fonts, bounded letter-spacing.
    No url()/@import/@font-face, no !important, no escapes or `<`, nothing that
    moves, sizes, hides, overlays or adds content.
  - theme-profile.vectors.json: the cases the community's own checker must
    answer identically. Vitest is told to load the theme .css files whole;
    it empties ?raw stylesheets otherwise, which made every built-in pass
    vacuously.

  Theme preview (lib/theme-preview.ts), opened in a new tab from the card and
  following the draft live:
  - The console sends reads only: at both seams every request leaves through
    (lib/api.ts request + postDocument), a document goes only when its task is
    a read and a plain request only when it is a GET. Default-deny; anything
    else is refused before it is sent and the preview bar says nothing changed.
    Wallet and portal sign-in paths are guarded the same way.
  - No third-party plugin loads in a preview: it could write past the guard.
  - The member portal answers its own routes from a sample member (signed-in
    home or sign-in page, switched from the bar), so an administrator who is
    not a member can preview it; public reads are real; rooms never reach the
    member's wallet.
  - The preview bar is drawn in its own shadow tree with literal colours, so
    the theme under preview cannot restyle the notice that nothing is saved
    (theme/show client items 2 and 4).

- **vtc**: Community-room details administrators can see, edit and track (trust-tasks-tf #805) ([#2170](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2170))

* build: raise the trust-tasks-rs floor to 0.31.14 (trust-tasks-tf #805)

  0.31.14 carries vtc/rooms/community/update/0.1, the 0.2 community-room
  create/get/list and vtc/rooms/offers/list/0.2.



## [0.46.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.45.0...vti-common-v0.46.0) — 2026-10-16


### Added

- **witness**: Witness 0.2 — the member presentation and personhood outcome evidence as spec members, and vta/witness/list ([#1068](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1068)) ([#2147](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2147))

* feat(witness)!: witness 0.2 — the member presentation and personhood outcome evidence as spec members ([#1068](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1068))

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

- **vtc**: Community-owned data rooms — the community's VTA as key holder (vtc/rooms/community/*, vtc/rooms/offers/*) ([#2141](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2141))

* feat(vtc): community-owned data rooms — vtc/rooms/community/* and vtc/rooms/offers/*, the community's VTA as key holder

  P13 of data-rooms-files.md §8.4 (trust-tasks-tf #768, trust-tasks-rs 0.31.2).
  The community owns and hosts the room; its own VTA mints the room's DID from
  the `room` template, founds the group, issues and vaults the community's own
  VMC + admin VAC, and issues members' VIC/VMC/VAC, over vta_link, signed as the
  VTC's DID (a persona the VTA holds in `[rooms.community] context`). The VTC
  holds no room key and never falls back to one (noKeyHolder).

  - vtc.rooms.manage capability (community-admin ceiling), distinct from
    vtc.rooms.admin.
  - Optional [rooms.community] (absent = off; the list answer says what to add).
  - community_rooms keyspace (backed up): the owner's record, never read on the
    host path (I5).
  - Remote first: create stores the room only after mint/group/credentials; an
    offer, an admission and a removal are recorded only after the VTA answered.
  - Creates, adds and removes take the requester's bound step-up and are
    audited (AuditEvent::CommunityRoomChanged); no Welcome, KeyPackage or
    credential is logged or audited.
  - Serverless room identities are served at /room-dids/<id>/did.jsonl.
  - rooms policy input gains room.communityOwned; the shipped default allows
    community-owned open/attributed rooms, and a VTC still on the earlier
    shipped default is upgraded at boot (an operator's own policy untouched).
  - Integration tests against a stand-in VTA signing real DTG credentials,
    including a record written and read on the host path with the offered
    credentials; every declared code witnessed in the error-code census.



### Fixed

- **vta-sdk**: A presign part carries uploadId only when one of its operations needs it ([#2134](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2134))

`external/credentials/issue/0.3` Conformance item 4 has a batch name
  `uploadId` exactly when an operation acts on an existing multipart upload
  (`upload-part`, `list-parts`, `complete-multipart`, `abort-multipart`).
  `VtaClient::external_credentials_issue_presign` split a batch refused
  `responseTooLarge` but copied the batch's `uploadId` onto every part, so
  splitting the checks-and-completion batch of consumer item 4 sent a lone
  `head` with `uploadId` and the VTA refused it `invalidBatch`
  (`vta_external::batch::check_batch`). Each part now keeps `uploadId` only
  when one of its operations needs it, as consumer item 5 says (clarified in
  dtgwg-trust-tasks-tf#783).

  The VTC's rooms presigner (`vtc-service` `rooms::vta_storage`) builds each
  part itself and had the same flaw, also reachable through the 64-operation
  chunking in `vti_common::blob_store::presigned`; `batch_request` now names
  `uploadId` only when an operation needs it, via the new
  `StorageOp::needs_upload_id`.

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



## [0.45.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.44.0...vti-common-v0.45.0) — 2026-10-15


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

- **rooms**: Rooms/blobs 0.2 — the single-use upload key, and reads straight from storage (trust-tasks-tf #771) ([#2108](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2108))

* build(deps): trust-tasks-rs 0.31.4 floor — rooms/blobs 0.2 and rooms/keys/act (trust-tasks-tf #771)

- **store**: Conditional atomic batches across local and vsock backends ([#2106](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2106))
- **vtc**: Room usage, room detail and limit overrides — vtc/rooms/{get,usage,limits/set} and rooms/usage ([#2077](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2077))

P9 part 2 (docs/05-design-notes/data-rooms-files.md §6.2–6.3, §8.1): the host
  tasks the console's room detail and Usage pages read, over the history and
  overrides #2073 put in vti-rooms.

  vtc/rooms/get (vtc.rooms.admin): one room's host record, assigned config and
  every earlier config still holding its blobs, effective limits with each scope's
  source and the host ceiling, usage and orphans, the ten largest blobs by size
  only, and on rooms that are not private a count of members with files — never
  their DIDs (item 5).

  vtc/rooms/usage (vtc.rooms.admin): rows grouped by room, member, storage config
  or day, filtered by room, member, config and an inclusive date range (default
  the last 30 days; invalidRange past 400 days, inverted, or before the oldest
  kept day), sorted, and paged by a cursor bound to its query (invalidCursor
  otherwise). Member figures only on rooms that are not private
  (memberUsageUnavailable when one is named). Activity by config is attributed to
  each room's current assignment.

  vtc/rooms/limits/set (vtc.rooms.admin): an override for the room, its members by
  default, or one member; refuses aboveCeiling, memberLimitsUnavailable and
  invalidCombination as declared, answers the effective limits, the target scope's
  usage and overLimit, and is audited (new RoomLimitsChanged event: room, target,
  previous, current, reason). Not parked, as the specification says: an allowance
  is reversible and loses nothing.

  rooms/usage (the room owner's read, an admin chain) on both hosts, through
  vti_rooms::blob_tasks::usage: one entry per member holding storage or an
  override, paged; notAvailable on a private room.

  vtc/rooms/list moves to vtc.rooms.admin, as §6.2 says it should: a community can
  hand room hosting to someone who is not a full administrator.

  Both censuses carry the new tasks: conformance witnesses for the three, and
  error-code witnesses for every code they declare.

- **vtc**: Room files in S3 through the community's VTA — one presigned request per object, no storage credential held ([#2063](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2063))

A storage config of kind `s3` with `auth: {mode: vta-account, context,
  account}` (vtc/_shared/0.1 room-storage, dtgwg-trust-tasks-tf#758) keeps
  room files in a bucket whose credential only the community's VTA holds.
  For each object operation the VTC asks its VTA for one presigned request
  (`external/credentials/issue/0.1` against an `s3-static-presign` account):
  one action on one object, prefix `<config prefix>rooms/<hash>/`, for 300
  seconds. The VTA checks the binding, `external-auth-use`, the account's
  state, the scope against its ceiling, the TTL and the rate, audits the
  issuance, and seals the request to this community's X25519 key inside a
  `#response` whose proof is verified as the VTA's before it is read.

  The VTA is reached over the VTC's existing messaging socket (TSP >
  DIDComm, by the VTA's advertised services), so the VTA needs no inbound
  address for this, and the community holds no storage secret at rest.

  - vti-common: `blob_store::presigned` (feature `blob-presigned`) — a
    `BlobStore` over a `Presigner`. Each request is checked before use
    (https, the asked method, a path ending in the object's key); no
    redirects; GETs are reused until shortly before they expire; a put
    streams with Content-Length; a ranged get checks the length returned.
  - vtc-service: one link to the VTA. `vta_link::VtaLink` (#2060's
    `keys/sign-jws` link) now runs on `outbound::PeerTasks`, the
    sign/send/await-verified-reply exchange the git bridge also uses, and
    `rooms::vta_storage::VtaStorage` issues storage credentials over it.
  - storage configs: create/update ask the VTA about the account (a canary
    read under `<prefix>probe/`) and refuse `unknownAccount`, or name the
    member at fault for a scope or TTL the binding cannot cover; the probe
    authenticates through the store's own health check; `credentialState`
    carries the context.
  - Docs: `docs/02-vta/data-rooms.md` setup at the VTA;
    `data-rooms-files.md` P4b.



### Fixed

- **store**: Make VTA/VTC multi-step store writes atomic ([#2109](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2109))

* test(store): expose the local journal sequence number to atomicity tests

- **store**: Order plain writes against batches, read lock-free through snapshots ([#2113](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2113))

Two gaps under `apply_batch`'s guarantee ([#2106](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2106)), on the local store and
  the enclave's vsock store:

  - Plain `insert` / `insert_raw` / `remove` did not take the keyspace
    write lock (local) or the key's lock (vsock), while every multi-step
    operation did. A plain write could therefore land between a batch's
    precondition check and its commit: a `require_unchanged` passes, a
    sign-out removes the row, and the batch writes it back. Plain writes now
    take the same lock; the vsock fallbacks that already hold a key's lock
    use unlocked `put_stored` / `delete_stored`.

  - fjall 3.1's plain reads (`Keyspace::get`, `prefix`, `range`) read at
    `SeqNo::MAX`, and a batch is applied to the memtables item by item before
    its sequence number is published, so a lock-free read could see part of
    a batch: both rows of a move, an index entry without its record. Every
    lock-free read on `LocalKeyspaceHandle` (`get`, `get_raw`,
    `prefix_iter_raw`, `range_from_raw`, `prefix_keys`) now reads through
    `db.snapshot()`, which sees each batch whole or not at all and every
    write that has returned. Reads under the write lock are unchanged: no
    batch on the keyspace can be in flight while it is held.

  Tests, each mutation-checked (3/3 runs fail with the old code):
  - `a_plain_remove_never_lands_inside_a_conditional_batch`
  - `a_reader_never_sees_a_batch_half_applied`
  - `plain_writes_wait_for_the_keyspace_write_lock` (local) and
    `plain_writes_wait_for_the_keys_lock` (vsock).

- **store**: Commit swap and move_if_unchanged as one journal record ([#2104](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2104))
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



## [0.44.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.43.0...vti-common-v0.44.0) — 2026-10-13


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

- **vtc**: Storage configs — where a community keeps its rooms' files, changed only with consent ([#2052](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2052))

Phase P4 (first part) of docs/05-design-notes/data-rooms-files.md §7.



## [0.43.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.42.0...vti-common-v0.43.0) — 2026-10-12


## [0.42.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.41.1...vti-common-v0.42.0) — 2026-10-11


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



## [0.41.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.41.0...vti-common-v0.41.1) — 2026-10-11


### Added

- **vti-common**: Log each TSP reply sent, with its route and timing ([#2032](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2032))


## [0.41.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.40.0...vti-common-v0.41.0) — 2026-10-11


### Added

- **rooms**: Room files on the host — blob store, uploads, downloads and limits ([#2018](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2018))

* feat(common): a BlobStore for room files, with local-directory, S3 and GCS backends

  Room files are a record plus a blob; the blob is the file's ciphertext, held outside the room's keyspaces. vti_common::blob_store is node-neutral, beside backup_transfer, so a standalone room host and a community share one store and one conformance suite (data-rooms-files.md §5.3).

  - BlobStore: put (idempotent on the key), get_range, delete (Deleted | Lapses | Unsupported), health.
  - LocalDirStore: plain files, written via a synced temp file and renamed, owner-only. Always compiled.
  - ObjectStoreBlobs over object_store 0.14: S3-compatible (feature blob-s3) and GCS (feature blob-gcs), credentials from the environment for now. object_store passes cargo deny (advisories, bans, licences, sources).
  - Keys are rooms/<first 32 hex of SHA-256(roomId)>/<blobRef>: the store never learns a room's identifier, and the per-room prefix is what a downscoped credential will name.
  - blob_ref_of_manifest: the BlobRef is the sha2-256 DigestMultibase of the manifest's JCS form, computed by the host.
  - conformance::run, which every backend's own test calls.

- **rooms**: Room files — file keys, STREAM sealing and rooms/keys/file-key ([#2017](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2017))

* feat(rooms): file keys, STREAM sealing and blob manifests in vti-rooms

  Adds vti_rooms::files, the construction rooms/_shared/0.1/blobs.schema.json FileManifest specifies (trust-tasks-tf #739): a per-file key, HKDF-SHA256 over the epoch storage key salted with the fileId and bound to the room and epoch; ChaCha20-Poly1305 STREAM segments whose nonce counts and whose associated data carries the final flag, so truncation, reordering and splicing fail to authenticate; one sealed segment per transfer chunk; the blob manifest and its BlobRef (sha2-256 over JCS); Padmé padding; and streaming sealer and opener that refuse a file whose plaintext digest is not the one its author signed. The manifest and digests build without the mls feature so a host can check them; the keyed half is behind mls with the rest of the member half. SealedRoom gains file_key_for_seal and file_key_for_open, walking the epoch chain as open_record does. Test vectors in vti-rooms/tests/fixtures/file-vectors.json.

- **vtc**: Add a member and make an ACL entry a membership, governed by an admission policy ([#2022](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2022))

* feat(vtc): add a member and make an ACL entry a membership, governed by an admission policy

  Add vtc/members/admit/0.1 (admit a DID directly, without a join request)
  and vtc/members/make-membership/0.1 (give an ACL entry with no member
  record - the bootstrap administrator - the member record and membership
  credentials, leaving the entry untouched). Both are decided by a new
  ceremony purpose, admission (vtc.admission): allow admits, deny refuses,
  refer parks the operation in the action list (Act::DirectAdmission) for
  another holder of vtc.members.manage (VTI-APV-015, VTI-APV-017). Roles
  beyond member take vtc.roles.assign and are bounded by the actor's own
  entry (VTI-ACL-071); admin is never seated this way (VTI-APV-018).

  Wire types are local until the specifications are published; the spine
  enforces their document policy through a local SpecPolicy. ACL entries
  gain ext.org.openvtc.membership so the console can offer the action.
  Audited as MemberAdmittedDirectly. The console gains Add a member and
  Make this a membership. Wallet sign-in declines are now logged with their
  reason and request id; the wire answer stays notAuthorized (T15).

- **vta**: External accounts — short-lived provider credentials with no inbound surface ([#2016](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2016))

* feat(vta): external-accounts capabilities and keyspaces

  Adds the two capabilities the external/* family (trust-tasks-tf #740) gates on: external-accounts-manage, derived by admin alone, and external-auth-use, derived by every role that holds sign (the account's binding, not the role, bounds a consumer). Both are non-additive members of the non-exhaustive Capability enum.

  Registers two keyspaces: external_accounts (settings, bindings, state) in BACKED_UP, and external_secrets (wrapped provider secrets) in EXCLUDED_FROM_BACKUP, so a portable password-protected backup is never a way to take a provider secret away. DID deletion: an account's binding names its consumer, so external_accounts blocks; external_secrets is unrelated.

  The device-binding Capability registry (device/_shared 0.2) does not list the two yet, so device listings carry them under ext until it does.

- **vtc**: Wallet sign-in by trigger link on the operator console's login page ([#2014](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2014))

* feat(vtc): wallet sign-in by trigger link on the operator console's login page

  The console's login page (`/admin/`) gets the `auth/oob/*` key-grant
  sign-in the member portal has, and is rebuilt on the community's sign-in
  look, with a way back to the community's home page.

- **vtc**: Member portal, with wallet sign-in by trigger link ([#2007](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2007))

* feat(vtc): a member portal at /members, and a home page that explains the community

  Members could not sign in anywhere: VTC sign-in admitted administrators only,
  and every session it minted read as an admin session. This adds a member
  portal as a separate application from the console, with the separation
  enforced by the daemon rather than by what each page shows.

  Member portal (`crate::member_portal`, `routes::member_portal`):
  - Only an active member signs in — a live ACL entry that is not expired,
    suspended or an `application` entry, plus a member record that has not been
    removed — checked at challenge (VTI-SES-006/007 via the shared handler), at
    authentication, on every refresh and on every request (VTI-SES-020..022).
  - Sign-in by the browser wallet (SIOPv2 at `<origin>/v1/member/wallet`) or a
    portal passkey only. A passkey is added from the portal after a wallet
    sign-in; adding or removing one requires a wallet-proven session (`amr`
    contains `did`). Audited as the new `MemberPasskeyChanged` event.
  - Tokens carry audience `VTC-member` (`JwtKeys::for_audience`), so console
    extractors refuse them and the portal refuses console tokens.
  - Sessions and passkeys live in their own keyspaces (`member_sessions`,
    `member_passkeys`, excluded from backup), so a member who is also an
    administrator cannot redeem a portal refresh token or passkey at the console.
  - Cookies `vtc_member_session` / `vtc_member_refresh` are `Path=/v1/member`;
    `vtc_member_csrf` is the portal's own double-submit value, and the CSRF gate
    picks the cookie pair by path.
  - The portal is its own Vite bundle (`vite.members.config.ts`), baked by
    build.rs into `$OUT_DIR/member-ui-dist` and served at `/members/`; it loads
    no console code. In subdomain mode it is served on the API host.
  - The sign-in page carries manual install steps for the VTA Wallet extension
    (OpenVTC/vta-browser-plugin).

  Default landing page: rebuilt around a visitor who does not know what a VTC
  is — "Get started" at openvtc.net, member sign-in, capability cards (git
  across GitHub, Forgejo/Codeberg and Gitea, verifiable data rooms, access
  management, credentials, recognition), a quieter operator-console link, and
  the existing status panel. Fixes hidden status rows rendering empty.

  The step-up passkey route test now compares an unrouted response with the
  website fallback byte for byte; its old "no 'credentials' in the body" check
  tripped on the new landing page copy.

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

- **vti-common**: Pooled enclave storage with atomic multi-step operations ([#1999](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1999))

* fix(vti-common): pool the enclave's vsock storage connections

  Inside a Nitro enclave every storage operation went through one vsock
  connection behind one mutex held for the whole round trip, so all storage
  I/O in the VTA ran strictly one operation at a time. Throughput of anything
  that touches storage was capped by the round-trip time, whatever the
  enclave's vCPU count: a keys/sign costs about ten round trips, and load
  tests saw the same ceiling (about 85 signs/s) with one and with two enclave
  vCPUs, with neither the enclave nor the parent CPU saturated.

  VsockStore now keeps a bounded pool of connections (up to 8). A request
  owns a connection for one complete round trip and returns it only after a
  full response; the parent's storage proxy already serves each connection in
  its own task, so independent operations now run in parallel. Each
  operation is still a single request, and the multi-step operations (swap,
  take_raw, move_if_unchanged) are no less atomic than before: the old lock
  was released between their steps too.

  This also fixes a latent correctness bug. The old code kept the shared
  connection after a cancelled request: if a request future was dropped
  after writing its request but before reading the response (a request
  timeout, a client disconnect), the next caller read the previous caller's
  response. A pooled connection that fails or is cancelled mid-round-trip is
  dropped instead of reused.

  The pool is transport-agnostic and compiled under `test` as well as
  `vsock-store`, so its tests run on every platform, not only Linux.



### Performance

- **audit**: Cache the active audit key per keyspace, failing closed ([#2004](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2004))

Every audited operation read the active audit key from storage twice: the
  `audit_key:active` marker, then the key it names. #1951 measured removing
  both reads at roughly +13-25% keys/sign throughput in a Nitro Enclave.

  Per-keyspace write tracking in the store (store/generation.rs), shared by
  every handle for a keyspace name:

  - A write begins before its request leaves (generation bumped, counted in
    flight) and ends when it completes or is dropped (bumped again).
  - A write that ends without a reply after its frame had completely left
    the enclave - transport failure, or its future dropped - marks the
    keyspace unknown: the parent may still apply it. A write that ends before
    its frame left (no connection, pool closed, write error) cannot have been
    applied, so it marks nothing. The pool reports which via a `sent` flag set
    in round_trip once the whole frame is written (request_tracked /
    request_once_tracked).
  - The unknown mark clears when a write that began after it completes, or
    after UNKNOWN_SETTLE (30 s) - longer than any plausible late apply of an
    abandoned frame; without it one timed-out write would switch the
    audit_key cache off until the next rotation.
  - Readers take a ticket before reading: none while a write is in flight or
    unknown, and a fresh read is cached only if its ticket is still current.
  - Vsock: both pool paths are tracked - `send` (request_tracked: plain ops,
    fallbacks, the restore's plain insert) and `send_atomic`
    (request_once_tracked: OP_TAKE, OP_INSERT_IF_ABSENT, OP_SWAP_IF_ABSENT,
    OP_MOVE_IF_EQUAL, the restore). Anything not a known read-only opcode is a
    write.
  - Local: each write's guard runs inside the blocking closure that writes, so
    its outcome is always known (a panic excepted).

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

- **storage**: Atomic take / insert-if-absent / swap / compare-and-move in the parent proxy ([#2003](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2003))

* perf(enclave-proxy): atomic take / insert-if-absent / swap / compare-and-move

  The enclave store's claims and moves were sequences of single operations
  over vsock: two round trips for a take or an insert-if-absent, three for a
  swap, four for a compare-and-move. The proxy now serves each as one
  operation (OP_TAKE, OP_INSERT_IF_ABSENT, OP_SWAP_IF_ABSENT,
  OP_MOVE_IF_EQUAL), advertised by OP_HELLO, under a per-keyspace lock held
  across its fjall steps. A plain mutex rather than fjall's transactional
  database: the critical sections are a few fjall calls with no await, and
  switching the database type would touch every operation.

  None needs plaintext. Values are ciphertext bound to (keyspace, key);
  OP_MOVE_IF_EQUAL compares the stored ciphertext with bytes the enclave has
  just read and compared in plaintext itself.

  Each reply frame now goes out in one write (it was two packets). A DID-log
  write through any of the new operations still lands on disk.



## [0.40.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.39.0...vti-common-v0.40.0) — 2026-10-06


### Fixed

- **messaging**: A receive leg that stops delivering is reconnected, and the SDK alone deletes frames we cannot unpack ([#1979](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1979))

Adopt affinidi-messaging-sdk 0.33.2 and affinidi-messaging-delivery 0.1.20
  (affinidi-tdk-rs #927).



## [0.39.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.38.0...vti-common-v0.39.0) — 2026-10-06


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

- **vtc**: A vetter who lost the enrolment answer is re-issued it, to the same identifier only ([#1972](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1972))

A vetter whose client lost the `vtc/vetting/vetters/pcs-root` answer
  before unblinding it was refused `alreadyEnrolled` on every re-ask: the
  community keeps only that a member enrolled, never the answer, so the
  vetter had no credential, tokens or tickets until the next label.



## [0.38.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.37.2...vti-common-v0.38.0) — 2026-10-05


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

- **vtc**: Hidden vetting (PCS) is turned off, read back and run with events from the console ([#1956](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1956))

* feat(vtc): hidden vetting (PCS) is turned off, read back and run with events from the console

  Completes the console's hidden-vetting surface on top of #1955, with the
  three tasks trust-tasks-tf #729 specified (trust-tasks-rs 0.27.5):

  - `vtc/vetting/hidden/withdraw/0.1` turns hidden vetting off for a criterion.
    Named vetting is untouched; enrolment rows and the spent-token ledger stay,
    so a later publish works with the same keys. Withdrawing a criterion with
    none is `withdrawn: false`, not an error.
  - `vtc/vetting/hidden/show/0.1` answers an administrator with the stored
    configuration — each event's `approvedBy` and `graceDays`, which the
    manifest leaves out — plus how many members are enrolled under each live
    vetter label and each event's demand against its floor. Counts only, never
    which members.
  - `vtc/vetting/hidden/publish/0.1` now holds the approval rules its draft
    states: a new or changed `approvedBy` must be the publishing signer
    (`approverNotSigner`) — it was an unchecked string, so an administrator
    could approve in anyone's name — and an approver who has asked to vet at the
    event is refused (`approverInEvent`). An approval already stored may be
    re-sent by anyone, so a re-publish keeps it.
  - Every publish and withdrawal is audited as `HiddenVettingChanged` (new
    `vti-common` audit variant; the enum is `#[non_exhaustive]`).



### Fixed

- **vtc**: Working in the admin console counts toward the idle timeout ([#1953](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1953))

The console signed out operators who were using it. The idle timeout
  (`auth.admin_idle_timeout`, 900s) is measured from `Session::last_seen`, and
  only a cookie-authenticated request through the `AuthClaims` extractor
  advanced it. Most of what the console sends is now a signed Trust Task
  document to `/v1/trust-tasks`, which authenticates by its proof and reads no
  session, so a busy operator stopped producing activity. Fifteen minutes after
  the last cookie-borne call the renewal was refused and the session-deadline
  watcher showed Login.

  Counting every signed document would be wrong the other way: the action
  badge, counts and banners post signed reads on timers, and an unattended tab
  would never time out. Only the console can tell input from a poll, so:

  - The console notes real input (pointerdown, keydown, wheel, touchstart) and
    sends `X-VTC-User-Activity` on a document posted within 60s of some
    (`admin-ui/src/lib/user-activity.ts`). Timers in an idle tab send none.
  - The route records activity only for a document that ran successfully, was
    verified as a known signer, and whose principal (the signer, or the
    administrator its console key acts for) owns the session the cookie names
    (`vti_common::auth::touch_cookie_session_for`, which authenticates the
    cookie exactly as the extractors do). A document signed by one identity
    cannot keep another's session alive, and a refused one counts for nothing.

  Renewals and timer-driven reads still never count, so the daemon still
  decides when an operator who walked away is signed out.



## [0.37.2](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.37.1...vti-common-v0.37.2) — 2026-10-04


### Added

- **vtc**: A community serves governance/capability/* — members list its capability modules, administrators enable them, and the trust registry follows ([#1948](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1948))

* feat(vtc): a community serves governance/capability/* — members list its capability modules, administrators enable them, and the trust registry follows

  OpenVTC's Capabilities panel sends a signed governance/capability/list/0.1
  to the community's VTC DID over DIDComm or TSP, and the VTC answered
  unsupportedType: it only ever relayed git-trust writes outward. The VTC is
  the source of truth for which capability modules a community has enabled;
  its Trust Registry is a projection, whose own enable/disable are admin-only
  and only switch which record families it accepts.

  "Capability module" (a pluggable governance capability, git-trust first) is
  kept apart from ACL capabilities throughout: crate::capability_modules,
  trust_tasks::capability_module_tasks, AuditEvent::CapabilityModuleChanged.

  list/enable/disable 0.1 are served on the document spine (DISPATCHED_URIS),
  so DIDComm, TSP and HTTPS route them and discovery lists them; every reply,
  refusals included, is signed, addressed to the requester and threaded.

  - list answers members and administrators (an application entry and unknown
    DIDs get permissionDenied), filters on status as the registry does (absent
    means enabled), and answers the generated #response that
    trust-tasks-capability-client's parse_capability_reply reads. Admins
    holding vtc.config.admin also see each decision's projection in ext.
  - enable/disable need vtc.config.admin (VTI-ACL-030) and a step-up bound to
    the document (VTI-APV-015) — the destructive class. They do not park for
    consent: VTI-APV-018–020 / VTI-VTC-022 ask that of authority-conferring
    acts, and a module confers no ACL authority. config.authority defaults to
    the VTC DID and may name nothing else; any other config member is
    configInvalid rather than silently ignored. Declared codes
    unknownCapability, alreadyEnabled, configInvalid, notEnabled are emitted.

  The decision (version, config, enabledAt/By, generation, projection status)
  is persisted in the community keyspace first and audited; the new
  capability_modules::Projector then sends governance/capability/enable|
  disable as the registry's admin via TrustRegistryClient::
  project_capability_module (TSP > DIDComm selection, schema-checked payload).
  alreadyEnabled/notEnabled are success. Transient failures back off 5 s to
  1 h with jitter; a refusal is marked failed, audited once
  (projectionFailed), warned, and still retried at the cap so fixing the
  registry converges. Results are recorded only against the generation sent;
  no lock is held across the round trip.

  The git-trust manifest is a pinned copy of the registry's; enablement does
  not yet gate [hooks.git-trust] or the git-ns projection.



## [0.37.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.37.0...vti-common-v0.37.1) — 2026-10-04


### Added

- **vtc**: A cooling-off suspends its subject, and single-administrator mode can remove now (VTI-APV-019, VTI-APV-022) ([#1944](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1944))

* feat(vtc): a cooling-off suspends its subject, and single-administrator mode can remove now (VTI-APV-019, VTI-APV-022)

  Removing another unrestricted administrator when nobody else can consent
  waits out a cooling-off (acl.removal_cooling_off, default 24 h). Until now
  the subject kept full authority for that whole window, and in
  single-administrator mode there was no way past it.

  Suspension (vtc-action-list.md §8.2). From the moment a cooling-off
  reduction is raised until it lands or is cancelled, the subject's entry
  authorizes nothing. The suspension is set on the entry wherever it is read
  (acl::storage::get_acl_entry / list_acl_entries), and VtcAclEntry::can,
  can_any and can_approve answer false for it, so every gate refuses without a
  per-handler check. The signed administrative door (resolve_admin_claims,
  console keys included), the git-ns door (acting_as), require_capability and
  ACL reads refuse with a message naming the action and when it lands. The
  subject can still sign in, read the action list (callerRole: subject) and
  cancel a request of its own; its event stream carries only actions and the
  mode banner. It approves and decides nothing, acknowledges nothing, and is no
  role assigner for the attrition guard; raising a cooling-off checks the guard
  as though the subject were already gone, and only one cooling-off runs on a
  subject at a time. Its sessions are revoked at suspension, as any reduction's
  are. The row is never changed, so cancelling restores it exactly. A
  suspended subject cannot raise a counter-removal, so the first to act wins
  outright; refuse_if_reduced_first stays as a backstop.

  The suspension is derived from the open action and kept beside the entry as
  a marker (suspended:<did> in the ACL keyspace). admin_actions::save writes
  it before an action that suspends and lifts it after one that no longer does
  (R2.1), so a crash can only over-restrict, and reconcile_suspensions settles
  either half at start (before serving), on every sweep, and after a restore.

  Remove now (vtc-action-list.md §8.5, single-administrator mode only). No new
  task: a reduction's payload carries ext["org.openvtc"].immediate =
  {confirm, actionId?}. confirm must be the subject's DID (or the action id
  being landed), checked before any gesture; the gesture is bound to the
  payload digest, which includes `immediate`, so a gesture for the delayed
  removal is never spent on the immediate one or the reverse (VTI-APV-015).
  Sending the same operation with `immediate` naming an open cooling-off lands
  it now. Refused without the mode (naming the cooling-off and that the mode
  is host-set), on a mismatched confirmation, without the gesture, and by the
  attrition guard. Audited Critical as SingleAdminMode reductionImmediate
  before the write, then AuthorityReducedUnopposed, and the subject is told.
  The landed cooling-off closes landedAfterCoolingOff with ext landedNow; a
  reduction that never waited enters the history with the same marker.

- **vtc**: A subject may relabel its own entry; single-administrator mode is one person under many identifiers (VTI-ACL-052, VTI-APV-022) ([#1941](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1941))

Implements trustoverip/dtgwg-vti-spec#54 and #55 (both merged).

  VTI-ACL-052 item 2 — a subject may change its own entry's label and
  nothing else, on every door that writes it (acl/update 0.1 and 0.2,
  acl/grant re-stating the same entry, vtc/members/update). No step-up: the
  label confers no authority (VTI-ACL-001). The change is audited as a
  MemberUpdated row naming the old and new label and `labelSetBySubject`,
  and the entry carries `label_set_by_subject` (serde-default false,
  cleared when anyone else sets the label), shown to other parties as
  `ext["org.openvtc"].labelSetBySubject` on acl/list and acl/show 0.2 — an
  ext member, so the published response schemas are untouched. A request
  that changes the label and anything else is refused whole. A subject's
  own write never re-affirms a delegation under review.

  VTI-ACL-052 item 3 (as widened by #55) — in single-administrator mode a
  subject whose entry has unrestricted act scope (granting::is_unrestricted:
  a community-admin acting everywhere with its full ceiling) may modify its
  own entry on acl/update/0.2 and acl/change-role/0.2. It takes the
  subject's step-up bound to the operation (VTI-APV-015) and a Critical
  SingleAdminMode{event: selfEditWaived} row written before the write
  (acl::single_admin::authorize_self_edit), and is refused if it would leave
  no live unrestricted entry (narrowing, demoting or shortening the life of
  the only one). Ending the subject's vtc.roles.assign is attrition-checked
  like any removal. Every other self-edit is refused as before, and the
  refusals now say what the subject may do instead.

  VTI-APV-022 ([#55](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/55)) — single-administrator mode waives second-party consent
  whether or not other administrators' entries exist: one person may hold
  an administrator entry per device, and the node cannot tell one person's
  identifiers from two people's. gesture_then_consent_for and the session
  door's require() no longer test for an empty approver set; git-ns rule 7
  is waived the same way (others_eligible is gone). A reduction of another
  administrator (VTI-APV-019) is not parked for a third party's consent in
  the mode: it takes the unopposed path — step-up, notice to the subject,
  Critical row — and keeps its cooling-off, which now lands in the mode even
  with a third administrator present (recheck_cooling_off and the sweeper's
  invalidation skip the "a third party can now consent" check).



## [0.37.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.36.0...vti-common-v0.37.0) — 2026-10-04


### Added

- **vtc/git-ns**: Single-administrator mode waives git self-grant separation of duties ([#1936](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1936))

* feat(vtc/git-ns): single-administrator mode waives git self-grant separation of duties

  A community in single-administrator mode (VTI-APV-022, #1925) has one
  administrator. Fixed rule 7 of git-ns/right/grant/0.3 still refused every
  elevated self-grant, so `cnm git adopt <repo> --owner <own DID>` failed with
  git-ns:selfGrantNotAllowed. Break-glass left records nobody could ever ratify.

  Single-administrator mode now reaches rule 7. It uses the same discipline as
  the consent waiver (`git_ns::single_admin`):

  - Only where nobody else is eligible. `others_eligible` reuses
    `admin_consent::approvers_for` over the namespace's `git.ns.admin`. That
    covers the break-glass deciders and any approve scope reaching them. It also
    counts any other member whose git rights could make this grant (rules 1 and
    2). One eligible party, or the mode off, and the refusal stands.
  - Every path the rule covers: right/grant, repo/create (implied repo.create
    naming self as owner), repo/adopt naming self, namespace/reseat to self, and
    drift/resolve adopt for one's own account. The rules accept a `Waivable`
    token only for that exact actor, right and resource. Rules 1, 2 and 5, the
    granter-covers floor, the consent-class gate and policy all still apply.
  - Requires the requester's operation-bound step-up. This is the break-glass
    mechanism (`bound_step_up`), bound to the document actually signed (for an
    adoption, the drift/resolve document).
  - Writes a Critical `SingleAdminMode { event: selfGrantWaived }` audit row
    before the write. It names the rule, task, digest, git-ns action, right and
    resource. If the audit write fails, the operation is refused and nothing is
    recorded.
  - Marks the result. The record carries `singleAdmin { at, task }`, which is
    never published. The answer carries `ext.org.openvtc.selfGrantWaived`.
    git-ns/view 0.4/0.5 lists waived records under the same ext member. The ACL
    resource grant shows `selfGrantWaived: true`. A `gitNs.right.selfGrantWaived`
    activity item is written.
  - Counts for invariants. Waived records count toward the last-owner and
    last-admin invariants, unlike unratified break-glass.

- **vtc**: Custom roles, capability approver sets, admin-key rollover and capability-driven console (VTI-CLT-025 – 032, VTI-APV-018) ([#1927](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1927))

Phase C2 of role-based administration (docs/05-design-notes/vtc-admin-roles.md).

  Single-administrator mode (VTI-APV-022, #1925): ChangeRoles and RestoreBackup
  go through gesture_then_consent_for, so with the mode on and nobody else
  eligible they run on the requester's bound gesture, the waiver audited
  Critical; both are tested. A restore replaces the audit log, so its waiver row
  is written again into the restored log after the commit.

  Custom roles (§6.2). vtc/roles/{define,list,show,delete}/0.1 are served on the
  signed-document spine with the generated types. A role is a record in the acl
  keyspace (role:<name>, carried by a backup), resolved onto every entry read
  from its stored definition; an entry naming an undefined role confers nothing,
  sign-in included (VTI-ACL-011). define/delete take vtc.roles.assign +
  vtc.approvals.admin, the requester's bound gesture and the N-of-M consent of the
  other holders (new Act::ChangeRoles). A ceiling is bounded by what the requester
  and every approver hold and may approve (exceedsDefinerAuthority, VTI-ACL-042,
  -071); git.commit.sign is additive and never in a ceiling. delete is refused
  while any entry (expired ones too) or pending grant holds the role (inUse),
  counted and removed under the admin-set lock a custom-role grant commits under.

  Approver sets (§7). may_approve reads approve authority alone (VTI-ACL-040), so
  the least-privilege approver counts for every act (VTI-ACL-041); a test covers
  every Act.

  Departed-granter review (§6.3). A removed, narrowed or expired granter's
  grants become one acl.grants.review action for the holders who may approve
  vtc.roles.assign (the subjects excluded): approve re-affirms each grant the
  approver covers, decline withdraws at once, a lapse is withdrawn by the
  delegation sweeper (kept as the backstop; it now also notices expired
  granters).

  Key rollover. acl/swap-key/0.1 rolls the signer's own entry to a new key with
  exactly its authority (VTI-CLT-025 – 032, VTI-ACL-052): no console key, a
  required short-lived VP-JWT link proof from the new key addressed to the VTC,
  AclKeyRotated audited before one atomic move_if_unchanged, the member row and
  delegatedBy pointers following the key, old sessions revoked. A member's own
  rotation now re-points delegations too. cnm community continue rotates the
  granted key this way; cnm community rotate rotates a configured one
  (vtc-client: VtcClient::acl_swap_key). Note: VTI-ACL-054 – 058 (hand-off
  markers) are a different mechanism and are not implemented here.

  Backup restore. backup/finalize-import with confirm: true is previewed, then
  parked (Act::RestoreBackup) for the holders of vtc.backup.restore; approvers see
  the payload without its password, and the staged bundle is kept alive for the
  action's lifetime.

  Console. auth/whoami returns the caller's live capabilities (the published
  member) and ext["org.openvtc"].{adminRole, approves}; navigation and action
  buttons render per capability; a Roles page lists, defines and deletes roles
  through the action list; the new action kinds have pinned summary templates.

- **vtc**: Single-administrator mode, set at install, for communities with one administrator (VTI-APV-022) ([#1925](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1925))

A community run by one person has nobody to give second-party consent
  (VTI-APV-014, -018 - 020). Without this, its administrator could add a
  colleague or change an authority rule only through the offline break-glass.
  VTI-APV-022 lets a node run in single-administrator mode instead. This
  implements it at the VTC.

  - Config: `[acl] single_admin_mode` (default false). Host configuration
    only (item 1). It is read at start, kept out of the runtime registry,
    and refused by name by `config/patch` and `vtc/config/import`, with the
    host-side fix in the refusal. It is written to config.toml only when on.
  - Setup: `vtc setup --single-admin` (interactive and `--from`),
    `single_admin_mode = true` in the setup TOML, and an interactive
    "Run as a single-administrator community?" (default No). Setup warns when
    it is chosen beside `co_admin_did`, because the mode has no effect while
    that administrator is eligible.
  - Gate: where the approver set is empty and the mode is on, the consent
    gate neither refuses nor parks. The requester's operation-bound step-up
    (VTI-APV-015) stands in for the consent. Spending it writes a Critical
    `SingleAdminMode{consentWaived}` audit row naming the requirement, task,
    kind and digest. The row is written before the write, and a failure to
    audit refuses the operation. Once the write lands, the operation enters
    the action history marked `ext.org.openvtc.consentWaived`. A non-empty
    approver set parks exactly as before (item 2).
  - Reductions (VTI-APV-019) are unchanged and keep their cooling-off.
    Removing the subject at once would let one credential first remove the
    only other eligible party and then act on the waiver
    (vtc-action-list.md section 8.5).
  - Boot (item 4): Critical `inEffect` at every start with the mode on, and
    `enabled`/`disabled` when the value differs from the last start (stored in
    the install keyspace). A start that cannot audit does not proceed.
  - Visibility (item 3): `vtc/admin/actions/list` carries
    `ext.org.openvtc.singleAdminMode`. The console shows a permanent,
    non-dismissable banner on every page and a dashboard tile, and marks
    waived operations in Actions. `cnm actions list` prints a notice and marks
    waived operations.
  - Docs: admin-access section 2.1a, bootstrap runbook, non-interactive setup
    and example TOML, vtc-action-list section 8.5, vtc-admin-roles section 7,
    the infographic, and CLAUDE.md.

  Adds the `AuditEvent::SingleAdminMode` variant to vti-common. The enum is
  `#[non_exhaustive]`, so this is additive.

- **vtc**: Administration is role-based — capabilities, built-in roles and explicit act scope (VTI-ACL-030 – 037, VTI-APV-018) ([#1924](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1924))

Phase C1 of docs/05-design-notes/vtc-admin-roles.md. A VTC ACL entry no longer
  reads "admin with an empty context list" as unrestricted: it carries explicit
  administrative authority beside its community role.

  Model (vtc-service/src/acl/capability.rs, entry.rs)
  - VtcAclEntry gains adminRole (seven built-ins: community-admin, moderator,
    vetting-lead, repo-manager, credential-officer, auditor, approver; custom
    roles are a C2 placeholder), act all|none, capabilities ceiling|none|listed
    with resource qualifiers (git-ns, git-repo, policy, criterion) and additive
    grants, approve and approveCapabilities. Absent means none.
  - A typed registry of 20 capabilities with authority-conferring flags. The
    effective set is ceiling ∩ listed (plus additive), and every gate asks one
    question: entry.can(capability, resource). No authority list is tested
    with is_empty().

  Gates (§4)
  - Every require_super_admin / is_super_admin / "any admin" gate is replaced
    by the specific capability. Reads need any administrative role; writes need
    their capability. Console sign-in admits every administrative role. git-ns
    community-admin standing is git.ns.admin unqualified.
  - vtc/members/update refuses a move to or from a community role that implies
    an administrative role (moderator, issuer, admin) with adminRoleForbidden;
    acl/change-role carries the bound gesture for it.

  Consent (VTI-APV-018, -019, -009)
  - APV-014 generalises to any authority-conferring capability: approvers are
    holders of the same capability at a covering qualifier who may approve it;
    the requester (and, for a reduction, the subject) is excluded. A2's
    after_reduction, agreements, cooling-off, record_effect and notices are
    kept; actions record the capabilities at stake. An expiry put on or brought
    forward is a reduction of everything the entry holds. The last holder of
    vtc.roles.assign is never removed.

  Granting bounds (§6.3; VTI-ACL-031, -033, -042, -050, -053, -071)
  - A granter must hold each capability and vtc.roles.assign at a qualifier at
    least as wide, may confer approve only within its own, never past its own
    expiry, never to itself. delegatedBy is recorded. A departed or narrowed
    granter's grants go under review and are withdrawn after the action
    lifetime unless re-affirmed (review listing + sweeper, not an action-list
    item).

  Wire
  - acl/{grant,update,show,list,revoke,change-role}/0.2 are served with the
    generated trust_tasks_rs types beside 0.1, mapped per acl/_shared/0.2
    CONVENTIONS §8; an entry 0.1 cannot express is refused at 0.1. Six 0.2
    summary templates are pinned (Rust and console).

  Migration (§9)
  - At boot, before anything is authorized, every ACL row in the pre-role shape
    is rewritten in place with the same mapping a backup import uses. All rows
    are mapped before any is written, and each is one put, so a refusal or a
    crash leaves no half-migrated row. A second boot is a no-op. The run is
    audited once (new AuditEvent::AclMigrated, Critical: counts plus the
    context-scoped admins left with no administrative role), and those losses
    are raised as an acknowledge item for the remaining community-admins
    (VTI-VTC-023; new pinned template, urn:openvtc:vtc:operator:acl-migration).
    A row that cannot be mapped refuses the boot, naming the DID and the
    offline fix (vtc acl remove, which now removes an undecodable row, then
    vtc acl add). It is never dropped.
  - Backup import maps legacy rows: unrestricted admin -> community-admin,
    context-scoped admin -> no administrative role (listed for re-grant in the
    import report), moderator / issuer -> the matching role, custom -> none.
  - Install bootstrap and the co-admin are community-admins; offline
    `vtc acl add --role admin` writes a community-admin, and gains
    --admin-role and --capability cap[@resource]; --contexts is refused.

  Clients
  - vtc-client gains the 0.2 calls; cnm access list/show/grant/update use 0.2
    with --admin-role / --capability / --approve.
  - The console's Access control shows each entry's administrative role and
    capabilities, adds and edits with role and capability narrowing, and no
    longer calls a least-privilege entry "all" ([#746](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/746)).

- **vtc**: Operator writes need acknowledging, reductions notify and cool off, and execution survives a crash (VTI-VTC-023, VTI-APV-019) ([#1920](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1920))

Phase A2 of the administrator action list (docs/05-design-notes/vtc-action-list.md).

- **vtc**: An approver device can be an administrator's step-up factor (VTI-APV-015, VTI-APV-016) ([#1919](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1919))

An administrator who signs in with a VTA wallet holds no passkey at the
  community, so every operation behind the operation-bound step-up was refused
  for them. A step-up approver — an Ed25519 did:key bound to one subject as
  their step-up factor, such as the browser plugin's approver identity — can
  now answer it.

  - Gate: the inline request is auth/step-up/approve-request/0.4, accepting
    `approverSigned` (naming the subject's approvers) and/or `webauthn`.
    auth/step-up/approve-response/0.6 carries the approver's attest/0.1
    statement, verified as received against this service's own pending
    record; the answer itself must be signed by the subject's own DID, never
    a console key. Once a subject holds a dedicated factor (approver or
    step-up passkey) their session passkeys stop counting. Audited as
    OperationStepUpApproved with the evidence kind and approver DID.
  - Store: new backed-up keyspace `step_up_approvers`; one approver DID per
    subject, once (revoked DIDs are burned), at most five per subject,
    distinct from the subject's DID, DID-document keys and every console key,
    checked at enrolment and at every use (VTI-APV-015 as amended).
  - Enrolment on the signed-document spine, every binding resting on an anchor
    independent of the subject's signing key and audited with `enrolledVia`
    (VTI-APV-016): auth/step-up/approver/{invite,redeem/start,redeem/finish}
    (R2), enroll (R3, behind a factor already held, bound to the terms
    digest), list and revoke; vtc/install/claim/{start,finish}/0.3 (R1,
    claim under the token's DID verified against its live document, binding
    written at bootstrap); `vtc admin enrol-approver` (R4, offline invite,
    audited at boot as a break-glass).
  - Console: approverSigned via a feature-detected window.vtaWallet
    approveStepUp, falling back to WebAuthn; Approver devices card; member
    invite; redemption page.

- **vtc**: Consent-gated operations wait in an action list and complete on the N-th approval (VTI-APV-017) ([#1918](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1918))

A VTC operation that needs other administrators' approval -- an unrestricted
  grant (VTI-APV-014), a reduction of another unrestricted admin (VTI-APV-019),
  a lowered consent threshold (VTI-APV-020), an authority-policy change
  (VTI-VTC-022) -- is no longer refused with `auth:consent_required` and re-sent.
  Phase A1 of docs/05-design-notes/vtc-action-list.md.

  Once every other check passes and the requester's operation-bound step-up is
  spent (VTI-APV-015), the operation is parked as an action in the new
  `admin_actions` keyspace (excluded from backup: it binds the ACL as it stood on
  this host). The record keeps the requester's signed document verbatim, the
  payload, requester, step-up evidence, approver set, threshold, one challenge
  per approver, a state pin and its lifetime. The requester is answered
  `trust-task-next-step/0.1` (202, continuation `proceed`, expecting
  `vtc/admin/actions/show/0.1` with the action id) and never sends it again.

  Approvers decide with `task-consent/decision/0.1` or `/0.2`, signed by their
  own DID (a delegated console key is refused). The approval that reaches the
  threshold moves the action out of `open` under a lock -- so concurrent final
  approvals execute it once -- and dispatches the stored document through the
  handler it was submitted to, re-running every check against the community as
  it is then; the consent gate re-checks approver eligibility, threshold and
  state pin. It closes `completed`, or `failed` with nothing written. One deny
  closes it for everyone; the requester can cancel; it expires; it is
  invalidated when the requester loses authority, the pinned state moves, or the
  eligible approvers can no longer reach the threshold (VTI-APV-004/-005/-006/
  -007/-008/-009/-017). Freshness and replay are held once, at submission
  (VTI-OPS-024..027).

  decision/0.2 `webauthn` evidence is verified against the approver's passkeys
  with user verification required, as an additional factor. `approverSigned`
  evidence is refused (evidenceInvalid, approverSignedUnsupported) until the
  approver store lands.

  New config keys, runtime-patchable: acl.action_lifetime (72 h, 15 min-14 d),
  acl.action_max_open_per_requester (5, 1-20), acl.action_max_open (50,
  10-500), acl.action_decline_cooldown (1 h, 0-24 h). More than three actions by
  one requester in ten minutes writes a Critical `AdminActionBurst` audit row
  and flags approvers' cards; an approver may decide at most ten a minute
  (VTI-APV-021, section 7a.1).

  Summaries are templates as data (title/effect prose, JSON Pointer fields, a
  closed format set) keyed by (kind, typeUri), each pinned by digest in the
  build, with shared vectors run by the service and the console (VTI-APV-011,
  -013).

  Served on the signed-document spine: vtc/admin/actions/{list,show,cancel,
  acknowledge}/0.1 (acknowledge answers notAcknowledgeable until A2 raises
  acknowledge items), with conformance witnesses and declared-code witnesses.



### Fixed

- **vtc**: Removing an administrator, lowering the consent threshold and changing authority policy take a second party (VTI-APV-019, VTI-APV-020, VTI-VTC-022) ([#1917](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1917))

* fix(vtc)!: removing an administrator, lowering the consent threshold and changing authority policy take a second party (VTI-APV-019, VTI-APV-020, VTI-VTC-022)

  One unrestricted administrator could undo VTI-APV-014 alone: remove every
  other administrator one at a time, lower the consent threshold back to 1, and
  rewrite the policy that decides authority (vtc-action-list.md §8.1, holes 1-3).
  These are the stop-gaps of §7b, built on the consent machinery that already
  exists. Each is replaced by its action-list rule once that lands.

  1. Removals and demotions of an administrator take the requester's
     operation-bound step-up (VTI-APV-019). acl/revoke (removal and scope
     reduction), a downward acl/change-role, an acl/update or acl/grant rewrite
     that takes authority from a live admin (narrowed scopes, an expiry brought
     forward), and vtc/members/admin-remove of an admin all go through
     bound_step_up::redeem_or_request. When the subject is another live
     unrestricted admin they also take consent through admin_consent, from the
     unrestricted admins other than BOTH the requester and the subject (approver
     set `unrestricted-admins-except-subject`; the subject's decision is refused
     as notAnApprover). Where that set is empty (two unrestricted admins), the
     step-up suffices, and once the write lands it is audited as the new
     `AuthorityReducedUnopposed` event at AuditSeverity::Critical; a removal also
     sends the subject the signed removal notice. The attrition guards
     (check_attrition, lock_admin_set, last-admin) are unchanged and still run;
     attrition is also asked before the gesture so a stranded removal never asks
     for one. Removing an expired or non-admin entry is unchanged.
     vtc/members/update can no longer demote an admin (it has no operation to
     bind a gesture to) and names acl/change-role instead.

  2. Lowering acl.unrestricted_admin_consent_threshold, by config/patch or an
     applied vtc/config/import, takes the requester's step-up and consent at the
     threshold as it stands (VTI-APV-020), pinned to that value. Raising it, or
     leaving it unchanged, stays immediate; the meetable check is unchanged.

  3. policy/upsert/0.2 and policy/activate/0.1 require an unrestricted admin
     (require_super_admin), not any admin. For the purposes that decide authority
     (roleChange, removal, join, crossCommunityRoles, gitNamespace —
     PolicyPurpose::decides_authority) they also take the step-up and consent of
     another unrestricted admin (VTI-VTC-022). The upload and activation checks
     run before the gate, so a module that would be refused asks nobody.

  4. vtc/members/admin-remove applies acl/revoke's scope-cover check
     (caller_covers_target, VTI-ACL-050): an entry the actor cannot see answers
     as not found, one it does not fully cover is refused.

  admin_consent is generalised over an `Act` (GrantUnrestricted,
  ReduceUnrestricted, LowerThreshold, ChangeAuthorityPolicy) that decides the
  approvers, the refusal wording, what the approvers are shown and the state the
  consent is pinned to. require and gesture_then_consent keep their signatures
  and are Act::GrantUnrestricted, so APV-014 is unchanged. TaskError gains a
  StepUp variant so a gate deep in an operation refuses with the ceremony inline.



## [0.36.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.35.1...vti-common-v0.36.0) — 2026-10-02


### Added

- **vtc**: Join criteria state their own admission (Keyring VTI-13) ([#1907](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1907))

A community's join criteria are its join rules, and the VTC now decides a
  submission by them as vtc/join-requests/submit/0.3 specifies
  (dtgwg-trust-tasks-tf#710, trust-tasks-rs 0.26.1). Nothing in the service
  assumes a criterion: open admission, review only, invitation only and any
  combination are all criteria an administrator registers.

  - Criteria (vtc/schemas/accepts/{register,list,show}/0.2) carry `admission`
    (automatic | review), an optional DCQL query with `credentialIssuers`
    (community | recognised | any), `invitationRequired` and `vetting`.
    `recognised` without a trust registry is `unsupportedRequirement`.
  - The manifest (vtc/join-requests/manifest/0.3) publishes them in the order
    the community decides by — registration order, kept on replacement.
  - A submission is decided under the criterion it names by digest, else the
    first it meets, else the first published. No criteria → `notAccepting`;
    an unpublished digest → `criterionUnknown`. Superseded versions are kept
    and govern while their `requirementsGrace` lasts.
  - The host verifies the presentation's embedded credentials (proof set,
    validity window, revocation, subject = applicant) and matches the query,
    applying DCQL `type_values`, which the matcher alone ignores.
  - The host holds the policy to the criterion: unmet → never admitted or
    referred (requestMore naming what is missing); met review → refer; met
    automatic → the policy's verdict. Policy may tighten, never loosen.
    The default join.rego follows the criterion.
  - A new community is seeded once with `invited` (automatic) →
    `member-credential` (automatic) → `review`.
  - The criterion and version that governed are recorded beside the request;
    a supplement re-decides under it.



## [0.35.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.35.0...vti-common-v0.35.1) — 2026-10-02


## [0.35.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.34.1...vti-common-v0.35.0) — 2026-10-02


## [0.34.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.34.0...vti-common-v0.34.1) — 2026-10-02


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



## [0.34.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.33.0...vti-common-v0.34.0) — 2026-10-01


## [0.33.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.32.0...vti-common-v0.33.0) — 2026-10-01


## [0.32.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.31.0...vti-common-v0.32.0) — 2026-10-01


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



## [0.31.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.30.0...vti-common-v0.31.0) — 2026-09-30


### Added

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

- **vtc-service**: Website content moves as signed Trust Tasks ([#1839](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1839))

* feat(vtc-service)!: the policy log and the community's DID log are signed Trust Tasks

  policy/{list,get,active,upsert,activate}, vtc/policies/test and
  did-management/did/register are served by the spine
  (trust_tasks::policy_tasks) on every transport, with the signer's ACL row
  as authority: Admin for the policy verbs, an unrestricted Admin for the
  DID log, as the bearer routes' AdminAuth and SuperAdminAuth asked.
  policy/activate refuses a purpose the revision does not decide. The
  console signs every policy call.

  Per-type document limits come from the specifications: size.rs reads the
  codegen'd maxDocumentBytes (schema_index::max_document_bytes_for) and keeps
  an interim entry only for policy/upsert and did/register, whose specs
  declare none yet. A raised limit applies to a served type only, and only
  when the claimed issuer holds a live ACL entry (or is a signing key
  delegated by one), looked up before verification. The HTTPS cap is the
  largest served limit; a refusal does not echo an oversized type.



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



## [0.30.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.29.1...vti-common-v0.30.0) — 2026-09-30


### Added

- **vtc-service**: The administrator's operational verbs are signed Trust Tasks ([#1824](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1824))

The trust-registry reconciler, the audit log, the runtime configuration,
  admin invites and the auth service's sessions are served by the spine
  (trust_tasks::admin_tasks) on every transport, with the signer's ACL row
  as authority: the role and scope questions the bearer extractors asked,
  and an invite's step-up bound to the document.

  auth/sessions/list/0.1 answers { sessions: [Session] } under the
  revocation's authority (caller_covers_target); auth/revoke-session/0.2
  is served on the spine, and a refused revocation by subject is audited
  (SessionRevocationRefused). The console's drift read moves to
  git-ns/view/0.5.

  The bearer routes are removed, except GET /v1/audit/verify, which
  vtc-client still calls.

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

- **vti-common**: Step-up gate reads the session's level, not the token's ([#1842](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1842))

A step-up (`auth/passkey/login/finish/0.2`, `purpose: stepUp`) elevates the
  session row and mints no new token; the spec has the caller's existing tokens
  pick the elevation up at introspection. `check_fresh_step_up` nonetheless
  required `claims.acr == "aal2"` from the JWT, so a session that signed in at
  aal1 (SIOPv2, DID-signed authenticate) kept an aal1 token for its whole life
  and could never satisfy any StepUpAuth / `elevation::verified` gate. In the VTC
  console that surfaced as "passkey verification did not complete" on enabling
  console signing, after the passkey ceremony had succeeded.

  The gate now checks the row's `acr` and the live elevation window. The window
  remains the authority: only a step-up writes it.



## [0.29.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.29.0...vti-common-v0.29.1) — 2026-09-28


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



## [0.29.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.28.0...vti-common-v0.29.0) — 2026-09-27


### Fixed

- **push**: Re-issue a push as a new attempt once it outlives its freshness window ([#1799](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1799))

The push engine (vti_common::trust_task_push) signed a document once and
  sent the same bytes for the whole push deadline: within an attempt the
  outbox retries the hop for up to an hour, escalation and the never-queued
  re-queue resend record.document unchanged, and deadlines run to 24 h
  (credential-exchange) or 30 days (removal notice). Both VTI consumers
  refuse a document older than 10 min + 60 s skew as `expired`
  (freshness_policy, issuedAt required), so any delivery after ~11 minutes
  was silently refused at the far end, and a copy collected late by a
  reconnecting recipient was even recorded "delivered".

  Re-signing under the same id is ruled out by SPEC §4.3/§8.4: a re-stamped,
  re-signed document is a different document under a reused id, which the
  consumer's ReplayGuard (keyed on id + digest of the whole document, proof
  included) refuses as idConflict. expiresAt cannot help either:
  validate_freshness applies max_age to issuedAt regardless, and both
  consumers cap the replay record at issuedAt + max_age + skew by design;
  honouring a producer-chosen expiry would stretch an in-memory replay
  record and widen replay exposure across restarts.

  So the engine issues a SPEC §8.4 new attempt (trust_task_push::new_attempt:
  fresh id, fresh whole-second issuedAt, re-signed by the node through the new
  PushReissuer, kept in the original's thread, every other member including
  idempotencyKey unchanged) wherever it would otherwise put a document past
  its acceptance window on the wire: when queuing any attempt; when an attempt
  still waiting for hand-off crosses the window (superseded on the same
  transport, same window end); and when a copy is collected after the window
  plus skew (the recipient is online now and refused what it collected).
  A mediator-held copy is out of reach and not re-sent per window; bounded by
  MAX_REISSUES. The window is now one constant, trust_task::ACCEPTANCE_WINDOW,
  read by both consumers and the engine.

  Duplicate execution across attempts is what idempotencyKey is for
  (VTI-OPS-061/064): the credential-exchange push sites (VTA push_step, VTC
  push_document) now carry a key, and the VTA consumer now keys tasks the
  retry_safety catalogue does not classify, as VTI-OPS-062 requires; before,
  it skipped every counterparty credential-exchange step. Replay exposure is
  unchanged: same window, same replay record, and a byte-identical replay of
  a new attempt is still refused by id.

- **acl**: Offline provision-integration can write its admin grant again (VTI-ACL-053) ([#1792](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1792))

`vta bootstrap provision-integration` runs offline as the synthesised
  `cli:provision-integration` principal, and writes the integration's admin
  grant through `operations::acl::create_acl`. #1738 made `create_acl` bound
  every write by the caller's own stored entry and refuse a caller with none
  (VTI-ACL-053). The CLI principal never has an entry, so every offline
  first-time setup on vta-service 0.44.0 failed with:

      provision-integration: forbidden: cli:provision-integration has no ACL
      entry of its own, so there is no authority to bound this change by
      (VTI-ACL-001, VTI-ACL-053)

  The offline CLI is not a caller on the operation surface. It runs with the
  node stopped, as the OS account that holds the store and the seed, and the
  other offline writers (`vta acl create`, `vta import-did`) already store
  entries directly with nothing more to answer to. The specification now says
  so explicitly (dtgwg-vti-spec#46, "Offline writers" note under VTI-ACL-053).



## [0.28.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.27.0...vti-common-v0.28.0) — 2026-09-27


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

- **vtc**: Step-up passkeys a member enrols through an admin's invite ([#1756](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1756))

* feat(vtc/git-ns): separation of duties and break-glass for elevated git rights

  Implements trustoverip/dtgwg-trust-tasks-tf#641.

  - Fixed rule 7: no elevated self-grant (git.ns.admin, git.repo.create,
    git.repo.own) through grant 0.1/0.3, drift adopt, repo/adopt or reseat;
    refused git-ns:selfGrantNotAllowed, naming cnm git break-glass.
  - git-ns/right/break-glass/0.1: grant authority, or a community admin on a
    headless namespace; always an operation-bound passkey step-up
    (acl::bound_step_up, whose spent mark now yields its evidence); mandatory
    justification; immediate, no expiry; flagged breakGlass on the record.
  - git-ns/right/ratify/0.1 and revoke 0.3: another administrator ratifies,
    bound to breakGlass.at; any community admin may revoke an unratified one,
    which policy cannot refuse. Unratified records do not count toward the
    last-owner and last-admin invariants.
  - Visibility no policy can turn off: AuditEvent::GitNsBreakGlass at
    AuditSeverity::Critical with the step-up evidence, activity items, a signed
    git-ns/right/break-glass-notice/0.1 to every community admin and ns admin,
    view 0.4, GET /v1/git-ns/break-glass, and breakGlass on the rights rows.
  - git_ns.rego settings: break_glass (enabled by default), a delay and a
    minimum justification; deny decisions on right.breakGlass and right.ratify.
  - cnm: git break-glass, git ratify and git break-glass-list; git view flags
    break-glass rights; grant and revoke move to 0.3.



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



## [0.27.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.26.0...vti-common-v0.27.0) — 2026-09-26


### Added

- **vtc/git-ns**: Separation of duties and break-glass for elevated git rights ([#1745](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1745))

* feat(vtc-service): re-project git roles, and use the bridge's reported role map

  Implements two follow-ups to the configurable bridge role map (VGI #84),
  spec-first in trustoverip/dtgwg-trust-tasks-tf#639.

  git-ns/bridge/event 0.3 (roleMapReported)
  - Served beside 0.1 and 0.2; all three are read as 0.3 by one handler.
  - The report is refused malformedRequest when a map is unordered
    (own >= maintain >= commit, commit <= write) or lists a repository
    twice, and permissionDenied when a repos/stale resource lies outside
    the namespace. Otherwise it is kept on the namespace (git_ns::role_map),
    and only while the same bridge DID serves it.
  - Each stale active or orphaned repository has its roles digest
    forgotten, so the projector re-sends its complete desiredRoles without
    anyone asking. A repository leaves `stale` when a projectRoles job
    queued after the report succeeds.
  - drift/resolve adopt derives the right from the map: the lowest right
    whose role is the observed one. A revert weighs as revoking own when
    the role is at or above the one own projects to. Without a report the
    default map is assumed. A namespace admin gets no forge role under any
    map.

  git-ns/roles/reproject 0.1
  - Open to a community administrator, or to git.ns.admin on the namespace
    by explicit record. A repository owner is refused. Covers a namespace
    (every active or orphaned repository) or one repository. Normal consent
    class, policy action roles.reproject, audited as
    gitNs.roles.reprojected. Refused with manualMode or noForgeAccess.
  - `cnm git reproject <resource> [--reason]` and
    vtc-client git_ns_reproject.

  Console (Repos)
  - The namespace and repository rows carry the effective role map
    (roleMap, roleMapSource, roleMapStale).
  - The people tables show each person's effective forge role, and "no
    forge role" for a namespace admin.
  - Drift adopt and revert use projectedRight / driftRevertImpact over the
    repository's map. rightForForgeRole is removed.
  - Stale repositories are flagged, and the namespace card and repository
    header gain a "Re-project roles" button.

  Behaviour change: on a personal account a revert of collaborator write
  (or above) now weighs as revoking own, because write is the role own
  projects to there. Before, it weighed as revoking maintain.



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



## [0.26.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.25.0...vti-common-v0.26.0) — 2026-09-26


### Added

- **vta-service**: Sign operational documents with the operational key ([#1740](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1740))

* fix(vta-service)!: require a document proof bound to the sender on every DIDComm and TSP trust task

  A Trust Task that reaches the VTA or the VTC over an intrinsic-sender
  transport (DIDComm, TSP) is now accepted only when the document carries a
  Data Integrity proof that verifies as its `issuer`, and that issuer is the
  transport-reported sender. The transport's sender alone no longer
  authorizes anything (VTI-OPS-021/093).

- **vtc**: Install a co-admin, and audit the offline ACL break-glass (VTI-APV-014) ([#1750](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1750))

Last of four for VTI-APV-014. Since #1741, making anyone an unrestricted
  admin needs another unrestricted admin's consent. That left two gaps.

  A community installed with one unrestricted admin has nobody to consent, so
  it could only add a second offline. `vtc setup` now takes an optional
  `co_admin_did` (a prompt interactively) and refuses one equal to the first
  admin. The install bootstrap writes the co-admin as an unrestricted admin in
  the same step as the first, audited as `AclGranted` by `did:key:vtc-install`.
  The co-admin needs no passkey to consent, since a decision is a document its
  DID signs. It gets the empty admin sister record a promotion writes, so it can
  enrol a passkey later through an invite.

  The offline ACL writers are the way out when there are too few admins. They
  skip the step-up, the consent and the attrition rules by design, and they left
  no trace: `vtc acl add` and `remove`, `vtc create-did-key --admin` and `vtc
  admin invite`. Each now queues a record in the `install` keyspace in the same
  store session as the write. On its next boot the daemon writes an
  `AclBreakGlassWritten` audit row for each, under `did:key:vtc-break-glass`,
  naming the command, the change, the DID and the host. This is how the
  emergency-bootstrap marker already works, because the offline commands hold no
  audit writer.

  The new audit variant is additive (`AuditEvent` is `#[non_exhaustive]`).

- **vtc**: Acl/grant on the signed door, with a passkey gesture bound to the grant ([#1641](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1641)) ([#1718](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1718))

`acl/grant` is the first verb on the VTC's signed-document door that confers
  administrative authority, and the reason none had moved: conferring admin
  needs a passkey gesture, the bearer route reads that from the session's live
  elevation, and a signed document has no session. `admin_signer` builds its
  claims with an empty `session_id`, so the gate could only ever fail closed.

  The design (`vtc-operation-bound-step-up.md`, #1713) binds the gesture to the
  one operation instead, as VTI-APV-003 now permits and VTI-APV-015 describes
  (dtgwg-vti-spec#40), using the wire dtgwg-trust-tasks-tf#631 published in
  trust-tasks-rs 0.22.7:

  1. A signed `acl/grant` that would confer admin authority runs every check the
     bearer route runs — the same `plan_grant` — and then finds no gesture for
     `(acting admin, digest of type + payload)`. It starts a WebAuthn ceremony
     over the acting admin's own passkeys, parks it for 300 s, and refuses
     `permissionDenied` with the ceremony inline as `details.stepUpRequest`: an
     `approve-request/0.3` payload with `boundTo` (the digest salted with the
     challenge) and no `sessionId`. The spine releases the refused document's
     `id`.
  2. The admin answers with `auth/step-up/approve-response/0.4` carrying
     `webauthn` evidence. The assertion must verify against the parked ceremony,
     assert user verification, and come from a passkey registered to the acting
     admin. The answer is `recorded`; nothing is elevated.
  3. The identical document is sent again. The recorded gesture is removed before
     the grant commits, so it authorizes that grant once and nothing else.

  A console key acts as its admin, so it can sign the grant and redeem the
  gesture, but cannot make one: only a `webauthn` assertion records a gesture,
  and a `didSigned` or absent `evidence` is refused `noGate`. The bearer route is
  unchanged and keeps its session gate; the two doors now share `plan_grant` and
  `commit_grant` and differ only in where the gesture is read from.

  - `vtc-service/src/acl/bound_step_up.rs`: the digest (`vtc/step-up/v1\0`,
    length-prefixed URI and JCS payload, SHA-256 multihash), the pending and
    redeemable marks, and the TTL sweep. New keyspace `step_up_marks`, excluded
    from backup.
  - `vti-common`: `AuditEvent::OperationStepUpRecorded` names the task, the salted
    `boundTo` and the credential. `AuditEvent` is `#[non_exhaustive]`, so the
    variant is additive.
  - trust-tasks-rs floor raised to 0.22.7 for `approve-request/0.3` and
    `approve-response/0.4`.

  `tests/signed_step_up.rs` drives the loop with the soft authenticator and holds
  the refusals the design lists: a gesture for one grant does not authorize
  another, a spent gesture is gone, a challenge is answered once, a signature
  alone records nothing, a silent (non-UV) assertion and another admin's passkey
  are refused, a grant that confers nothing asks for no gesture, and a grant that
  would be refused anyway never asks.

  One difference from the design note, recorded in its new §8: the gate is not a
  spine step ahead of dispatch. Whether a grant needs a gesture depends on the
  entry it would replace, and a gesture must not be asked for a grant another
  check would refuse, so the verb calls the gate between `plan_grant` and
  `commit_grant`. The handler is transport-neutral, so REST, DIDComm and TSP
  still reach the same call.

  `acl/change-role` is next, then VTI-APV-014's second-party consent.



### Changed

- **vti-common**: Share the durable Trust Task push engine between nodes ([#1760](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1760))

#1754 gave the VTC a push engine that picks TSP > DIDComm > REST by what the
  recipient's DID document advertises. It records each push durably, queues one
  outbox attempt per transport, settles on delivery evidence and escalates when
  an attempt yields none (VTI-TRN-030, -040, -041, -042). The VTA's own pushes
  (`consent_request::push_one`) are still best-effort TSP followed by DIDComm,
  and to adopt the same model the engine has to live somewhere both nodes can
  reach.

  It moves unchanged to `vti_common::trust_task_push`. The node lends it what is
  its own through a `PushContext`: the records keyspace, the outbox, the
  resolver, its messaging handle and whether it can send TSP. The REST transport
  takes its HTTP client, so each node supplies its foreign-fetch profile.
  `vtc-service::member_push` is now that adapter, and its call sites are
  unchanged.

  The outbox transport ids keep their `member-push-*` values, so attempts queued
  before an upgrade still drain after it. `vti-common`'s `tsp` feature now also
  enables `affinidi-tdk/tsp` and `vta-sdk/tsp` for the TSP transport. That
  exposed two items in `vta-sdk` gated on `tsp` but used only with `client`,
  which are now gated on both.

  The VTA moving onto the engine is a follow-up.

- **vti-common**: Move the task-consent core out of vta-policy so the VTC can share it (VTI-APV-014) ([#1730](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1730))

VTI-APV-014 requires consent from a party other than the requester before
  anyone is granted unrestricted act scope. The VTC is to meet it with the same
  `task-consent/*` ceremony the VTA runs (VTI-VTC-020: one model, not a parallel
  one), but the ceremony's data layer lived in `vta-policy`, which the VTC cannot
  depend on. This moves it to `vti-common` first, so the VTC work that follows
  reuses it rather than copying it.

  - `vta-policy/src/consent.rs` -> `vti_common::task_consent` and
    `vta-policy/src/effects.rs` -> `vti_common::task_consent::effects`, moved
    with their history. `vta_policy::{consent, effects}` re-export them, so
    every existing path still resolves and the VTA's behaviour is unchanged.
  - `domain_digest(domain, type_uri, payload, salt)` exposes the digest
    construction for another domain tag. The VTC's operation-bound step-up
    carried a byte-for-byte copy of it under `vtc/step-up/v1\0`; it now calls
    this instead.
  - `digest_matches_its_pinned_vectors` pins both domains against vectors
    computed independently of this code, so the move provably changed no
    digest: a stored pending or grant, and a mark in flight, still resolve
    after an upgrade.
  - The `vta/task-consent/v1\0` tag is kept, since it keys the pendings and
    grants in flight. It separates this digest from others, not one node from
    another, because a pending never leaves the node that minted it.

  No wire change and no behaviour change.

- **vti-common**: Move the node-neutral backup transfer core out of vta-backup ([#1641](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1641)) ([#1721](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1721))

The community node needs the backup transfer the agent already has. A VTC
  backup, like any real node's, is too large for one Trust Task document, and the
  node-neutral `backup/*` family (trustoverip/dtgwg-trust-tasks-tf#633, released
  in trust-tasks-rs 0.22.7) is how it moves: a bundle, a manifest committed before
  any byte moves, chunks pulled and pushed by index, a finalize that checks the
  assembled bytes before trusting them.

  `vta-backup` implements all of that for `vta/backup/*`, but the VTC cannot
  depend on it — it pulls `vta-config`, `vta-keys`, `vta-support` and `vta-webvh`.
  Only a thin layer of it is the agent's: serializing the agent's state into an
  envelope, and applying one. The rest never asked what a bundle contains.

  So that rest moves to `vti_common::backup_transfer`, which both nodes already
  depend on for storage and auth:

  - `bundle_store` — the `BundleRecord` state machine, token minting and the
    constant-time token check (was `vta_backup::backup_bundle_store`);
  - `sweeper` — TTL expiry and retention (was `vta_backup::backup_bundle_sweeper`);
  - `chunked` — staging, the chunk plan, `get_chunk`, `initiate_import`,
    `put_chunk`, `finalize_precheck` and the per-DID rate limiter (was
    `vta_backup::ops::chunked`), plus `check_initiate` and a node-neutral chunked
    `complete_export`;
  - the ownership, kind, TTL and open-bundle-cap rules, and `abort`, from
    `vta_backup::ops::descriptors`.

  Files moved with `git mv`, so their history follows them. `vta-backup`
  re-exports every moved module under its old path, keeps `initiate_export`
  (which serializes the agent's state and hands the bytes to `stage_export`), and
  routes `abort_bundle` through the shared `abort`. No behaviour changes, and no
  public path in `vta-backup` disappears.

  `vti-common` gains `subtle`, and now declares the tokio `fs` and `io-util`
  features the moved code uses. `vta-backup` had used `tokio::fs` without
  declaring `fs`, building only by feature unification.

  The 32 moved tests run in `vti-common`, and `vta-backup`'s own suite (54) is
  unchanged. The VTC's `backup/*` handlers follow in the next change.



### Fixed

- **vta-service**: Require a document proof bound to the sender on every DIDComm and TSP trust task ([#1739](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1739))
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

- **vtc**: Unrestricted admin needs another admin's consent (VTI-APV-014) ([#1741](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1741))

* security(vtc)!: unrestricted admin needs another admin's consent (VTI-APV-014)

- **auth**: Retire the superseded refresh token when a DID logs in again ([#1683](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1683))

* security(auth)!: retire the superseded refresh token when a DID logs in again

  Rotation makes a stolen refresh token worth one use, and reuse detection
  notices it when it comes back. Neither could see a token that is never
  presented twice.

  `/auth/` is keyed per DID and overwrites `session:{did}`, but the reverse
  index is a separate `refresh:{hash}` row per token, and `/auth/refresh`
  authorises from that index alone — it never consults
  `session.refresh_token`. A login that merely added its own index row left
  the previous one live, so one account carried two working chains that
  shared no token: each refreshed into its own successor, no replay ever
  occurred, and detection never fired. A token stolen before a re-login kept
  working indefinitely and silently, alongside its owner's, and the one
  recovery step a user can take unaided — logging in again — did nothing to
  it.

  `handle_authenticate` now retires the outgoing token. It reads the prior
  session's `refresh_token` before `store_session` overwrites the row,
  removes that token's index entry with the atomic claim-and-delete (so two
  racing logins cannot both retire it, preserving VTI-SES-030), and leaves a
  tombstone in its place. Ordered after the new chain is durable, as on the
  rotation path; both writes log on error rather than failing a login that
  has already committed and minted its tokens.

  `RefreshTombstone` gains `cause` to record why a token was retired.
  `Superseded` is excluded from the innocent-retry grace window on purpose:
  that concession answers a lost rotation response, and a client that has
  just logged in holds its replacement. Honouring a replay there would have
  handed the new token to whoever replayed a pre-login theft — strictly worse
  than the gap being closed.

  Replaying a superseded token is refused and audited as
  `AuthAuditEvent::RefreshSuperseded` (`warn!`, `security_alert = true`), but
  the session is left running. Unlike reuse, the presented token is already
  dead — the login took its index — so revoking adds nothing against a thief,
  while the ordinary cause is a second device still holding what it was
  issued before the user signed in elsewhere. Killing the session there would
  sign out the client that is demonstrably current, and the re-login it
  forces would set the same trap again. The event still carries
  `security_alert` because a pre-login theft and a stale device are
  indistinguishable from the node's side; only an operator correlating them
  can say which it was.

  `cleanup_expired_sessions` now also sweeps `refresh:` entries that their
  session no longer names. Retirement fixes new logins but cannot reach
  entries already written, and those rows carry no TTL and are not inert: an
  orphan resolves again as soon as its DID has a session row, so it outlives
  a revocation and returns at the next login. The sweep is safe against a
  concurrent login or rotation because every writer stores the session row
  before its index entry, so an entry that disagrees with its row is stale
  rather than half-written.

  Also in this change: `RefreshReuseDetected` takes its `did` from the
  tombstone, so the alert names the account on the `SessionGone` path where
  the session row is absent by definition; the lost-response retry log
  carries `audit = true`, since a stable session id had left it
  indistinguishable from an ordinary rotation; and the module header no
  longer describes a delete-and-recreate the handler stopped doing.

  `refresh_reuse_grace` stays at 30s, now documented as a starting point
  rather than a ceiling — a client only discovers a lost response when its
  own HTTP timeout fires, so a deployment whose clients retry later than that
  may want 60s. It is a user-experience call, not a security one: the
  successor-unspent condition, not the clock, is what keeps the concession
  narrow. `0` still disables it entirely.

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



## [0.25.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.24.0...vti-common-v0.25.0) — 2026-09-24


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



## [0.24.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.23.1...vti-common-v0.24.0) — 2026-09-23


### Added

- **vtc**: A console signing key is a credential of the operator's admin DID ([#1692](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1692))

Server side of #1684, against the design note merged in #1685
  (`vtc-console-signing.md`, Option A). The admin console cannot author a signed
  Trust Task document, which is what keeps every bearer route #1641 would retire
  mounted — 34 of the 49 are console-reachable, including all four #1681 kept.

  A console signing key is a credential of the operator's existing admin DID, the
  way a passkey is. Not an identity of its own and not an ACL row: giving a
  console key its own admin row is self-promotion by a longer path, and #1658's
  `Invariant::SelfPromotion` (VTI-OPS-050) refuses it. What the VTC stores is a
  delegation — "console key K may act as admin DID D" — which confers no role.
  Authority remains D's ACL row, read at execution time, so the property #1681
  established (`admin_signer` never consults `sessions_ks`) survives intact.

  - `console_keys` keyspace, `console_key:<consoleDid>` → the delegation, and
    EXCLUDED_FROM_BACKUP. That exclusion is a security decision rather than
    housekeeping: a restore into a rebuilt host, a staging clone or different
    hands must not hand a browser profile the ability to sign as an administrator
    again.
  - Enrolment behind `AdminAuth` plus `acl::elevation::verified`, which reads the
    session row — a stolen session alone cannot leave a signing key behind. The
    subject is the proven caller and the body cannot name it, so self-targeted is
    the only case this surface can express. That inverts `acl/grant`'s rule
    deliberately: a delegation confers nothing, so there is nothing to promote,
    and it is a credential of your own identity.
  - `admin_signer` gains one step. A signer with no ACL row of its own may be a
    delegated console key, in which case the delegating admin's row is resolved,
    at execution time, as before. A signer that has a row is answered by that row,
    including when it refuses — tighter than the note's sketch, so a stale
    delegation cannot route around a demotion.
  - List and revoke on the passkey management model. Revocation tombstones the row
    (a burned key cannot be re-enrolled), takes effect on the next document, and
    needs no second factor: an operator who suspects a browser should not have to
    find their authenticator before disowning it.
  - `AdminConsoleKeyEnrolled` / `AdminConsoleKeyRevoked` audit events.

  No published Trust Task covers this. `device/register/0.1` registers a device as
  a consumer in its own right, with a granted `Capability` set — the shape
  VTI-OPS-050 refuses here — and `auth/passkey/*` is WebAuthn end to end. So the
  three routes are mounted without a Trust-Task binding, the same exemption
  `relationships::{suspend,restore}` carries, and `routes/admin/console_keys.rs`
  records what the upstream `auth/signing-key/{enroll,list,revoke}` family should
  be. The bodies here are already those payloads.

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



## [0.23.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.23.0...vti-common-v0.23.1) — 2026-09-23


### Fixed

- **auth**: Consume the challenge before minting, atomically ([#1664](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1664))

`handle_authenticate` read the challenge row, checked it was in
  `ChallengeSent`, then looked up the ACL and minted tokens, and only after
  all that deleted the row. Those are awaits, and the row stayed alive across
  them, so two interleaved presentations of the same signed envelope both
  passed the state check and both minted. Sequentially it was correct; under
  concurrency the single-use challenge was not single-use ([#1656](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1656)).

  Sessions coalesce per DID (last write wins, access token pinned by
  `token_id`), so an attacker who captured a correctly-addressed envelope and
  replayed it inside the freshness window while the holder signed in could win
  the race, hold the session as the holder, and supersede the holder's own
  access token.



## [0.23.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.22.0...vti-common-v0.23.0) — 2026-09-22


### Added

- **backup**: A backup is the whole agent, and restores between plain, hardened and TEE VTAs ([#1655](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1655))

A backup now carries every row of every keyspace in vta_keyspaces::BACKED_UP
  (format vta-backup-v2) and restores into a plain, hardened or Nitro-enclave
  VTA from any of them. VTI-VTA-001, VTI-VTA-050, VTI-VTA-051, VTI-KEY-033.

- **vtc**: Deliver an invitation to the DID it admits — pushed as an offer, or as a QR ([#1648](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1648))

Keyring VTI-21 and VTI-32. `vtc/invitations/issue` returned the signed
  invitation to the inviter once and nothing carried it further, and the
  credential was too large for a QR code (the console said so).

  `vtc/invitations/deliver/0.1` (`POST /v1/invitations/deliver`, inviter
  roles) records a single-use OID4VCI offer for the invitation, bound to the
  invited DID and withdrawing any earlier one, then either sends it to that
  DID as a `credential-exchange/offer` over DIDComm (`message`; `noRoute`,
  422, when the DID advertises no DIDComm service) or returns it (`offer`).
  The offer names the credential rather than containing it, so it fits a QR
  code as an `openid-credential-offer://` link.

  The invitation is released only through `credential-exchange/request` with
  a key-binding proof by the invited DID's key, so a photographed code admits
  no one else. Two things that required:

  - Key-binding proofs now verify for a holder of any DID method: the `kid`
    resolves through the community's DID resolver (`DidVmResolver`), where
    the verifier refused anything but a `did:key`. `redeem` and
    `issue_on_request` take the resolver.
  - `POST /v1/credential-exchange/request` redeems over HTTPS, for an invitee
    with no messaging service. Unauthenticated, on the rate-limited unauth
    chain: the proof is the authority. It answers with the
    `credential-exchange/issue` payload a messaging binding sends on-thread.

  The signed invitation is kept on its registry row so it can be delivered
  later (never listed). Invitations issued before this cannot be delivered
  and say to reissue. The admin console gets Send and QR-offer buttons on
  each live invitation. AuditEvent::InvitationDelivered.



### Fixed

- **auth**: A signed REST sign-in must be addressed to the service that receives it ([#1646](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1646))


## [0.22.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.21.0...vti-common-v0.22.0) — 2026-09-22


### Added

- **vtc**: A self-hosted community installs its own DID log over did-management/did/register ([#1632](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1632))

Keyring VTI-35. A community whose DID is `did:webvh:<scid>:<host>` serves
  its own did.jsonl, but the VTA holds the keys that extend it and cannot
  reach the community's copy, and the VTC keeps no VTA credential after
  setup. So an entry the VTA appends later — a TSP transport added to the
  community's services, a key rotated — had no way to the community except
  an operator copying the file by hand. (A community on a DID host needs
  none of this: the VTA publishes each entry to the host itself.)

  The VTC now answers `did-management/did/register/0.1` — the task a DID
  owner sends a DID host, where a second register with a longer log is an
  update — for its own DID at the root slot `.well-known`, over
  `POST /v1/admin/did/register` (super-admin). Before serving, it verifies
  the whole log (every entry's proof under the update keys in force, SCID,
  hash chain), that it is the community's own DID, and that every served
  entry survives unchanged as a prefix; then swaps the file atomically,
  with no restart. So an administrator's authority covers delivery only: a
  log the key holder did not sign, or one that moves the served log
  backwards, is refused whoever delivers it. The prefix rule is stricter
  than `register` alone and carries a consumer-minted code (SPEC §8.5).

  - `cnm did-log install --file did.jsonl`, fed by `pnm did-mgmt dids
    get-log`. It authenticates to the community directly, with the
    community's DID as the audience (`VtcClient::connect`), not through the
    profile's VTA session, whose audience is the VTA's DID — a VTC refuses
    that. The community DID comes from the log; the URL from its host.
  - `VtcClient::install_did_log`; `MockVtc::start_with` for a test VTC with
    a self-hosted DID; a live test authenticates and installs over HTTP.
  - AuditEvent::CommunityDidLogInstalled.
  - The redeploy hint for a DID the VTA manages but does not serve names
    the new command.

- **vtc**: Serve a member's credential bodies and show them in the admin console ([#1631](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1631))

`GET /v1/members/{did}/credentials`, bound to the now-published
  `vtc/members/credentials/0.1` (trustoverip/dtgwg-trust-tasks-tf#336,
  already in the locked trust-tasks-rs 0.21.11). AdminAuth. It reads the
  four fields #1213 keeps on the member row (`current_vmc`,
  `current_role_vec`, `member_vmc`, `member_vmc_bound`): no new storage and
  no new verification. `memberVmcBound` is the answer recorded at receipt,
  never recomputed.

  The response is the generated `specs::vtc::members::credentials::v0_1`
  type, documented through a new `vta_sdk::openapi::MemberCredentials01Response`
  wrapper. Bodies are carried as stored. `memberVmcReceivedAt` is only sent
  alongside `memberVmc`, because the spec says a maintainer MUST NOT send one
  without the other, and a row from before #1213 has the receipt time but no
  body.

  An unknown member gets a 404 whose body carries the spec's declared code,
  `vtc/members/credentials:notFound`, next to the usual `error` member.
  "Unknown" means what it means for `members/show`: no member row, or no ACL
  row, so a tombstoned member counts. A member who holds nothing gets a 200
  with every document absent and `memberVmcBound: false`, as the spec
  requires.

  The spec says a maintainer SHOULD record that the read happened, so every
  successful read writes a new `MemberCredentialsRead` audit event. The event
  names which documents were disclosed and never includes their contents.
  The audit write happens before the response. `AuditEvent` is
  `#[non_exhaustive]`, so the new variant does not break any consumer.

  A conformance witness checks the task. It builds its response with the
  handler's own `credentials_response`, over a row filled by the real
  `record_issued_credentials` / `record_member_vmc`, so it tests what the
  service sends rather than a hand-typed fixture.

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



## [0.21.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.20.2...vti-common-v0.21.0) — 2026-09-21


### Added

- **vtc**: A community can ask an applicant to tell it about themselves ([#1614](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1614))

Implements trustoverip/dtgwg-trust-tasks-tf#543 (trust-tasks-rs 0.21.9),
  design note docs/05-design-notes/persona-context-first.md §5.2. A join
  manifest could ask only for credentials, so a community wanting a
  display name had nothing to put on the "what's required" screen, and
  nothing connected the join ceremony to an applicant's persona.

  - Requested attributes are one community-level row beside the branding
    (`community/requested-attributes`, backed up with it), managed with
    admin GET/PUT /v1/community/requested-attributes (audited:
    CommunityRequestedAttributesUpdated, types added/removed only), and
    published as `requestedAttributes` on join-requests/manifest/0.2.
  - join-requests/submit/0.2 accepts `attributes`. Before anything is
    stored -- before the open-request dedup -- the answers are checked:
    a required type unanswered is attributesMissing, a type the manifest
    does not request is attributesUnrequested (refused, not trimmed), both
    with details.types. Accepted answers are stored on the request and
    returned by show/list as `attributes`. They are self-asserted and are
    never fed to the join policy.
  - Only the Trust Task form carries them: the legacy REST submit's holder
    signature covers a fixed member set that does not include them, so an
    answer there would be unsigned. A community that requires one refuses
    that route with attributesMissing.
  - VtcClient::requested_attributes / set_requested_attributes, and
    `cnm vetting ask show|set --require/--optional/--purpose/--nothing`.
  - vta_sdk::openapi gains JoinManifest02RequestedAttribute, rendered from
    the specification's own schema by JSON pointer (`Name@<pointer>`),
    because the spec declares the item inline; admin-ui openapi.json and
    wire.ts regenerated.



## [0.20.2](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.20.1...vti-common-v0.20.2) — 2026-09-21


## [0.20.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.20.0...vti-common-v0.20.1) — 2026-09-21


### Added

- **vtc**: Implement vtc/join-requests/supplement/0.1 — answer a deferral in place ([#1593](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1593))

Closes the second half of Keyring's KR-03, the one `join-requests/withdraw`
  ([#1591](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1591)) left open. A community that cannot decide a request on what it was
  given defers it and says what more it needs — and the applicant had nowhere to
  put the answer. The request stays open, the dedup guard refuses a second
  application, and the only exits were withdrawing (losing your place) or waiting
  for a retention sweep neither party controls. A deferral was a dead end dressed
  as a question.

  Spec'd upstream first (dtgwg-trust-tasks-tf #526, corrected by #531, shipped in
  trust-tasks-rs 0.21.6) and implemented here against the generated types.

  ## Submit and supplement now share one definition of every verdict effect

  `apply_verdict_to_request` is extracted out of `realize_join_verdict`, which
  could not be reused as-is because it opens with `JoinRequest::new` — it decides
  a request it is creating, and a supplement decides one that already exists. The
  extraction is the point rather than a tidy-up: an admission granted by a
  supplement must mean exactly what one granted by a submission means, and two
  copies of the effect table would eventually disagree.

  The response needs no such care because it is already shared —
  `outcome_to_verdict` and `verdict_response` are submit's, and a supplement's
  `{requestId, verdict}` *is* a submission's. A client reads both with one code
  path, which is why the spec chose that shape.

  ## Vetting travels in the presentation, and the first draft of the spec said otherwise

  `vetting_facts` reads attestations out of the VP's `verifiableCredential`
  array (`vetting_credentials(vp)`). The per-request `StoredVettingFacts` row
  looks like it contradicts that — it is keyed by request id and written on every
  submit — but nothing reads it into a decision: it serves the admin view, the
  vetter sweep, and tracing a withdrawn statement to the admissions it counted
  toward.

  So a supplement that omits the attestations is one with no vetting, and this
  implementation does not quietly carry the superseded ones forward. Doing so
  would decide the request on evidence the applicant is no longer presenting —
  the same defect as merging the two presentations, by a different route. #526
  asserted the opposite; I found it writing this code, and #531 corrected the
  specification.

  ## Other decisions

  **Only a deferred request.** A `Pending` one waits on the community, not the
  applicant; accepting evidence into it would replace what a maintainer is
  mid-review on, leaving the document they were reading no longer the one they
  were asked to decide. `notAwaitingEvidence`, with an annex naming the request.

  **An invitation presented now counts.** The policy re-runs over the whole new
  presentation, and a VIC in it is part of that presentation. Consumption routes
  through the extracted applier, so the burn happens once and on the same path a
  submission's does.

  **`JoinRequestSupplemented`, not `JoinRequestSubmitted`.** Nothing was
  submitted. Conflating them would make a community's audit trail report more
  applications than it received, and lose that an admission was granted on the
  second set of evidence. `AuditEvent` is `#[non_exhaustive]`, so additive.

  ## Tests

  Five, including a dispatcher-level one pinning all three spec-declared codes.
  The deferred-only guard was verified to fail its test when removed. The
  ownership test asserts the *rendered messages* of "not yours" and "does not
  exist" are equal, not merely that both refuse — equality is what makes the task
  useless as an id oracle.



## [0.20.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.19.3...vti-common-v0.20.0) — 2026-09-20


### Added

- **vtc**: Add vtc/join-requests/withdraw/0.1 — the applicant closes their own request ([#1591](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1591))

Keyring finding KR-03. An applicant could open a join request and then had no
  way to close it. A `deferred` request — the community answered `requestMore` —
  was the sharp case: it stays open forever, the dedup guard in `submit_inner`
  keeps matching the row so no resubmission is possible, and the only exit was
  to ask a community admin to reject it, which records the wrong outcome for
  what is actually the applicant changing their mind. Nothing but the retention
  sweeper ever closed it, on a schedule neither party controls.

  The task was spec'd upstream first (dtgwg-trust-tasks-tf #518, shipped in
  trust-tasks-rs 0.21.5) and is implemented here against the generated types.
  Payload, response and the `withdrawn` status all come from
  `trust_tasks_rs::specs::vtc::join_requests::withdraw` — never a local copy.

  ## Authorization is ownership, not membership

  An applicant holds neither a role nor a capability; that is what they are
  applying for. So the entitlement is that the proven caller is the applicant
  recorded on the request. `resolve_holder` supplies the proof — authcrypt
  sender on DIDComm, document proof signer on REST — exactly as `self-remove`
  does.

  ## The two refusals are shaped differently on purpose

    * A request that does not exist and one belonging to somebody else both
      answer `notFound`. Separating them would let a caller probe whether a
      given request id exists on this community — the same enumeration-
      resistance reasoning the vault read paths use.
    * An already-decided request answers `alreadyDecided`, because the applicant
      is entitled to the outcome of their own request and no retry changes it.

  Both go out as the extended codes the spec declares rather than through the
  generic `AppError` → reject mapping, which flattens `NotFound` and `Gone` into
  a bare `taskFailed` carrying only English. Telling "nothing to withdraw" apart
  from "already decided" without parsing prose is the whole reason the spec
  declares two codes, so a dispatcher-level test pins them.

  ## requestId is optional

  For the same reason it is optional on the status poll: an applicant whose
  submit response was lost never received one, and the id-less form is all they
  have. A supplied id is preferred over inferring from the caller, as the spec
  requires.

  ## Where the applicant's reason goes

  To the audit log, not onto the row. `JoinRequest` is a canonically-typed wire
  shape with no member for it, and `decision` means *refusal* — writing it there
  would make a withdrawn request read as rejected.
  `AuditEvent::JoinRequestWithdrawn` carries the reason alongside the previous
  status, and is the one join event whose actor and subject are the same party.
  `AuditEvent` is `#[non_exhaustive]`, so the new variant is additive.

  ## Also, partially, KR-04

  The same defect seen from the other side: the duplicate-submit `Conflict` said
  "withdraw or await its decision" while naming neither the status nor any
  withdraw mechanism. It now names both — `pending` is waiting on the community
  and will move on its own, `deferred` is waiting on the applicant and is the
  case this task exists for.

  KR-04's remaining half is not in this PR and needs an upstream change first:
  making that refusal a *typed* answer requires a `requestAlreadyOpen` code on
  `vtc/join-requests/submit`, which declares no such code today. Likewise the
  second half of KR-03 — letting a deferred applicant supplement the existing
  request rather than open a second one — is a task that does not exist yet.
  Both are follow-ups.

  ## Dependency

  The `trust-tasks-rs` workspace requirement moves 0.21.4 -> 0.21.5 because
  `vta-sdk` re-exports the generated module in its public API, so a consumer
  resolving 0.21.4 would not build. The three unrelated lines in Cargo.lock
  (`syn`, two `base64`) are pre-existing drift between the committed lock and
  what cargo resolves — any `cargo update` of any package rewrites them.

  A conformance witness is added in `trust_tasks/conformance.rs`, projected
  through the same generated builder the handler returns through rather than
  transcribed.

- **vtc**: Keep an active admin signed in, and make the idle timeout settable ([#1586](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1586))

An admin was thrown out of the console on a hard cliff, with no warning and
  no way to change it. The cliff was also shorter than the config suggested
  and differed by sign-in door: passkey login mints at `acr=aal2`, and the
  aal2 access TTL is a third of the base, so the cookie died after 300s —
  of wall-clock, not idle time. Working continuously made no difference,
  because the request path never wrote to the session row. The first sign of
  expiry was a request failing.

  Tokens stay short and rotating. The idle timeout becomes a separate
  server-side policy measured on `Session.last_seen`:

  - `last_seen` advances on cookie-borne requests — the console doing
    something — and not on bearer ones, which are the CLIs and service
    integrations, have no idle timeout, and would otherwise pay a store
    write per call.
  - `handle_refresh` refuses once `now - last_seen` exceeds the configured
    timeout, with its own error rather than the generic "authentication
    failed" the other auth failures share. Reaching that point proves
    possession of a valid refresh token, so there is nobody left to withhold
    the reason from, and "you were away" sends an operator somewhere
    different from "your session hit its ceiling".
  - The console renews before expiry, single-flight, and re-probes `whoami`
    before declaring a session dead — rotation is atomic, so two tabs
    renewing together means one is refused on a perfectly live session.

  Refresh no longer resets `last_seen`. It used to set it to `now`, which
  would have made the timeout unreachable: the renewal timer would push the
  deadline out on every cycle. Rotating a token is the client's timer, not
  the operator. Safe for the sweeper, which judges refresh-bearing sessions
  by `refresh_expires_at` and never reads `last_seen`.

  `/v1/auth/refresh` is no longer CSRF-exempt. That exemption was sound only
  while the sole credential was a token in the request body, which an
  attacker cannot read. A refresh cookie the browser attaches automatically
  removes the property, and a forged cross-site refresh would rotate the
  victim's token away — a logout DoS. Body-token callers carry no session
  cookie and still pass unenforced, so SDK and CLI clients are unaffected.

  `auth.admin_idle_timeout` joins the runtime config registry, bounded
  60s-86400s by a new `U64Range` kind so a scripted `config/patch` is held to
  the same limits as the console. Save is PATCH + reload, because PATCH alone
  persists the override without touching the running config.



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

- **rate-limit**: Key the per-IP limiter on trusted-proxy CIDRs, not a global XFF flag ([#1562](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1562))

* fix(rate-limit)!: key the per-IP limiter on trusted-proxy CIDRs, not a global XFF flag

  Replaces the boolean `trust_xff` flag with `trust_xff_cidrs: Vec<CIDR>` (VTA + VTC). The per-IP rate limiter now reads `X-Forwarded-For` only when the request's peer address falls inside an explicit trusted-proxy CIDR allowlist, keying on the rightmost entry.

  Fixes two issues with the old flag: an untrusted peer could forge a leading XFF entry to evade its own limit, and every request behind a trusted proxy shared one bucket — one client's burst could 429 unrelated clients.

  Breaking config change: replace `trust_xff = true/false` with `trust_xff_cidrs = ["<cidr>", ...]`.



## [0.19.3](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.19.2...vti-common-v0.19.3) — 2026-09-18


### Added

- **vtc**: Let a community choose whether it answers the join manifest publicly ([#1563](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1563))

The join manifest is a public read by design — an applicant has to know
  what is asked of them before they disclose anything, which is the whole of
  informed non-application — and `POST /v1/trust-tasks` answers it with no
  session at all. That is what lets someone read a community's admission
  criteria on their very first join, when they have no messaging channel to
  ask over.

  It was also unconditional. A closed or invite-only community had no way to
  say "you can learn what we require once you are talking to us", short of
  not running the endpoint.

  `GET`/`PUT /v1/community/join-discovery` is that choice, with a "Joining"
  card on the console's Community profile page. Off refuses only a caller the
  community cannot name: an identified one — a signed Trust Task document
  over REST, or an authcrypt DIDComm sender — is answered exactly as before,
  because refusing those would break the join ceremony rather than close
  anything. The refusal says how to ask rather than only that it failed.

  The default is `true`. Every community answered before this existed, and a
  default of `false` would stop answering applicants who were being answered
  yesterday, for operators who never chose it — a setting that changes
  behaviour nobody opted into is a regression with a checkbox.

  Its own keyspace row, beside `branding`, rather than a member of the
  community profile: `vtc/community/profile/show/0.1` is a published schema
  with `additionalProperties: false` and `ProfileWithStatus` flattens the
  profile into its response, so a new profile member is a new member of a
  canonical answer this service is not the place to add. The conformance
  witness caught exactly that on the first attempt, which is what it is for.
  The profile is a published description of the community; this is an
  operational choice about how one endpoint behaves.

  Turning it off is its own audit event. "When did we stop publishing our
  admission criteria, and who decided?" is a question an operator is later
  asked, and a line in a profile field-diff is a poor answer.



## [0.19.2](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.19.1...vti-common-v0.19.2) — 2026-09-18


## [0.19.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.19.0...vti-common-v0.19.1) — 2026-09-17


### Added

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



## [0.19.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.18.9...vti-common-v0.19.0) — 2026-09-17


### Added

- **tsp**: Surface §7.2.2 relationship-gate drops as telemetry (D8) ([#1536](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1536))

The event that was invisible when the recovery workstream's incident happened — an inbound TSP application message dropped because the VTA holds no relationship with the sender — is now a queryable telemetry event, so a spike is an operational alarm rather than a scatter of error logs (design note tsp-relationship-recovery.md, D8).

  - vti-common: new TelemetryKind::TspRelationshipDropped (BREAKING — the enum is not non_exhaustive; carries a count field). No internal exhaustive match breaks — all sites construct.

  - vta-service build_messaging injects an Arc<AtomicU64> into the ATM via with_relationship_drop_counter (affinidi-messaging-sdk 0.26.7); the SDK gate increments it on every drop.

  - A drop_telemetry_loop spawned ONCE at server startup samples the counter each minute and records a TspRelationshipDropped event with the delta. Spawned beside the eviction sweep, not in build_messaging (which re-runs per reconnect).

  tsp-gated; non-tsp build unaffected. release-plz owns the version bump (the semver-report red is expected for the breaking variant).



## [0.18.9](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.18.8...vti-common-v0.18.9) — 2026-09-16


## [0.18.8](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.18.7...vti-common-v0.18.8) — 2026-09-16


## [0.18.7](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.18.6...vti-common-v0.18.7) — 2026-09-16


## [0.18.6](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.18.5...vti-common-v0.18.6) — 2026-09-15


## [0.18.5](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.18.4...vti-common-v0.18.5) — 2026-09-12


## [0.18.4](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.18.3...vti-common-v0.18.4) — 2026-09-10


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

- **audit**: Give the VTA an audit key of its own ([#1419](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1419))

Two pieces, both inert until the sink uses them.

  ensure_initial_random establishes a key from the OS random source
  rather than from a seed. The key's job is to be a stable handle for
  actor and target identifiers — exist before the first write, stay
  retrievable while any envelope references it, be rotatable — and
  nothing about that requires it to be derivable. What derivation adds is
  a second copy of the key wherever the seed is, so a node whose recovery
  story is a mnemonic has an audit key that anyone holding the mnemonic
  can recompute. Since the commitment exists so an erasure can null the
  plaintext while the row stays correlatable, that makes the erasure
  reversible by brute force over the identifiers the node has seen.

  The cost is that the key is not regenerable, so the keyspace holding it
  joins the backed-up set. Without it a restored log still verifies as a
  chain and still says what happened, but no entry can be checked against
  a candidate identifier again.

  The keyspace is separate from the audit log because the two have
  opposite lifetimes: entries are erased when their retention expires,
  and a key must outlive every entry that references it. Neither cascades
  on a DID deletion, for the reason the audit log already does not.

- **audit**: Let the writer serve a keyspace that predates chaining ([#1413](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1413))

Two changes to AuditWriter, both needed before a VTA can use it and
  neither altering what a VTC does.

  The storage key becomes configurable. A keyspace that already holds
  rows has an ordering, and a writer that ignores it produces a log whose
  newest entry is not its last key — which breaks chain-head recovery and
  every reader that pages in key order. A VTA's audit keyspace is exactly
  that: it holds log:<zero-padded-epoch>:<uuid> rows, and those sort
  after an RFC 3339 timestamp. The default is unchanged, so a fresh
  keyspace needs nothing.

  Chain-head recovery walks back to the newest row that is an envelope
  rather than assuming the last row is one. Without it the first chained
  write against a VTA's keyspace fails, because the row beside it was
  written before the scheme existed. Deserialization is the test rather
  than the key, since the key format now belongs to the caller.

  Tests cover both: a pre-chain row does not stop the first chained write
  and the entry anchors at genesis, and a custom key still recovers the
  head across a restart so the second entry chains to the first.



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



## [0.18.2](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.18.1...vti-common-v0.18.2) — 2026-09-09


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



## [0.18.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.18.0...vti-common-v0.18.1) — 2026-09-08


## [0.18.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.17.0...vti-common-v0.18.0) — 2026-09-07


### Added

- **acl**: Enforce an entry's capabilities, and give an operator a way to set them ([#1279](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1279))


### Fixed

- **acl**: Let the role an agent runs as reach the room oracle ([#1275](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1275))

The room presentation oracle exists for one consumer: an agent holding
  strictly less than its human, asking its principal's VTA to mint a scoped
  presentation and to open what it cannot decrypt. `application` is the role
  such an agent runs as - `vta-agent-memory` grants exactly it - and it held
  neither `RoomPresent` nor `RoomOpen`, so the one consumer the oracle was
  built for could not call it.

  The gates are role-derived (`role_has_capability` reads the role and nothing
  else), so there was no way to grant the capability to a particular entry
  either. The workaround an operator reaches for is worse than the grant:
  running the agent as `initiator`, which carries `KeyMint` and `DeviceAdmin`
  besides.

  Neither capability widens what this role can do. `RoomPresent` mints a leaf
  attenuated from the principal's own room authority - one action, one room,
  four hours, bound to the caller - and the role already holds `Sign`, which is
  the principal's key over arbitrary bytes and therefore strictly more.
  `RoomOpen` decrypts a room record under a group key the VTA already holds,
  and the same role can already read the credential vault. `Reader` and
  `Monitor` get neither, and a test pins that: minting a credential on a
  principal's behalf is not a read.

  Also corrects two doc comments that described enforcement that does not
  exist. `AclEntry::capabilities` said the auth layer falls back to the
  role-derived set when it is empty, which reads as "and uses this set when it
  is not" - but no gate consults the field, the authenticated claims carry no
  capability set, and nothing over the wire can set it. It is read in exactly
  one place, to describe a registered device's authority in a binding listing.
  A reader who believed otherwise would think an entry was least-privileged
  when it holds everything its role does, so the field and
  `role_has_capability` now say what is true. Making it real means carrying the
  set in the claims and giving the ACL surface a way to set it - a separate
  change with its own design question about whether an entry's set may widen
  beyond its role or only narrow within it.



## [0.17.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.16.2...vti-common-v0.17.0) — 2026-09-07


### Added

- **vti-common**: Make Capability and AuditEvent non-exhaustive ([#1262](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1262))

Both enums are designed to grow — `Capability` gains an entry whenever the agent
  gains a power worth gating separately, and `AuditEvent`'s own doc comment says
  variants arrive alongside the features that emit them. Neither was
  `#[non_exhaustive]`, so every one of those additions was a breaking change for
  anyone matching on them.

  That is not hypothetical. `MemoryRead`, `MemoryWrite`, `RoomPresent`, `RoomOpen`
  and `AuditEvent::RoomOperation` went out in vti-common 0.16.2 — a PATCH release —
  so a downstream exhaustive `match` stopped compiling on a routine `cargo update`,
  with the caret requirement picking it up automatically.

  The cost inside this workspace is zero: nothing here matches exhaustively on
  either type. Every reference constructs a variant as a value, and the only
  `match self` sits in `vti-common` itself, where the attribute has no effect.
  Checked before writing it, not after.

  Downstream code now needs a `_ =>` arm, and that is the point rather than the
  price. A capability a consumer has never heard of is precisely the one it must
  not silently treat as granted, and an audit event it cannot name still has to be
  recorded; a wildcard arm forces both decisions to be written down instead of
  being decided by a compile error at the wrong moment.

  Deliberately NOT applied to the sixteen `vta-sdk` wire structs that broke the
  same way when they gained `ext`. `#[non_exhaustive]` on a struct removes literal
  construction from outside the crate entirely — functional update with
  `..Default::default()` included, which is the part people assume still works — so
  all sixteen would need constructors or builders. That is a redesign of the public
  SDK surface, not cleanup, and the safety half is now covered anyway: a new field
  forces a breaking bump and #1256's guard makes that stick. Worth doing
  deliberately, in its own change.

  Breaking for external consumers, so this needs the minor slot (0.17.0) rather
  than a patch. The guard added in #1256 will now say so if the release proposes
  otherwise — which makes this its first live exercise of the failure path.



## [0.16.2](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.16.1...vti-common-v0.16.2) — 2026-09-06


### Added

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

- **rooms**: Audit every room operation, without learning who ([#1244](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1244))

Room operations wrote no audit entry at all. Every other consequential
  VTC surface does - join, members, credentials, backup - and the VTA has
  a census whose stated position is that a task which did its work and
  left no trace is a gap with no defensible reading. The rooms family was
  that gap.

  Reads are audited alongside writes, and on shared material they are the
  more interesting half: a write log says what a room contains, a read log
  says who has seen it, which is the question an incident review actually
  asks. Listing and fetching are distinct actions in the log - both are
   on the authority axis and different events to anyone reading it.

  The part worth the review time is which actor may be recorded.

  Every host has audit machinery and every one of them wants to write the
  acting party's DID into it. On a private room that single line hands the
  host the membership it was built never to learn - assembled one entry at
  a time by the component least able to notice it is doing so. It is a
  silent failure: nothing breaks, no test goes red, and the log looks
  exactly like an attributed room's.

  So the decision is a function in vti_rooms::audit rather than a judgement
  at each host's call sites, and AuditActor has no constructor that takes a
  DID unconditionally. On the disclosing tiers it carries the verified
  subject; on private it carries Member, which is true - the host verified
  a chain, so it knows a member acted - and is the most it may say. A test
  asserts the presenter appears nowhere in a private room's audit trail,
  including in the Debug rendering.

  for_operation takes the AuthorizedAction rather than a presenter string,
  so a host cannot record an actor for an operation it did not authorize,
  and cannot record a different actor from the one it did.

  The record key is recorded on every tier. An opaque key identifies a
  record without describing it, which is exactly why the schema requires
  opacity on the sealed tiers - and why a host logging a descriptive key
  would be logging content.

  Both hosts reach the same decision and differ only in where the trail
  goes. A VTC writes to its hash-chained audit keyspace; room-host has no
  chain and no business growing one - it is a delivery service, and an
  HMAC key store plus a hash chain is most of a community service again -
  so it emits tracing, where an operator's own pipeline collects it. A
  host that logged the DID because its own logging happened to be simpler
  would have handed itself the membership by the back door.

  A failed audit write is logged and swallowed. Refusing an operation that
  already succeeded turns an audit outage into a room outage and tells the
  caller their write failed when it did not; the chain's own hash makes a
  gap visible to a verifier, which is the right place to notice it.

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



## [0.16.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.16.0...vti-common-v0.16.1) — 2026-09-01


## [0.16.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.15.0...vti-common-v0.16.0) — 2026-08-29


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



### Fixed

- **vti-common**: Gate the keyspace name on the feature that reads it ([#1190](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1190))

`cargo build -p pnm-cli` (and every other default-feature consumer) warned
  `field `name` is never read` on `LocalKeyspaceHandle`. The field is not
  unused — it is the keyspace name bound into the AES-GCM associated data, so
  a value cannot be relocated to another keyspace that shares the storage key
  and still authenticate. But every read of it builds an AAD, and all of them
  sit behind `#[cfg(feature = "encryption")]`, which is off by default. With
  the feature off there is genuinely nothing to read it.

  So it is now gated with the feature it serves, exactly as the sibling
  `encryption_key` field already is, and cfg'd at its one construction site.
  The alternative — carrying it unconditionally under an `allow(dead_code)` —
  would leave a security-relevant field looking like it might be doing
  something in builds where it cannot.

  No behaviour change in either configuration: with `encryption` on the field
  and its readers are unchanged; with it off nothing referenced the field.
  Verified warning-free on `cargo build --release -p pnm-cli` (defaults and
  `config-session`), `cargo check -p vti-common --all-features --all-targets`,
  and `cargo test -p vti-common --all-features` (476 passing).



## [0.15.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.14.0...vti-common-v0.15.0) — 2026-08-28


### Added

- **vtc**: State artifact lifecycle precedence once, and apply it on read ([#1179](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1179))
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



## [0.14.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.13.2...vti-common-v0.14.0) — 2026-08-26


### Added

- **vtc**: Implement the VPC as the deliberate-correlation mechanism on an edge ([#1074](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1074))

* feat(vtc): implement the VPC as the deliberate-correlation mechanism on an edge

  `PersonaCredential` appeared nowhere in this repo and
  `DTGCredential::new_vpc` was never called, so the P-DID had no
  implementation and the word "persona" drifted onto the membership DID for
  want of anything to anchor it ([#1067](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1067)).

  What the absence cost, concretely. After the publish proof-of-possession
  change ([#1054](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1054)) a member had exactly two settings: publish under a pairwise
  relationship DID and correlate with nothing, or publish under the
  membership DID and correlate with everything, permanently, for anyone who
  retains the credential. DTG Credentials §Privacy Considerations 3 says
  correlation "should occur only through the holder's deliberate assertion of
  a persona (via a VPC) or an M-DID". The precise instrument was missing, so
  members had only the blunt one.

  This adds the VTC half of it: `POST` / `DELETE
  /v1/relationships/{id}/persona` (`vtc-service/src/routes/relationships.rs`).
  A VPC is an *annotation* credential — it creates no graph structure, it
  attaches to structure that already exists — so there is no "publish a VPC",
  only "attach this persona to that edge", and the annotation is stored on the
  edge row (`vtc-service/src/relationships/mod.rs`) rather than in a keyspace
  of its own. The P-DID surfaces on `GET /v1/relationships/graph` as
  `personaDid`, which is where the correlation becomes visible; an annotation
  nothing reads would leave #1067 in the state it describes.

  trustoverip/dtgwg-cred-spec#9 asks how a VPC binds to a specific
  relationship and is open. Nothing here answers it. A VPC names its persona
  (`issuer`) and the counterparty (`credentialSubject.id`) and not the
  relationship DID the persona used, so it does not identify an edge on its
  own.

  Rather than add a field to the credential and present that as the
  resolution, the binding is made at the request level:

  1. the caller names the edge by id in the URL;
  2. the caller proves control of that edge's `issuerDid`, with the same
     proof-of-possession construction publishing the edge required;
  3. the VPC's `credentialSubject.id` must equal the edge's `subjectDid`.

  (2) is what makes it safe — the only party who could have published this
  edge is the only party who can annotate it, so no new trust is extended.
  (3) is a consistency check, not a binding. If #9 lands an in-credential
  binding (a `digest` over the VRC, as the VWC already has), the endpoint can
  require it as well without changing the stored shape.

  Stated limitation: the spec says a VPC's subject is "typically the R-DID or
  M-DID used in the relationship". A VPC naming the counterparty's M-DID, on
  an edge whose `subjectDid` is their R-DID, fails check (3) and is rejected.
  That case is real and needs the same #9 answer; guessing would mean
  accepting a VPC naming a party the VTC cannot tie to the edge, which is the
  problem restated.

  - **No uniqueness check on the P-DID**, in direct contrast to the R-DID rule
    the publish path enforces unconditionally. A relationship DID that recurs
    across counterparties is a defect; a persona DID that recurs is the entire
    purpose of the credential.
  - **Detach is in scope.** A privacy mechanism that cannot be reversed is
    worse than none, so withdrawing a persona is as available as asserting one
    — and gated identically, or anyone could strip another member's persona.
    The two authorization `type` values are distinct so neither can stand in
    for the other.
  - **No `persona.rego`.** Attach is gated on a live member session plus proof
    of control of the edge's issuer. A community that already decides whether
    an edge may be published has not obviously earned a second say over what
    its issuer calls themselves. Additive if that is wrong.
  - **No P-DID secondary index.** "List every edge of persona P" is answerable
    from the admin graph; an enumeration surface deserves its own design
    rather than falling out of an index write.
  - **`new_vpc` is used in a wire-shape test, not a mint path**
    (`vtc-service/src/credentials/dtg.rs`). The VTC has no key that may
    legitimately sign a VPC — it is self-issued by a person — so there is no
    `issue_persona`. Pinning the catalog's VPC shape matters more here than
    for the credentials the VTC does mint: drift changes what we *accept*, and
    the failure mode is every conformant VPC in the ecosystem being rejected
    by a VTC that still compiles and still passes its own tests.
  - **Audit** (`VpcAttached` / `VpcDetached`, `vti-common/src/audit/event.rs`)
    records the P-DID with the authenticated member as actor — the same
    attribution decision, and the same accepted residual, as VRC publish. The
    `info!` on both paths carries the persona and not the member.

  `vtc/relationships/persona/0.1` is bound ahead of its publication in the
  upstream Trust Task registry and recorded in `UNPUBLISHED_CANONICAL_OK`
  (`vtc-service/tests/trust_task_manifest.rs`) — the first entry the
  `spec/vtc/` family has had. Deliberate: a payload schema authored now would
  encode this request-level binding as if #9 were closed.

  Design note: `docs/05-design-notes/vpc-persona-annotation.md`.

- **vtc**: Let a member publish a relationship edge without naming themselves in it ([#1061](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1061))

* feat(vtc)!: let a member publish a relationship edge without naming themselves in it

  Publishing a VRC required the credential's `issuer` to equal the caller's
  session DID. That one line is why a member's membership DID ends up inside
  the durable, publishable credential — and the community graph built from
  those credentials is a correlatable member-to-member edge set. DTG
  Credentials asks for the opposite: R-DIDs are RECOMMENDED, unique per
  counterparty "even within the same community", and M-DID edges are a
  bootstrapping allowance to migrate away from.

  The pin was conflating two properties. The first — the VRC was made by the
  party it names as issuer — is provided by the data-integrity proof and is
  untouched here. The second — the party publishing it is the party that
  issued it — is what the pin actually provided, and it is worth keeping:
  issuance and publication are different disclosures, and appearing in the
  community graph should be the issuer's disclosure to make, not that of
  whoever happens to hold a copy.

  So the pin is replaced rather than removed. The session proves community
  membership; a publish authorization signed by the issuing key proves control
  of it. Neither requires them to be the same string.

  The authorization binds to `{type, vrc-hash, aud, sessionId, issuedAt}`, each
  field covering a distinct replay: signatures made over other objects, other
  credentials, other communities, other members' sessions, and unbounded reuse
  within a live session. It is verified and dropped — never stored, logged or
  audited, because it carries `sessionId` and persisting that would rebuild the
  exact membership-to-relationship linkage pairwise identifiers exist to
  remove. Two tests assert that directly, on the stored row and on the audit
  store, since it is the kind of property a later debug log undoes silently.

  The subject-must-be-a-member check is dropped on the pairwise path. It is not
  merely unanswerable once the subject is an R-DID; DTG Credentials is explicit
  that "community membership is not a precondition for issuing, holding, or
  presenting a VRC". The subject's consent to the edge is their publication of
  the reciprocal VRC — the two-VRC edge model — not this community's assertion
  that they exist.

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



### Changed

- Delete the Verifiable-prefixed credential tags that were never DTG types ([#1071](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1071))

`VerifiableMembershipCredential` and `VerifiableEndorsementCredential` are not
  DTG credential types and never were. The specification defines seven concrete
  subtypes; neither is among them, and nothing in this stack has ever issued
  either. They survived as a name, a pair of literals and a compatibility shim,
  and between them they broke cross-community recognition for every real
  presentation ([#1062](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1062)).

  Four places, one cause.

  **The SDK constant.** `VERIFIABLE_MEMBERSHIP_CREDENTIAL_TYPE` held the value
  `"MembershipCredential"`, with a doc comment explaining that the prefix in the
  name was historical and the tag did not have it. A constant whose name
  disagrees with its value is an invitation, and it was taken: someone reading
  the name hand-rolled `"VerifiableEndorsementCredential"` into the recognition
  path, where it matched nothing. Renamed to `MEMBERSHIP_CREDENTIAL_TYPE`, and
  `ENDORSEMENT_CREDENTIAL_TYPE` added beside it so the VEC tag has a home rather
  than being a literal at the point of use.

  **The compatibility shim.** #1063 added `LEGACY_TYPE_TAGS`, accepting both
  prefixed tags from peers predating the catalog adoption. Nothing is published,
  so no such peer exists — and a reference implementation that accepts a type the
  specification does not define reintroduces exactly the drift the function it
  sits in was written to prevent. Removed; the test that pinned the behaviour now
  pins its refusal.

  **The audit trail.** Emitted envelopes recorded `credential_type:
  "VerifiableMembershipCredential"` / `"VerifiableEndorsementCredential"` — tags
  no credential ever carried, in the one record meant to be authoritative after
  the fact. They now record what was issued.

  **The policy input.** `issuer_member` / `subject_member` were carried alongside
  `issuer` / `subject` for operator policies written against the pre-#1061 shape.
  There are no deployed operator policies to preserve, and two spellings of one
  concept is how the concept drifts. The duplicates are gone and the surviving
  fields carry `is_current`.



### Fixed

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

- **vtc**: Speak the endorsement model the spec defines ([#1096](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1096))

The endorsement family — `issue`, `list`, `show` — spoke a different model
  from the one the spec defines. Three renames, one per row, and a request
  member that had been deliberately renamed away from the spec's name.

  | canonical `Endorsement` | this service sent |
  |---|---|
  | `endorsementId` | `id` |
  | `typeUri` | `endorsementType` |
  | `issued` | `createdAt` |
  | `subjectDid`, `statusListIndex`, `claim`, `revokedAt` | already matched |

  ## Mapping at the boundary, not renaming storage

  The stored `Endorsement` derives `Deserialize` and serialises `camelCase`,
  so `id` / `endorsementType` / `createdAt` are the on-disk keys of every row
  already written. Renaming those fields would rewrite the persisted fjall
  format and need a migration — for a naming problem that only exists on the
  wire.

  So `EndorsementRow` is a wire type mapping from the stored row, the same
  split `GenerationRow` uses ([#1095](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1095)). Storage keeps the names it has; the API
  publishes the names the spec gives.

- **common**: Send the pagination wrapper in camelCase, as the schemas always said ([#1078](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1078))

`Paginated<T>` carried no `rename_all`, so every list task sent `next_cursor`
  and `total_estimate` against published schemas that say `nextCursor` and
  `totalEstimate`. A direct R3.1 violation, and the same casing-drift class as
  #656/#658 — where an empty `allowed_contexts` silently minted a super-admin.

  Nothing caught it because nothing compared the two. The service sent one
  spelling, `vtc-client` mirrored the service rather than the schema, and the
  admin SPA typed its fields from the service too. All three agreed with each
  other and none agreed with the contract. The conformance witness added in
  #1076 is what finally put them side by side.

  Four consumers move together: the wrapper in `vti-common`, `vtc-client`'s
  `Page<T>`, and the `joinRequests` and `members` admin plugins. `audit.tsx`
  reads a `cursor` member of a different shape and is untouched.

  ## The count goes 33 → 32, not 33 → 28

  The witness refused 28 and accepted 32, which is the useful part of this
  change and the reason the module doc is rewritten rather than decremented.

  Five entries cited the wrapper. Only `relationships/list` becomes fully
  conforming, because it was the only one whose drift was the wrapper alone —
  its spec types `items` as free objects. The other four still diverge at row
  level (`createdByDid`, `vpClaims`, `MemberResponse` members) and keep their
  entries, now describing only what is left rather than restating a casing bug
  that is fixed.

  Closing a shared root cause moves four entries without closing them. A drift
  count that fell by five would have implied more progress than happened, and
  `known_drift_entries_still_diverge_where_they_say_they_do` is what stopped it
  saying so.



## [0.13.2](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.13.1...vti-common-v0.13.2) — 2026-08-22


## [0.13.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.13.0...vti-common-v0.13.1) — 2026-08-21


## [0.13.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.12.2...vti-common-v0.13.0) — 2026-08-20


### Added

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



### Fixed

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



## [0.12.2](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.12.1...vti-common-v0.12.2) — 2026-08-18


## [0.12.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.12.0...vti-common-v0.12.1) — 2026-08-17


## [0.12.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.11.41...vti-common-v0.12.0) — 2026-08-16


### Added

- **vta-vault**: Resolve mdoc issuers against configured IACA trust anchors ([#987](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/987))

Answers the one question mdoc asks differently from every other credential
  format here: which key do I trust to have issued this?

  Every other format names its issuer as a DID, so receiving resolves that DID
  and verifies against whatever comes back — the VTA holds no list and there is
  no operator step. An mdoc has no issuer DID. It carries an X.509 chain in the
  issuerAuth COSE unprotected header (x5chain, label 33): a Document Signer
  certificate issued by an IACA. Verifying it means the VTA must already hold the
  roots it accepts, which is a trust store, not a lookup.

  The decision taken is a configured set of IACA root certificates — how
  production EUDI verifiers work, and what Member State trusted lists (ETSI TS
  119 612) distribute. It keeps X.509 at the boundary: nothing below this module
  learns certificates exist, and receive_mdoc still takes a plain resolved key.

  Validation is scoped to what ISO 18013-5 Annex B actually specifies — a
  two-level IACA to Document Signer hierarchy, so no general RFC 5280 path
  building. Checks the leaf issuer DN against a configured anchor subject, the
  leaf signature against that anchor key, the leaf validity window, that the
  anchor is a CA (a DS certificate configured by mistake cannot become a root),
  and keyUsage.digitalSignature where present.

  Deliberately not checked, both documented in the module: revocation (CRL/OCSP
  needs egress and an unavailability policy — its own decision), and the ISO mDL
  EKU 1.0.18013.5.1.2, which the EUDI PID profile does not share, so enforcing it
  would reject valid PID credentials as what looks exactly like a trust failure.

  Fails closed. An empty anchor set is an error, not permissive — mdoc is the one
  format whose issuer is not a resolvable DID, so there is no safe default. The
  config field defaults to empty, so an existing config still loads and an upgrade
  neither breaks a deployment nor silently starts trusting mdocs.

  Anchors are inline PEM in [vault] rather than file paths: an enclave has no
  convenient filesystem, and inline values are covered by the effective-config
  digest boot attestation commits to, so a verifier can see which issuers a TEE
  VTA was trusting when it was attested.

  x509-parser takes the verify-aws feature rather than the default verify, which
  pulls ring — ring currently only reaches this workspace through a
  dev-dependency, while aws-lc-rs is already a real dependency. Same crypto, no
  new production tree.



## [0.11.41](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.11.40...vti-common-v0.11.41) — 2026-08-16


## [0.11.40](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.11.39...vti-common-v0.11.40) — 2026-08-14


## [0.11.39](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.11.38...vti-common-v0.11.39) — 2026-08-12


## [0.11.38](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-common-v0.11.37...vti-common-v0.11.38) — 2026-08-12

