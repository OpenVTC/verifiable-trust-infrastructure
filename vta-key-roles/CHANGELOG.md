# Changelog

Notable changes to the published crates. Generated from conventional commits by
[git-cliff](https://git-cliff.org) when a release is cut — do not edit by hand.
## [0.18.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-key-roles-v0.18.0...vta-key-roles-v0.18.1) — 2027-01-02


## [0.18.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-key-roles-v0.17.0...vta-key-roles-v0.18.0) — 2027-01-02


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

- **vta**: Refuse a raise that leaves a service without a key ([#3697](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3697))

* test(vta): a raise whose layout leaves a service without a key



## [0.17.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-key-roles-v0.16.0...vta-key-roles-v0.17.0) — 2026-12-31


### Added

- **vta-service**: Let a service create its context's level-2 did:webvh ([#3558](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3558))


## [0.16.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-key-roles-v0.15.0...vta-key-roles-v0.16.0) — 2026-12-30


### Added

- **vta-service**: Rotate a key a service holds without a restart ([#3588](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3588))

* feat(vta-service): keep a record of who holds and who owns each DID's keys

  A key change can only wait for a service if the VTA knows which service holds the keys. The VTA recorded that a DID's keys had left it, not to whom.

  - Record the credential each release went to, beside the ACL's own rows, which now also keep when keys were first released and what the holder last proved.
  - Record which party changes a DID's keys. While that is another VTA or a service, every change here is refused with vta/dids:notOwner.
  - Add 'vta holders list', 'clear' and 'set-owner', offline and audited, to look at the record and correct it.

  A build from before this one ignores a recorded owner. did:webs identities are not covered yet.



## [0.15.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-key-roles-v0.14.0...vta-key-roles-v0.15.0) — 2026-12-29


### Added

- **vta-service**: Hold a replaced messaging key for the delivery wait too ([#3573](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3573))

* feat(vta-service): hold a replaced messaging key for the delivery wait too

  A key removed from an identity's document was held for decryption for the document's cache horizon only. A sender may seal to it until the last cache expires, and the mediator may then keep the message until its own expiry, so a message sent in time could arrive after the key was gone.

  The hold is now the cache horizon plus the time a mediator may keep a message: seven days while the mediator's expiry is unknown, nothing where the document names no mediator. A hold recorded before this change keeps its value.



### Fixed

- **vta-service**: Guard raising the posture of a DID whose keys a service holds ([#3574](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3574))

`vta/dids/posture/set` refused to lower the posture of a DID whose keys are held outside the VTA, but raised one freely. A raise publishes keys the holder has never had: an ML-DSA-65 key under `authentication`, and ML-KEM keys that senders then encrypt to. The holder can't decrypt those messages, and a recipient that requires the ML-DSA proof refuses what it signs. A new key has to be delivered and acknowledged before it is published (VTI-KEY-228).

  The held-key guard now covers a raise as it covers a lowering, at the preview and at the apply: refused with `vta/dids:heldElsewhere`, naming the new keys and the safe sequence, unless the holder break is acknowledged, which is audited. For the mediator the VTA connects through it is `vta/dids:wouldStrandTransport`, with no online override. The VTA's own identity, and a posture that mints no key a holder uses, are unaffected.

  The comments on the operational ML-DSA-65 key said it signs TSP only, and that Trust Task requests keep one Ed25519 proof. CONVENTIONS §21.2 and §21.5 and VTI-KEY-223 say otherwise. They now quote the rule and say what is not done yet.



## [0.14.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-key-roles-v0.13.0...vta-key-roles-v0.14.0) — 2026-12-27

### Changed

- No functional change. Moves to the new versions of the workspace crates it depends on.

## [0.13.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-key-roles-v0.12.0...vta-key-roles-v0.13.0) — 2026-12-27


### Added

- **vta-sdk**: The client of vta/contexts/secrets/2.0, a context DID's keys sealed v3 to a fresh key ([#3508](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3508))

#3476 added the VTA's `vta/contexts/secrets/2.0` handler; the SDK had no client for it (`fetch_context_secrets` and the detached pair were 1.0 only). This adds one, following the client side of `external/credentials/issue/0.5`, which already seals v3 to a `sealingKey` its request names.

  ## What it adds (vta-sdk, `client` + `sealed-transfer`)

  - **`VtaClient::fetch_context_secrets_sealed(context_id, expected_did)`**:
    - makes a fresh ML-KEM-1024 key pair for each call (`ContextSecretsSealingKey`; the decapsulation key is zeroized on drop and never appears in `Debug`);
    - builds the 2.0 payload through the generated type;
    - signs it and sends it over the client's own transport (TSP > DIDComm > HTTPS), not through `dispatch_trust_task`: the reply is bound to the request it answers before anything in it is read (below);
    - opens the answer, destroying the decapsulation key with it.

    A transport's resend sends the same document, so the same key. `retry_safety` already classifies 2.0 `RetrySafe`.
  - **`DetachedTrustTasks::context_secrets_sealed_request` / `open_context_secrets_sealed_reply`**: the request (`DetachedContextSecretsRequest`, not `Clone`) holds the sealing key in memory. `open_context_secrets_sealed_reply` takes it `&mut`: a reply shown to be the VTA's answer (a release or a verified refusal) ends the request and destroys the key (producer item 1), so a second answer to the same document is refused; a reply that is not shown to be the answer leaves the key, so the genuine one still opens. `is_answered()` tells which.
  - **`ContextSecretsRelease::check_against(&did_document)`** (producer item 6): the document's `id` is the DID; every `active` key's `keyId` names a verification method of it (under `verificationMethod` or embedded in a relationship, absolute or relative id); and for every key the document names, the public key derived from the released private key is the method's (`publicKeyMultibase`, either encoding, or a `publicKeyJwk` whose `kty` and `crv`/`alg` name the key's own algorithm: `OKP` Ed25519 / X25519, `EC` P-256, `AKP` ML-DSA-44/65/87 with `pub`; ML-KEM keys are compared by `publicKeyMultibase` only, and a JWK for one is a refusal; `mlkem768x25519` from its base64url seed, chosen by `keyType`). One derivation per key type: an `x25519` key is its scalar, never an Ed25519 seed read as one. Fails closed on a method it cannot compare. Every caveat (method docs, types, README, integration guide, detached opener) now points at it.
  - **`open_context_secrets_response`**: the one opener, holding the spec's producer rules. Any failure discards the whole bundle and returns no key. A bundle opens only if:
    - `sealedSecrets` is exactly one v3 bundle to the request's key (`open_bundle_v3`; v2 and v1 are refused unopened);
    - the cleartext is `SealedPayloadV1::ContextSecrets`;
    - its `did` and `bundleVersion` equal the signed response's;
    - the DID is `expected_did`, when the caller gives one;
    - `bundleDigest` equals the SHA-256 of the RFC 8785 form of the opened `secrets` (`serde_json_canonicalizer` into a zeroizing buffer, as the handler computes it);
    - every `keyId` is a DID URL under the DID;
    - `holdUntil` is present on exactly the `retiring` keys. The schema cannot state this rule; the spec's Definitions do.

    The opener uses `PinnedOnlyPolicy::CallerHasIndependentTrustAnchor`: the anchor is the verified `#response` proof (Conformance item 10).
  - **`ContextSecretsRelease`** (`#[non_exhaustive]`):
    - holds the zeroizing `ContextSecretsSealed`, the recomputed digest, `bundle_version()` and `did()`;
    - `keys()` yields each `ReleasedKey` (with a hand-written `Debug` that never shows the private key) and its `ReleasedKeyState`: `Staged`, `Active` or `Retiring { hold_until: SystemTime }`, with `may_sign()` and `keep_at(now)`. A state this build does not know refuses the bundle rather than installing a key it cannot honour;
    - an empty `secrets` array is `is_empty()`, an answer and never an error.

  ## Consumer API additions (from the webvh 2.0 client)

  - `ReleasedKey::private_key_zeroizing() -> Zeroizing<String>`: an owned copy of the private key that is zeroized on drop. `private_key_multibase()` stays.
  - `ReleasedKey::sdk_key_type() -> Option<vta_sdk::keys::KeyType>`: a test holds every schema key type to the SDK enum.
  - `VtaClient::fetch_context_secrets_sealed_within(context_id, expected_did, timeout)`. The default stays 30 s.
  - `ContextSecretsRelease::from_cleartext_for_tests` (feature `test-support`): a release built from a cleartext the caller makes, held to the cleartext rules (DID URLs, each named once, `holdUntil` on exactly the `retiring` keys).
  - `ContextSecretsRelease::shows_holder_of_record()` and `shows_withdrawn(key_id, held_as)`: 2.0 producer item 7 as tf#1686 states it. A newer release that carries a `staged` or `retiring` key was made to the holder of record, and every key it leaves out is withdrawn (a `retiring` key before its `holdUntil` included). Any other release shows only which keys are `active`: a held `active` key it leaves out is withdrawn, a held `staged` or `retiring` one is not. The docs say the same, and that `bundleVersion` counts the DID's whole key set, so it can rise while a caller's keys and `bundleDigest` stay the same.

  ## Typed refusals



## [0.12.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-key-roles-v0.11.0...vta-key-roles-v0.12.0) — 2026-12-26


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



## [0.11.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-key-roles-v0.10.0...vta-key-roles-v0.11.0) — 2026-12-23


## [0.10.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-key-roles-v0.9.0...vta-key-roles-v0.10.0) — 2026-12-20


### Fixed

- **vta-service**: A key-role raise keeps the ML-KEM-1024 key its pq-hybrid advertisement needs ([#3428](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3428))

`vta/dids/upgrade/1.3` replaced every method of the level-1 document but
  carried the ML-KEM-1024 key-agreement key across only for the VTA's own
  identity. Any other identity (the staging mediator's DID, 2026-12-20) lost
  its ML-KEM-1024 key in the raise while `render` kept the DIDComm service
  verbatim, so the level-2 document still advertised
  `didcomm/v2;env=pq-hybrid` with no key a sender could encapsulate to.

  Per the design note did-key-change-lifecycle ("a raise carries the PQ KEM
  keys across") and `vta/dids/_shared/0.4` CONVENTIONS §14 item 8:

  - under `retire` and `keep`, an ML-KEM-1024 key this VTA holds as a derived
    key in the identity's context is carried into `messaging` with its
    recorded derivation path, as the own identity's already is, so the holder
    keeps the secret it has;
  - under `revoke`, or where the key is not held so, a fresh ML-KEM-1024
    `messaging` key is minted with the other role keys and reaches the holder
    through the same pending-key path;
  - a layout that names `mlkem1024` in `messaging` is minted as asked and
    nothing is carried;
  - as a last guard, the raised document drops the pq-hybrid `accept` profile
    when it lists no live ML-KEM-1024 `keyAgreement` key
    (`vta_key_roles::posture::drop_unservable_pq_accept`, new).

  The preview's `retireKey` / `revokeKey` changes now name an ML-KEM key under
  `messaging`, the role it held, not `operational`.



## [0.9.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-key-roles-v0.7.0...vta-key-roles-v0.9.0) — 2026-12-18


## [0.7.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-key-roles-v0.6.0...vta-key-roles-v0.7.0) — 2026-12-17


## [0.6.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-key-roles-v0.4.0...vta-key-roles-v0.6.0) — 2026-12-16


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



## [0.4.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-key-roles-v0.3.0...vta-key-roles-v0.4.0) — 2026-12-15


### Added

- **key-roles**: A durable record per planned rotation, so keys/list states an ended rotation as one change ([#3323](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3323))

* feat(key-roles): a durable record per planned rotation, so keys/list states an ended rotation as one change

  Key-roles plan step 10f, the open item of #3290's review. Once a planned
  rotation had ended its schedule rows were mostly gone and its plan deleted,
  so keys/list showed the retired key and its successor as two records (the
  phase-1 addition and the retirement), and with the start missing from the
  log endedAt was only an upper bound (L5).

  The VTA now keeps a KeyRotationRecord per rotation in the backed-up keys
  keyspace (rotation_record:<did>|<rotationId>, declared in KEYS_LAYOUT),
  written in the activation batch of its phase-1 entry and closed in the
  activation batch of the entry that ends it, compare-and-set, after the
  entry is durable (R2.1): retirement by request, auto-retire, abort and
  compromise revocation (VTI-KEY-182) all pass through that batch. The cause
  follows KeyChangeState's definitions, including #3290's S1.

  keys/list (custody) reads a rotation from its record where there is one:
  startedAt, endedAt and endedInVersionId exact, and the retirement it names
  as its end not listed beside it. A compromise stays its own record
  (VTI-KEY-120). A rotation with no record (a VTA from before this) is read
  as before. The pinned vta/dids/keys/list KeyChangeRecord has no member for
  why a rotation ended beyond completed/aborted, so the end cause stays
  internal until the specification adds one.

  Additive in vta-key-roles: rotation_record (non_exhaustive types),
  listing::planned_rotations_recorded, PlannedRotation::absorbs and its
  started_at.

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

- **vta-sdk**: Make the vti-specs spec families optional features ([#3296](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3296))

A consumer of any part of vta-sdk compiled all six generated vti-specs
  crates. Those are the largest units in the graph (rustc peaks at about
  8.5 GB on vti-specs-vtc, 6.5 GB on vti-specs-core, 6 GB on vti-specs-vta),
  and trust-registry's CI ran out of memory on 16 GB runners because of it.

- **key-roles**: Keys/list history states a planned rotation from its schedules (VTI-KEY-122, step 10e) ([#3290](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3290))

* feat(key-roles): keys/list history states a planned rotation from its schedules (VTI-KEY-122, step 10e)

  `vta/dids/keys/list` with `includeHistory` read every change from the
  verified history alone, so a planned rotation's phase-1 entry read as an
  `addition` and its retirement as a separate change. The custody projection
  now states each planned rotation the identity's `role_schedule:` rows still
  describe as one `KeyChangeRecord` (`kind: planned`, `staged` before the
  switch, `overlapping` from it, or `completed` / `aborted` where the history
  shows it ended), with its version, cache horizon, switch, overlap end,
  `autoRetire`, initiator and keys, in place of that phase-1 addition. The
  public projection is unchanged (CONVENTIONS §11: no deadlines, no
  staged / retiring distinction, no initiator).

  Only recorded data is stated: no `startedAt`, `endedAt`, `reason` or
  `approvals`, which nothing keeps. A rotation whose schedules have been
  removed (they end with it) is still read from the history alone: nothing
  the VTA stores links its predecessor to its successor once the plan and
  the schedules are spent. The design note records the durable change
  record that would be needed.



### Fixed

- **vta-sdk**: Own keys by role: sealed transfer on the operational key, every attestation key listed (VTI-VTA-009, VTI-KEY-082) ([#3308](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3308))

* fix(vta-sdk)!: own keys by role: sealed transfer on the operational key, every attestation key listed (VTI-VTA-009, VTI-KEY-082)

  A key-role identity's sealed-transfer producer assertion was signed with
  its attestation key: NodeKeyIds::from_document mapped `sealed_transfer`
  to `keyRoles.attestation[0]`. The assertion tells the bundle's one
  recipient which node sealed it and asserts no decision about anyone's
  membership, standing, authority or status, so under VTI-KEY-082 it is
  operational material, and VTI-VTA-009 forbids an attestation key from
  signing anything but attestation artefacts. This reached running VTAs:
  a did:webs VTA's own identity is minted with key roles, and its role keys
  carry no custodian record, so no key-use gate noticed.

  - vta-sdk `node_keys`: a key-role document maps `sealed_transfer` to its
    `operational` key (the authentication key), lists every
    `keyRoles.attestation` key in document order in the new
    `NodeKeyIds::attestation` (the ML-DSA-44 sibling included; VTI-KEY-080,
    VTI-KEY-103), and refuses, with the new `NodeKeyError::NoOperationalKey`,
    a key-role document whose only authentication candidate is an
    attestation key, rather than authenticating and sealing with it
    (VTI-KEY-081). Both types are `#[non_exhaustive]`.
  - vta-key-roles: `KeyUse::OperationalMaterial { did }`, served only by
    `did`'s own `operational` key; attestation, update and messaging keys
    are refused it.
  - vta-service: `SelfKeys` gains `attestation` (every attestation key) and
    `is_attestation`; `is_own_record` covers them. The producer-assertion
    signer goes through the new `key_custody::require_own_operational_key`
    before its key is loaded: a key the own document binds to
    `attestation` is refused whether or not a custodian record binds it,
    and a bound key is held to `KeyUse::OperationalMaterial`. Refusals are
    audited as `key.role_use_refused` with `security_alert`.
  - vtc-service: a key-role VTC bundle's ids mirror the document the same
    way.



## [0.3.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-key-roles-v0.2.0...vta-key-roles-v0.3.0) — 2026-12-14


### Added

- **key-roles**: Vta/dids/keys/revoke for compromise, never blocked (VTI-KEY-123, VTI-KEY-126, VTI-KEY-182) ([#3279](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3279))

* feat(key-roles)!: vta/dids/keys/revoke for compromise, never blocked (VTI-KEY-123, VTI-KEY-126, VTI-KEY-182)

  Serve vta/dids/keys/revoke/1.1 and 1.2 at level 2: one did:webvh entry
  through the shared append for ChangePurpose::CompromiseRevocation. The
  method stays in verificationMethod with revoked set to compromisedSince
  (VTI-KEY-121, VTI-KEY-126); a compromisedSince after issuedAt is
  compromiseTimeInFuture. The key is out of force from the approved
  apply's mark, and mark_pending_retirements skips refuse_late_abort for
  a compromise revocation (#3275 review N3/L4). A rotation the key is on
  is aborted in the activating batch; a staged successor of a revoked
  predecessor leaves the document in the same change and never activates
  (VTI-KEY-182, CONVENTIONS §6.4). An emergency replacement is minted at a
  fresh path when asked or when the role would have no key in use (§9.3).
  update with scope key moves the authority to its committed successor
  and revokes the exposed routine keys, or is noSoundSuccessor; scope
  boundary below level 3 is assuranceLevelMismatch (§9.4). The VTA's own
  identity is refused as keys/rotate and keys/retire refuse it. followUp
  is not reported (as vta/dids/upgrade); the preview warns
  attestationReissuanceRequired.

- **key-roles**: Auto-retire a rotation's predecessor at overlapUntil on the initiator's authority ([#3275](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3275))

* feat(key-roles)!: auto-retire a rotation's predecessor at overlapUntil on the initiator's authority

  Key-roles step 10b (CONVENTIONS §10.2 phase 4, §7, §12; VTI-KEY-122,
  VTI-KEY-125). When a rotation records autoRetire and its overlapUntil has
  passed, the VTA itself makes vta/dids/keys/retire/1.2 of the predecessor
  through the same operation as a request (Mode::Scheduled: no second
  step-up, audited did.keys.autoRetire), so the predecessor leaves the
  published DID, its record is retired and the rotation's schedule rows end.

  KeySchedule records the initiator (initiated_by). Each pass reads the
  initiator's ACL entry live and the retirement passes every check a request
  of theirs would; with no initiator recorded, or their authority removed,
  narrowed or expired, nothing is retired (fail closed, audited and alerted at
  most daily). Runs in the key-role reconciler's pass (boot catch-up after
  30 s, then every 60 s), after stalled plans are settled; defers while any
  other change to the identity is in flight or outstanding; resumable from
  its own plan (R2.1).



## [0.2.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-key-roles-v0.1.0...vta-key-roles-v0.2.0) — 2026-12-13


### Added

- **key-roles**: Vta/dids/keys/rotate 1.1 and 1.2 at level 2 (key-roles step 9) ([#3244](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3244))

* feat(key-roles)!: vta/dids/keys/rotate 1.1 and 1.2 at level 2 (key-roles step 9)

  Rotating update (VTI-KEY-124) reveals the committed routine successor in one
  entry. Rotating attestation, operational and messaging (VTI-KEY-120,
  VTI-KEY-122) publishes each successor beside its predecessor; the successor
  keeps the predecessor's algorithm unless another is named (VTI-KEY-184).

  The switch is a key schedule (role_schedule:<key id> in keys), written in the
  batch that activates the plan once the entry is durable. It takes effect at
  activatesAt, never before the cache horizon (publication plus the longer of
  ttl and 24 h, VTI-KEY-134). key_custody::require_key_use enforces it: a staged
  key is used for nothing, and a retiring key signs nothing. keys/list's custody
  projection states staged and retiring.

  Authorization follows CONVENTIONS section 7, and a step-up bound to the plan
  is required.

  A rotation is a routine change, so a revocation for compromise is never
  blocked by it (VTI-KEY-182).

  Level 3, replacing the recovery commitment by the recovery key, and the
  lost-key quorum are refused, never accepted on one approval:
  - assuranceLevelMismatch below level 3;
  - unsupportedKeyType at level 3.

  Auto-retire at overlapUntil (VTI-KEY-125) is left to keys/retire (step 10).



## [0.1.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/releases/tag/vta-key-roles-v0.1.0) — 2026-12-12


### Added

- **key-roles**: Vta/dids/upgrade 1.1 and 1.2, a raise from level 1 to level 2, signed once by the level-1 key (KeyUse::RaiseEntry) ([#3238](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3238))

* feat(key-roles)!: vta/dids/upgrade 1.1 and 1.2, a raise from level 1 to level 2, signed once by the level-1 key (KeyUse::RaiseEntry)

  Key-roles plan step 8c-iii; CONVENTIONS section 3.5; VTI-KEY-147, 180.

  vta/dids/upgrade/1.1 and 1.2 (both already pinned) are served over the
  shared key-role log append. A super-admin raises a held single-key
  did:webvh identity to level 2:
  - Every role in the layout is minted pending at preview, with a routine
    Ed25519 successor.
  - previousKeys retire, revoke (revoked = compromisedSince) or keep (the
    single authentication key is bound as the operational key) settles
    the level-1 keys.
  - The previewed document is published after a step-up bound to the
    preview.

  Refused before anything is minted:
  - level 3: unsupportedKeyType, since there is no role-key KEK;
  - a non-raise, or a recovery commitment at level 2:
    assuranceLevelMismatch;
  - methodParameters: methodParameterUnsupported;
  - a layout naming update or authenticator, or omitting operational or
    messaging: notApplicableToRole;
  - an ineligible method: methodNotEligible;
  - a future compromise time: compromiseTimeInFuture.
  Each refusal is audited as did.upgrade.

  The raise's signer is a new KeyUse variant, RaiseEntry, checked in the
  signing chokepoint and never a bypass:
  - check_use refuses it to every role. require_key_use and
    require_bound_key_use refuse it to every key.
  - Only key_custody::require_raise_key_use admits a key to it, and only
    if:
    1. the key is bound to no role;
    2. the head declares level 1;
    3. the key is the head's own update authority (nextKeyHashes, or the
       active update keys);
    4. the key has never been admitted before. A compare-and-set
       raised:<did>\0<key> marker in dids_plans enforces this.
  - Only operations::keys::sign_raise_entry calls it. It derives the key
    through key custody and refuses a handle whose path derives another
    key.
  - Refusals and the admission are audited (key.role_use_refused,
    key.raise_use) and logged with security_alert.
  - The append asks for it explicitly (EntryAuthority::RaiseFromLevelOne).
    After the commit, every handle of the level-1 key is superseded.

  Breaking (vta-service): ApplyArgs gains an authority field,
  key_role_append::apply gains an authority argument, and IdentityHead
  gains active_update_keys. KeyUse is non_exhaustive, so its new variant
  is additive.

  Registered in retry_safety (Keyed), the dispatch table (Destructive),
  conformance and the dids_plans layout (raised family). The design note
  records the as-built design, two divergence candidates (followUp not
  reported; retire without overlap) and the level-1 update path not
  consulting key-role plans.

- **key-roles**: Serve vta/dids/keys/add 1.1 and 1.2; keys/list states pending keys and changes ([#3230](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3230))

Step 8c-i of the key-roles plan.

  vta/dids/keys/add/1.1 and 1.2 add a newly minted key to the attestation,
  operational or messaging role of a level-2 key-role identity under did:webvh,
  by one log entry over the 8b append, which also moves the update key to its
  committed successor and commits a fresh one. The key and the successor are
  minted at preview through mint_pending / key_custody::mint_role_key, at an
  algorithm CONVENTIONS 2.2 admits for the role (ML-DSA-44/65/87 or Ed25519 for
  signing roles, X25519 only for messaging; anything else unsupportedKeyType,
  never substituted, VTI-KEY-184). The document is re-rendered with the key
  (vta_key_roles::add::add_key) and the preview names every change the entry
  makes: addKey, rotateUpdateKey, commitUpdateKey (VTI-KEY-180). The apply
  publishes the plan's own document, the one the approver was shown. On
  activation the added key's record (KeyPurpose::DidVerificationMethod) and
  role binding are written beside the successor's.

  Authorization follows CONVENTIONS 7: operational and messaging for a context
  admin or super-admin, attestation for a super-admin only, update and
  authenticator notApplicableToRole; unreachable is notFound. The plan-bound
  step-up is taken for every role. 1.1 cannot name mldsa87 and refuses it.
  Every outcome is audited did.keys.add. Keyed in retry_safety; conformance
  and error-code witnesses added.

  The apply sequence is now shared: key_role_append::claim_and_append, which
  update and keys/add each give only a closure building the EntryChange.

- **vta-sdk**: Accept mldsa65-jcs-2024 and mldsa87-jcs-2024 Data Integrity proofs ([#3228](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3228))

* feat(vta-sdk): accept mldsa65-jcs-2024 and mldsa87-jcs-2024 Data Integrity proofs

  affinidi-data-integrity 0.10.1 (affinidi-tdk-rs #1229) defines
  mldsa65-jcs-2024, mldsa65-rdfc-2024 and mldsa87-jcs-2024. VTI's verifiers
  now accept the two JCS suites, each fixed by the resolved key: a proof whose
  cryptosuite is not one its key's algorithm signs is refused.

  - Dependencies: minimum versions raised to the releases that carry the
    suites (affinidi-crypto 0.5.2, affinidi-data-integrity 0.10.1,
    affinidi-secrets-resolver 0.7.2, affinidi-did-common 0.6.2,
    affinidi-messaging-didcomm 0.17.2, affinidi-messaging-sdk 0.54.5), so a
    lock-free resolve cannot pick one without them. Root and enclave-proxy
    lockfiles updated (affinidi-rdf-encoding 0.1.13, affinidi-encoding 0.2.1).
    affinidi-did-common gains its ml-dsa feature.
  - vta_sdk::data_integrity_suites: mldsa65-jcs-2024 and mldsa87-jcs-2024
    join the accepted set. The RDFC suites, mldsa65-rdfc-2024 included, stay
    outside it: their signature covers the RDF dataset, not the JSON every VTI
    policy reads.
  - Proof sets (VTI-KEY-102, VTI-KEY-013): a proof in a suite outside the
    accepted set (unimplemented, RDFC or retired) is set aside rather than
    evaluated, so a retired algorithm no longer vetoes a hybrid artefact its
    other proofs establish. VTI-KEY-222 demands a proof only under suites
    accepted now: a retired suite is no longer demanded, and ML-DSA-65 and
    ML-DSA-87 attestation keys now are.
  - vm_resolver: an RFC 9964 AKP publicKeyJwk resolves to its ML-DSA parameter
    set (length-checked, priv refused), as a Multikey does.
  - vti-vtn: the local list gains both suites. KeyResolver gains a provided
    resolve_typed, which LocalDidKeyResolver and VmKeyResolver implement, so
    the key's algorithm fixes the suite there too.
  - vti-rooms-wasm: the local list gains both suites, and a proof naming a
    suite an Ed25519 key does not sign is refused by name.
  - vta-service: a rotated ML-DSA-87 own-DID key is loaded into the live
    resolver like the other ML-DSA sets (from #3218).

  vta-signing keeps its own mldsa87-jcs-2024 (the workspace rule puts signing
  there, with no TDK dependency); a test shows it and affinidi-data-integrity
  reproduce the TDK reference vector byte for byte and verify each other's
  proofs. W3C Quantum-Resistant Cryptosuites v1.0 vectors are vendored with
  provenance under vta-sdk/tests/fixtures/.

- **vta**: The key-role log append and vta/dids/update/1.1 and 1.2 ([#3227](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3227))

* feat(vta): the key-role log append and vta/dids/update/1.1 and 1.2

  Key-roles plan, step 8b. Every did:webvh entry of a key-role identity
  reveals the update key the head committed, is signed by it, and commits a
  fresh routine successor (VTI-KEY-116, VTI-KEY-124). The shared step is
  operations::did_webvh::key_role_append; vta/dids/update is the first task
  over it (keys/add and upgrade follow in 8c).

  The committed key is found among the identity's own update custodian
  records by hash, never by a caller-named path or key id. The successor is
  minted pending at preview through key_custody::mint_role_key and held in a
  plan whose subject is the identity. The entry is signed at apply, after the
  plan-bound step-up is approved (VTI-KEY-180), through the signing
  chokepoint: sign_payload_bytes takes the KeyUse it checks, and
  sign_history_entry passes KeyUse::HistoryEntry so only an update key bound
  to that identity signs (VTI-KEY-113), audited before the signature leaves
  (VTI-VTA-006). Log proofs and update keys stay Ed25519 / eddsa-jcs-2022.

- **vta**: List a key-role identity's keys (vta/dids/keys/list/1.1) ([#3226](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3226))

* feat(vta): list a key-role identity's keys (vta/dids/keys/list/1.1)

  Key-roles plan, step 8a (CONVENTIONS §7, §8, §11; VTI-KEY-093,
  VTI-KEY-171, VTI-KEY-199).

  vta/dids/keys/list/1.1 answers a key-role identity's keys role by role,
  read from its verified did:webvh log:

  - vta_key_roles::listing is the public projection: each role's keys from
    keyRoles, never guessed (a level-1 head is vta/dids:notKeyRoleIdentity,
    worded as the raise-or-recreate instruction of CONVENTIONS §3.1), active
    keys in document order, retired ones only with includeEnded, and a
    revoked method the document still lists always. The update role is the
    head's update keys in force (active) and its nextKeyHashes (committed,
    no public half), with recoveryCommitted stated truthfully: false at
    level 2. No pending, staged or retiring key, no custody, no label.
  - The level is the one a verifier establishes over the log
    (establish_levels, VTI-KEY-199), not the declaration.
  - An absent and an unreachable identity are both vta/dids:notFound; an
    identity under an ineligible method is vta/dids:methodNotEligible with
    details.missing; the monitor role is refused the cell
    (permissionDenied), a narrowing CONVENTIONS §7 permits.
  - A context admin or super-admin gets the custody projection: each key's
    custodian record and key record (keyId, origin, export policy,
    inBackups, protection no stronger than the VTA can show).
  - Every refusal is audited as did.keys.list.

  Only 1.1 is served: no client sent 1.0, whose KeyType cannot name
  mldsa87 (plan decision 8). includeHistory answers an empty rotations
  list, and no pending key is listed, because no served task yet records a
  rotation or previews a change to an existing identity.

  The plan splits step 8: 8b is the key-role log append and
  vta/dids/update, 8c keys/add and upgrade over it.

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

- **vta**: Create key-role identities at level 2 (vta/dids/create/1.2, did-templates 3.2) ([#3212](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3212))

* feat(vta)!: create key-role identities at level 2 (vta/dids/create/1.2, did-templates 3.2)

  Key-roles plan step 7, creation at key assurance level 2 (VTI-KEY-110,
  VTI-KEY-116, VTI-KEY-180; CONVENTIONS §4, §6).

  Template schemaVersion 3 is a key-role template: a keyRoles layout, no
  keys, no key member in its document. Built-ins vtc-, vtn-, vta- and
  persona-key-roles. vta/did-templates/*/3.2 is served beside 3.1, and only
  3.2 stores or returns a v3 template.

  vta/dids/create/1.2 previews by minting every key pending in the plan,
  rendering the document from the layout and the role registry, and signing
  the first did:webvh log entry with the new update key, committing its
  successor. The entry is held as the plan's prepared artefact, so the
  approval binds the exact DID and document. The apply is held for the
  plan-bound step-up, then claims the plan, publishes first, and only then
  commits the DID record, log, update-key handles and key activation, and
  audits did.create (R2.1). An apply that dies after publishing is resumed
  by the same request once its lease has passed. Level 3 is refused
  unsupportedKeyType. vta/dids/upgrade/1.1 is left to a follow-up.

- **key-roles**: Level-2 role keys, pending in their plan (VTI-KEY-110, VTI-KEY-116) ([#3209](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3209))

* feat(key-roles)!: level-2 role keys, pending in their plan, activated on apply, destroyed with it (VTI-KEY-110, VTI-KEY-116, CONVENTIONS §5.5, §6.1)

  Key-roles plan step 5, the level-2 part.

  - vta_key_roles::role_keys: plan_mint decides what a change may mint at a
    level (level 2 derives every role; level 3 is refused with
    vta/dids:unsupportedKeyType, never minted derived in place of generated);
    PendingKey now carries its role, slot, algorithm, public key and handle
    (breaking: it replaces the step-4 placeholder); RoleBinding and
    ExportPolicy are a published key's custodian record (§2.1 item 6, §5.5).
  - key_custody::mint_role_key: the caller names a context and an algorithm,
    never a path (FTL-29904); the VTA allocates a fresh path under the
    context's base, re-checks it against every context, and returns only the
    public half. No new raw seed site.
  - operations::dids::role_keys: mint_pending at preview time (no key record,
    so a pending key is unusable); activate_and_complete takes only a
    ClaimedPlan and writes key records and custodian records in one batch
    before spending the plan, resumable without re-minting.
  - The plan sweep destroys a reaped plan's keys through
    key_custody::destroy_pending_role_keys (audited by public key, never by
    path) and keeps a plan whose keys are already bound.
  - keys/export-secret answers neverExportable, keys/set-exportability
    notPermittedForThisKey and keys/revoke boundToIdentifier for a bound key,
    whatever the caller's authority.

  The messaging key is the X25519 image of an Ed25519 key derived at its own
  path and published nowhere (VTI-KEY-184 permits it); the design note's
  decision 4 is narrowed. Nothing is served until vta/dids/create (step 7),
  which must also bring the use gates on bound attestation and update keys.

- **vta**: Preview plans and the step-up bound to them (VTI-KEY-180, VTI-APV-013) ([#3201](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3201))

Key-roles plan step 4 (docs/05-design-notes/key-roles-implementation.md).
  CONVENTIONS §6.1 - 6.3 and §6.5 of vta/dids/_shared/0.1, with the step-up
  hold of the pinned vta/dids/create/1.2.

- **key-roles**: The role registry, the document renderer and the key-role-identity check ([#3197](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3197))

* feat(key-roles): the role registry, the document renderer and the key-role-identity check

  Step 3 of docs/05-design-notes/key-roles-implementation.md, from the VTI
  specification's Key roles chapter and vta/dids/_shared/0.1 CONVENTIONS
  §2.1, §2.2, §3.1, §9.1, §15.

- **key-roles**: Method profiles and the key-role eligibility gate; pin vta/dids/* ([#3193](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3193))


### Security

- **key-roles**: Hold a key bound to a role to its role at every signing door (VTI-VTA-009, VTI-KEY-113) ([#3210](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3210))

A key bound to a role of a key-role identity is an ordinary key record, so
  until now every door that signs with a stored key would sign with it:
  keys/sign would sign anything with an attestation key, and an update key
  could sign for any identity. Step 7 serves activation, and must not land
  before these gates.


