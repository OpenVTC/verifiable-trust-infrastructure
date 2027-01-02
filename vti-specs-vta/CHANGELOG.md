# Changelog

Notable changes to the published crates. Generated from conventional commits by
[git-cliff](https://git-cliff.org) when a release is cut — do not edit by hand.
## [0.29.2](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-vta-v0.29.1...vti-specs-vta-v0.29.2) — 2027-01-02


### Added

- **vta**: Show a revocation that nobody answered as unanswered ([#3715](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3715))

vta/dids/changes/list and advance are served at 0.3, where a revocation that
  ended after 90 days without every holder's answer has the state `unanswered`.
  0.1 has no word for it and leaves it out. The SDK has both versions side by
  side, and pnm asks at 0.3, or at 0.1 where the VTA does not serve it.



## [0.29.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-vta-v0.29.0...vti-specs-vta-v0.29.1) — 2027-01-02


### Added

- **vta**: Serve vta/pcs/vote 0.7 and vta/pcs/voter/register 0.7 ([#3691](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3691))

* feat(vta-service): read an election at vta/pcs/voter/read/0.9, and keep what the member was shown

  - `voter/read/0.9` signs `vtc/elections/show/0.9`, the first version that can
    say a vote is a small group vote and not secret (VTI-VOT-067). Every earlier
    version is served as before.
  - `voter/register/0.6`, `vote/0.6` and `vote-encrypted/0.6` refuse a manifest
    with a digest in place of a text: it has the digest of the whole one, and
    only the whole one says what the member votes on (VTI-VOT-014).
  - Registering keeps the crowd floor the member was shown, where the client says
    it, and refuses another later. `voter/receipts/list` answers the digest and
    the floor the ticket was taken for (VTI-VOT-011, VTI-VOT-066).

- **vta**: Serve vta/pcs/vote-encrypted 0.7 ([#3677](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3677))
- **vta-service**: Read an election at vta/pcs/voter/read/0.9, and keep what the member was shown ([#3659](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3659))

* feat(vta-service): read an election at vta/pcs/voter/read/0.9, and keep what the member was shown

  - `voter/read/0.9` signs `vtc/elections/show/0.9`, the first version that can
    say a vote is a small group vote and not secret (VTI-VOT-067). Every earlier
    version is served as before.
  - `voter/register/0.6`, `vote/0.6` and `vote-encrypted/0.6` refuse a manifest
    with a digest in place of a text: it has the digest of the whole one, and
    only the whole one says what the member votes on (VTI-VOT-014).
  - Registering keeps the crowd floor the member was shown, where the client says
    it, and refuses another later. `voter/receipts/list` answers the digest and
    the floor the ticket was taken for (VTI-VOT-011, VTI-VOT-066).

- **vta-service**: Serve vta/dids/attest/0.2 ([#3647](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3647))

* feat(vta-service): serve vta/dids/attest/0.2

  Version 0.2 of the task takes DIDs longer than 4,096 characters. The VTA
  serves it beside 0.1 and checks each request against the limits of the version
  it names. The SDK's client still sends 0.1.



### Fixed

- **vta**: Answer parametersInvalid for a sealed vote's bad voting parameters ([#3640](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3640))

vta/pcs/vote-encrypted 0.6 now declares the code, as vta/pcs/vote does. Such a
  vote was refused with the framework's taskFailed, which does not tell a client
  what to correct. Versions 0.3 to 0.5 declare no such code and answer as before.

  The pinned bundles of the task take the registry's current text, which also
  marks 0.6 as superseded by 0.7.



## [0.29.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-vta-v0.28.3...vti-specs-vta-v0.29.0) — 2026-12-31


## [0.28.3](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-vta-v0.28.2...vti-specs-vta-v0.28.3) — 2026-12-30


### Added

- **vta-service**: Rotate a key a service holds without a restart ([#3588](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3588))

* feat(vta-service): keep a record of who holds and who owns each DID's keys

  A key change can only wait for a service if the VTA knows which service holds the keys. The VTA recorded that a DID's keys had left it, not to whom.

  - Record the credential each release went to, beside the ACL's own rows, which now also keep when keys were first released and what the holder last proved.
  - Record which party changes a DID's keys. While that is another VTA or a service, every change here is refused with vta/dids:notOwner.
  - Add 'vta holders list', 'clear' and 'set-owner', offline and audited, to look at the record and correct it.

  A build from before this one ignores a recorded owner. did:webs identities are not covered yet.



## [0.28.2](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-vta-v0.28.1...vti-specs-vta-v0.28.2) — 2026-12-29


### Added

- **vta-service**: Tell holders of a key change and take their answers ([#3586](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3586))

* feat(vta-service): keep a record of who holds and who owns each DID's keys

  A key change can only wait for a service if the VTA knows which service holds the keys. The VTA recorded that a DID's keys had left it, not to whom.

  - Record the credential each release went to, beside the ACL's own rows, which now also keep when keys were first released and what the holder last proved.
  - Record which party changes a DID's keys. While that is another VTA or a service, every change here is refused with vta/dids:notOwner.
  - Add 'vta holders list', 'clear' and 'set-owner', offline and audited, to look at the record and correct it.

  A build from before this one ignores a recorded owner. did:webs identities are not covered yet.



## [0.28.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-vta-v0.28.0...vti-specs-vta-v0.28.1) — 2026-12-27


### Added

- **vta-service**: Voters and trustees take part in voting/election/register/0.5 elections ([#3554](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3554))


## [0.28.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-vta-v0.27.0...vti-specs-vta-v0.28.0) — 2026-12-27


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



## [0.27.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-vta-v0.26.0...vti-specs-vta-v0.27.0) — 2026-12-26


### Added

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



## [0.26.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-vta-v0.25.0...vti-specs-vta-v0.26.0) — 2026-12-20


### Added

- **vta-sdk**: 8,192-character DID task versions (trust-tasks-tf #1648) ([#3439](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3439))

* feat(vti-specs): pin the 8,192-character DID versions (trust-tasks-tf #1648)

  Pins auth/authenticate 0.5, auth/revoke-session 0.4 and keys/sign-document
  0.6 in vti-specs-core, and vta/dids/get 0.3 and vta/dids/resolve 0.3 in
  vti-specs-vta. Each raises its DID members to 8,192 characters;
  authenticate 0.5 keeps sessionKey at 4,096. The older bundles gain only
  their 'superseded by' deprecation notes.

- **vta-service**: Serve the key-change lifecycle task versions with the declared held-key codes ([#3431](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3431))

* feat(vti-specs-vta)!: pin the key-change lifecycle task versions (vta/dids/_shared/0.6 §22)

  Pins, as additional versions beside the ones already pinned:
  vta/dids/upgrade/1.5, vta/dids/keys/retire/1.5, vta/dids/keys/revoke/1.5,
  vta/dids/posture/set/1.1, vta/webvh/dids/update/1.5,
  vta/webvh/dids/rotate-keys/1.1, vta/contexts/secrets/1.1,
  vta/contexts/secrets/changed/0.1 and vta/contexts/secrets/adopted/0.1.

  The re-pin also takes the registry's in-place draft edits to bundles
  already pinned: most change only their superseded note, but
  vta/contexts/secrets/1.0's keyType enum now names mldsa44/65/87,
  mlkem1024 and mlkem768x25519 (what the VTA already releases), so the
  generated enum gains variants. The superseded versions' generated types
  are now #[deprecated].



## [0.25.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-vta-v0.24.0...vti-specs-vta-v0.25.0) — 2026-12-18


## [0.24.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-vta-v0.23.0...vti-specs-vta-v0.24.0) — 2026-12-17


## [0.23.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-vta-v0.22.0...vti-specs-vta-v0.23.0) — 2026-12-16


### Added

- Serve vta/dids/attest/0.1 and route attestation signing through it (VTI-VTA-009) ([#3337](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3337))

Serve vta/dids/attest/0.1 (tf#1568) and route every attestation signature
  the VTA makes through it (VTI-VTA-009, VTI-VTA-006, VTI-KEY-080, VTI-KEY-103):
  parse the artefact, sign with every active attestation key as one proof set,
  record and audit before answering. Register sign-attestation (vti-spec#189
  Appendix C.2). At key assurance level 2 or 3, credentials/issue and
  provisioning sign as their caller, so provisioning needs unrestricted act
  authority or a DID-qualified grant written by one. The internal key loaders
  refuse attestation and update keys.

- **vta**: Serve vta/webvh/dids/update/1.3 — ML-KEM-1024 key and hybrid DIDComm profile on an existing did:webvh ([#3336](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3336))

* build(vti-specs-vta): pin vta/webvh/dids/update/1.3

  Pins vta/webvh/dids/update/1.3 (trust-tasks-tf #1570: mlKem1024KeyAgreement,
  pqHybridDidcomm, mlKemKeyNotHeld, pqHybridKeyUnavailable) beside 1.0 - 1.2,
  vendored with the trust-tasks CLI from trusttasks.org. 1.0 - 1.2 are
  re-vendored because their bundles now state they are superseded by 1.3;
  nothing else in them changed.

- **vta**: Serve vta/webvh/dids/update/1.2 — list or remove the derived X-Wing key-agreement key ([#3333](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3333))

A community minted before vtc-host carried an X-Wing key publishes none, so
  a VTA at sealed-transfer floor 2 refuses it. `update/1.2`
  (trustoverip/dtgwg-trust-tasks-tf#1569) adds `xwingKeyAgreement`. It lists
  or removes the `XWingKeyAgreementKey2026` method whose key the VTA derives
  from the DID's X25519 key-agreement secret (keys/_shared/0.2 CONVENTIONS §7).
  The caller never computes or sends the key.

  - `true`: the document must list exactly one X25519 key-agreement method
    whose secret this VTA holds (else `xwingKeyUnavailable`). Any X-Wing
    method publishing another key is replaced. The derived key is listed
    under `keyAgreement` after every other entry, so a stack taking the first
    entry that decodes as X25519 never takes it, and the term is defined in
    `@context`.
  - `false`: every X-Wing method, its references and the term are removed.
  - Asking for what the document already has is `noChange`. A change rotates
    the update key, as `document` does. The response reports
    `xwingKeyAgreement` as published.
  - Without the flag, a supplied document (any version) must list an X-Wing
    method after the X25519 key, as well as publish the derived key
    (item 4).
  - 1.2 extends 1.1 and is served by the same handler. `gated_as` now follows
    a chain, so an approval rule naming 1.0, 1.1 or 1.2 gates 1.2.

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



## [0.22.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-vta-v0.21.0...vti-specs-vta-v0.22.0) — 2026-12-15


### Added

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



## [0.21.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-vta-v0.20.0...vti-specs-vta-v0.21.0) — 2026-12-13


### Added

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



## [0.20.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-vta-v0.19.0...vti-specs-vta-v0.20.0) — 2026-12-12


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

- **key-roles**: Method profiles and the key-role eligibility gate; pin vta/dids/* ([#3193](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3193))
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



### Fixed

- **key-roles**: Serve keys/add 1.3; send each version only its declared codes; pendingApproval only while awaiting approval ([#3234](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3234))

Follow-up to the review of #3230.

  keys/add reaches two vta/dids family codes that 1.1 and 1.2 do not
  declare: methodNotEligible, for a held identity under a method with no
  key-role profile such as did:key, and assuranceLevelMismatch, for a
  level-3 identity. This VTA has no role-key KEK, so it could add only a
  derived key, which is a lower level. CONVENTIONS section 17 requires a
  task to declare every family code it sends.

  - vta/dids/keys/add/1.3 (tt-tf #1538) declares both codes (conformance
    items 1 and 4). It is pinned in vti-specs-vta, with 1.1 and 1.2 kept
    pinned, and is served by the same handler, with rows in retry_safety
    (Keyed), the dispatch table and conformance. The spec pin census
    covers it. The registry marks 1.1 and 1.2 superseded by 1.3, which
    changed both bundles in place.
  - A 1.1 or 1.2 caller is sent the code its version declares for the
    same refusal (key_roles_add::as_declared):
    - methodNotEligible becomes notKeyRoleIdentity. Such an identity was
      not, and cannot be, created with key roles.
    - assuranceLevelMismatch becomes unsupportedKeyType, which these
      versions declare for a key that cannot be minted for the role's
      custody. That is this VTA's position at level 3, and it is the code
      create sends for a level-3 request.
    No version now emits an undeclared code, so no Appendix F row is
    needed. The audit row records the code that was sent.
  - Witness tests for both codes on 1.3 and the mapped codes on 1.1 and
    1.2. The level-3 identity is made through the log append itself, so
    the chain verifies.
  - The KeyRoleAddError::Refused doc comment said the code was one that
    vta/dids/keys/add declares, which was false for 1.1 and 1.2. It is
    corrected.
  - keys/list: rotations lists a plan as pendingApproval only while it is
    Pending with its bound step-up unanswered. An approved or in-flight
    plan fits none of KeyChangeState's states: it is not awaiting
    approval, and nothing of it is published, so it is not staged. It is
    left out of rotations until its entry is published, and its keys stay
    listed pending under its rotationId. Tested and documented in the
    design note.



## [0.19.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-vta-v0.18.1...vti-specs-vta-v0.19.0) — 2026-12-08


### Added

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



## [0.18.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-vta-v0.18.0...vti-specs-vta-v0.18.1) — 2026-12-06


### Added

- **vta-service**: Vta/dids/resolve trust task (SEC-4254) ([#3060](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3060))

Serves vta/dids/resolve/0.1 (trustoverip/dtgwg-trust-tasks-tf #1508): an
  authenticated holder resolves any DID through its VTA, under the VTA's
  public-hosts-only egress policy, so a browser wallet that cannot vet DNS
  answers never fetches a DID host itself (SSRF through DNS rebinding).



## [0.18.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-vta-v0.17.0...vti-specs-vta-v0.18.0) — 2026-12-05


### Added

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



## [0.17.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-vta-v0.16.0...vti-specs-vta-v0.17.0) — 2026-12-02


### Added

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



## [0.16.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-vta-v0.15.0...vti-specs-vta-v0.16.0) — 2026-12-01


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



## [0.15.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-vta-v0.14.0...vti-specs-vta-v0.15.0) — 2026-12-01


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



### Fixed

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



## [0.14.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-vta-v0.13.0...vti-specs-vta-v0.14.0) — 2026-11-28


### Added

- **vta**: Embedded-VTA setup (progress via SetupUi, REST local-only) and vta/hosting-account/get ([#2854](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2854))

* feat(vta): what an embedded VTA's host application needs from setup, and vta/hosting-account/get

  - SetupUi::progress: every progress and summary line the setup engine
    writes goes through the UI (default: stderr, unchanged), so an application
    running setup under its own interface — a TUI — captures it instead of
    having stderr draw over the screen. The helpers that print take the UI.
  - WizardInputs::rest_local_only: REST with no public_url and no advertised
    REST endpoint, for an embedded VTA whose REST is a loopback port.
  - vta/hosting-account/get/0.1 (pinned): the VTA's principal reads its
    self-registered hosting account. Admin only; refresh reads the host's view
    with account/status and never renews; an unreachable host is the declared
    hostUnreachable. Conformance witness, client round trip, and the refusal
    driven end to end.

- **vta**: The member's calendar — vta/calendar/* 0.1, sync, reminders, private feeds, receipts (VTI-CAL-001 – 071) ([#2853](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2853))

Phase 3 of the events design (docs/05-design-notes/vtc-events.md): the VTA keeps its
  principal's calendar across every trust context, per dtgwg-vti-spec#128
  (spec/10b-vta-calendar.md, VTI-CAL-001 – 071, VTI-OPS-111 – 113) and trust-tasks-tf#1409.

  - Pins the thirteen vta/calendar/*/0.1 tasks in vti-specs-vta (registry trusttasks.org).
  - `mine` entries read from each community with vtc/events/mine/list/0.2, signed as the
    context's membership identifier, HTTPS only; `notified` entries from held `event`
    notifications. Reading is per context and off until turned on (VTI-CAL-010).
  - A listing answers only for contexts with standing and never says another holds anything
    (VTI-CAL-002); overlaps marked (VTI-CAL-023).
  - Reminders: alert, else the context default; once per offset per sequence; quiet hours; a
    content-free device wake (VTI-CAL-040 – 043). One sweeper owns both retries (reminders each
    minute, reads each fifteen), selected against shutdown.
  - Private iCalendar feeds on GET /calendar/feeds/{token}: 256-bit token kept as a digest,
    uniform 404, last-read recorded, titles and times only, per-feed UIDs, coverage follows the
    creator's standing (VTI-CAL-050 – 055). A REST_EXCEPTIONS row (iCalendar subscription,
    VTI-OPS-111) on its own `calendar-feed` limiter.
  - Receipts deposited as received, verified as the issuer's, addressed to a held persona, kept
    once (VTI-CAL-030 – 032); export.
  - Audit of feeds, settings, sharing, alerts and reads, by reference only (VTI-CAL-071).
  - New keyspace `calendar` (backed up, purged on context deletion — `Keyspaces` gains a
    `calendar` field: breaking for vta-keyspaces); `Limiter::CalendarFeed`.
  - `VtaClient::calendar_*`; `pnm calendar list|sync|settings|alerts|feeds|export`, with refusals
    that print the fixing command.
  - MCP guard verbs: `export` read, `sync` mutating, `clear` destructive.

  Not met, recorded as divergences:
  - VTI-CAL-041: the event's own suggested reminders, and places in a `titlesAndPlaces` feed —
    `EventRef` from mine/list carries neither and VTI-CAL-011/021 forbid reading the event
    otherwise. Resolution: an EventRef carrying suggestedReminderMinutes and placeSummary.
  - VTI-CAL-060/061: busy/share records the choice; sending busy blocks needs the booking
    page's busy/put task (phase 7).
  - Reminders reach only devices with an ACL wake channel; others see them at their next read.



## [0.13.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-vta-v0.12.1...vti-specs-vta-v0.13.0) — 2026-11-28


## [0.12.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-vta-v0.12.0...vti-specs-vta-v0.12.1) — 2026-11-24


## [0.12.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-vta-v0.11.0...vti-specs-vta-v0.12.0) — 2026-11-24


## [0.11.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-vta-v0.10.0...vti-specs-vta-v0.11.0) — 2026-11-18


### Added

- **vta**: Every DID the VTA holds through one method-neutral surface (vta/dids/*) ([#2763](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2763))

* feat(vta)!: every DID the VTA holds through one method-neutral surface (vta/dids/*)



## [0.10.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-vta-v0.9.1...vti-specs-vta-v0.10.0) — 2026-11-15


## [0.9.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-vta-v0.9.0...vti-specs-vta-v0.9.1) — 2026-11-14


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



## [0.9.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-vta-v0.8.0...vti-specs-vta-v0.9.0) — 2026-11-12


### Added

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

- **vti-specs-vta**: Pin vta/webs/dids/{create,get,list,update,rotate-keys,delete}/0.1 ([#2562](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2562))

The level-1 did:webs family (trustoverip/dtgwg-trust-tasks-tf#1082), so the VTA
  can serve it: generated payload and response types under
  vti_specs::vta::webs::dids::*. Nothing serves or sends them yet; the handlers
  land with the operation layer (docs/05-design-notes/did-webs-in-the-vta.md,
  step 4 wiring).



## [0.8.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-vta-v0.7.0...vti-specs-vta-v0.8.0) — 2026-11-10


### Added

- **acl**: Purpose of use on ACL entries and memory reads (VTI-ACL-100 – 110) ([#2539](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2539))


## [0.7.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-vta-v0.6.0...vti-specs-vta-v0.7.0) — 2026-11-09


### Added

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



## [0.6.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-vta-v0.5.2...vti-specs-vta-v0.6.0) — 2026-11-05


### Added

- **collection**: Collection by default is a stored setting of each trust context, with an off-only operator suspension (VTI-NTF-094 – 098) ([#2467](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2467))


## [0.5.2](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-vta-v0.5.1...vti-specs-vta-v0.5.2) — 2026-11-05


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



## [0.5.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-vta-v0.5.0...vti-specs-vta-v0.5.1) — 2026-11-04


## [0.5.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-vta-v0.4.0...vti-specs-vta-v0.5.0) — 2026-11-04


### Added

- **vta**: Collection for the principal's identifiers — claims, the collector, collection by default off (VTI-NTF-080 – 093) ([#2421](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2421))

* feat(vti-specs): pin vta/collection/{claim,release,list} 0.1

  From trustoverip/dtgwg-trust-tasks-tf#1023 and #1024: a client's
  collection claim on a persona DID, its release, and the listing of who
  collects for each of a context's identifiers (VTI-NTF-080 – VTI-NTF-093).



## [0.4.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-vta-v0.3.0...vti-specs-vta-v0.4.0) — 2026-11-03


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



## [0.3.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-vta-v0.2.0...vti-specs-vta-v0.3.0) — 2026-11-02


### Added

- **voting**: TextReleaseThreshold may be as low as 1, disclosed below 10 (VTI-VOT-065) ([#2379](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2379))

* build(specs): pin voting/election register+show 0.3, vta/pcs voter/vote/trustee next versions, vtc/elections create 0.4 + show 0.3

  The voting/_shared/0.3 manifest lets textReleaseThreshold be as low as 1
  (VTI-VOT-065); every task carrying the manifest moves a version. The old
  versions stay pinned; their bundles take the registry's deprecation note.



## [0.2.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-vta-v0.1.0...vti-specs-vta-v0.2.0) — 2026-10-30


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



## [0.1.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/releases/tag/vti-specs-vta-v0.1.0) — 2026-10-30


### Added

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


