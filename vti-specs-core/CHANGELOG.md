# Changelog

Notable changes to the published crates. Generated from conventional commits by
[git-cliff](https://git-cliff.org) when a release is cut — do not edit by hand.
## [0.21.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-core-v0.21.0...vti-specs-core-v0.21.1) — 2027-01-02


### Added

- **vta-service**: A list of did:webvh witnesses ([#3679](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3679))


## [0.21.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-core-v0.20.0...vti-specs-core-v0.21.0) — 2026-12-31


## [0.20.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-core-v0.19.0...vti-specs-core-v0.20.0) — 2026-12-27


### Added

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



## [0.19.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-core-v0.18.0...vti-specs-core-v0.19.0) — 2026-12-26


### Added

- **voting**: Shared privacy rules for elections registered under register/0.5 ([#3519](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3519))

* build(specs): pin the crowd-floor voting task versions, not yet served

  voting/election/register/0.5, show/0.5, close/0.2, ticket-count/0.1;
  ballot/cast/0.2; board/{read/0.3,head/0.2,consistency/0.2}; result/show/0.2;
  trustees/{decrypt,status}/0.2 (VTI-VOT-054, VTI-VOT-061, VTI-VOT-065 – 067).
  Every older version stays pinned at the bytes it had: the registry changed
  those only to mark them superseded, which would deprecate types every voting
  service still serves.

  The ballot box's routing test names the versions pinned and not served, each
  to be removed as it is routed.

- **acl**: Transfer or suspend what a departing writer wrote (VTI-ACL-074 – 079) ([#3515](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3515))

* build(vti-specs-core): pin acl/revoke 0.4, acl/show 0.5 and acl/suspended/* 0.1

  The When-a-writer-departs tasks (trustoverip/dtgwg-trust-tasks-tf#1663),
  fetched from the published registry with `trust-tasks update` for these
  slugs only. The registry also marks the older acl/list, acl/revoke and
  acl/show bundles superseded; those bundles are refreshed in place.

  acl/list 0.6, acl/grant 0.5, acl/update 0.6 and acl/swap-key 0.3 are not
  pinned: they need AclEntry 0.5 delegations and expectedVersion, which this
  VTA does not yet serve.

- **vtc**: Serve auth/step-up/requests/show 0.2 (VTI-LNK-129) ([#3501](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3501))

* fix(vtc): answer a step-up hand-off only to its subject, without spending it on anyone else (VTI-LNK-126, VTI-LNK-129)

  `auth/step-up/requests/show/0.1` answered a handle to whoever signed the
  reading first, typically a fresh `did:key`, and spent it doing so: anyone who
  saw the `step-up` link could read the operation and deny the person their
  read.

  A handle is now answered only to a reading issued and signed by the step-up's
  subject, with a proof made for `authentication`, and never by a key this
  community records as acting for someone (`acts_for_approver`, VTI-KEY-235).
  Every other reading gets the same `notFound` as an unknown handle and leaves
  the handle live: `take_handoff` looks the row up, compares its subject with
  the verified signer, and only then takes it, so the take stays the one atomic
  spend the subject's own reads race for. A reading refused before the lookup
  is logged as a security event, without the handle.

  Nothing here depends on a new task version: the wire is 0.1's, and a wallet
  that reads as the subject (VTI-LNK-129) is answered as before.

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



## [0.18.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-core-v0.17.0...vti-specs-core-v0.18.0) — 2026-12-23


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



## [0.17.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-core-v0.16.0...vti-specs-core-v0.17.0) — 2026-12-20


### Added

- **vta-sdk**: 8,192-character DID task versions (trust-tasks-tf #1648) ([#3439](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3439))

* feat(vti-specs): pin the 8,192-character DID versions (trust-tasks-tf #1648)

  Pins auth/authenticate 0.5, auth/revoke-session 0.4 and keys/sign-document
  0.6 in vti-specs-core, and vta/dids/get 0.3 and vta/dids/resolve 0.3 in
  vti-specs-vta. Each raises its DID members to 8,192 characters;
  authenticate 0.5 keeps sessionKey at 4,096. The older bundles gain only
  their 'superseded by' deprecation notes.



## [0.16.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-core-v0.15.0...vti-specs-core-v0.16.0) — 2026-12-18


### Build & CI

- **specs**: Pin auth/oob/claim 0.4 and auth/oob/prove 0.6 ([#3394](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3394))

Pins auth/oob/claim 0.4 and auth/oob/prove 0.6 in vti-specs-core
  (trustoverip/dtgwg-trust-tasks-tf#1595: replies signed for authentication
  with the operational key at key assurance level 2/3), beside the versions
  already pinned. Nothing sends or serves them yet; the VTC's level-2 slice
  adopts them.

  trust-tasks update also re-fetched 62 already-pinned bundles whose digests
  changed upstream at unchanged versions; those were restored from HEAD and
  only the two new lock entries added.



## [0.15.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-core-v0.14.0...vti-specs-core-v0.15.0) — 2026-12-17


## [0.14.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-core-v0.13.0...vti-specs-core-v0.14.0) — 2026-12-16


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



## [0.13.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-core-v0.12.0...vti-specs-core-v0.13.0) — 2026-12-15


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



## [0.12.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-core-v0.11.0...vti-specs-core-v0.12.0) — 2026-12-13


### Added

- **webvh**: Self-register with did-management/account/register/0.2 ([#3262](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3262))

* feat(webvh): self-register with did-management/account/register/0.2

  Pins did-management/account/register/0.2 (trust-tasks-tf #1552, under
  #1541): 0.1 with the request document cap raised from 64 KiB to 96 KiB and
  a HostingVoucher's DIDs and verificationMethod bounded at 4,096 / 8,192
  characters, so a log whose keys are ML-DSA, and the VTA's ML-DSA-signed
  request, fit.

  The VTA now asks 0.2 first. A host that answers `unsupportedType` ran
  nothing, so the same payload is asked once at 0.1 (narrower bounds, so
  anything 0.1 cannot carry is refused locally as any schema refusal is). 0.1's
  answer is read as 0.2's, whose schema it fits. `WebvhHostClient::call_via`
  is split so the reply can be inspected before a refusal is mapped.

  The stub host serves both versions, refuses 0.2 `unsupportedType` for one
  invite to stand in for a host that predates it, and now signs its refusals
  as it signs its answers, so the client reads them as the host's own
  (before, the wrong-invite 403 came from the unsigned-refusal guard rather
  than from `admissionRefused`).

- **git-ns**: Serve the git-ns/_shared 0.7 versions whose DIDs admit 4,096 characters ([#3260](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3260))

* feat(git-ns)!: serve the git-ns/_shared 0.7 versions whose DIDs admit 4,096 characters

- **auth**: Serve the auth tasks' post-quantum DID versions (trust-tasks-tf #1552) ([#3259](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3259))

* feat(auth)!: serve the auth tasks' post-quantum DID versions (trust-tasks-tf #1552)

  Pins auth/_shared 0.4 and auth/step-up/approver/_shared 0.2 with the task
  versions that raise subject, identity-DID, principal, sessionKey and audience
  bounds from 2,048 to 4,096 characters, so an ML-DSA-87 did:key (about 3,550
  characters) fits: signing-key enroll 0.3, authorize 0.2, list 0.2;
  authenticate 0.4; oob prove 0.5, redeem 0.4; revoke-session 0.3; step-up
  approver attest, enroll, list, redeem/start, redeem/finish, revoke 0.2 and
  invite 0.3.

  Each new version is served wherever its predecessor is, and the predecessor
  stays served under its own bounds (targeted #[allow(deprecated)]):

  - VTA: authenticate 0.3 and 0.4 on the pre-session door, each payload read
    by its own generated type (AuthenticateRequest); revoke-session 0.2 and 0.3
    on the spine; TASK_* constants, retry_safety, ALL_URIS, REST_ROUTED_URIS,
    the rate-limit bucket and the conformance table.
  - VTC: authenticate 0.3/0.4 (spine and REST sniff), revoke-session 0.2/0.3,
    signing-key enroll/list at both versions (authorize 0.1 or 0.2 accepted in
    an enrolment), and every step-up approver task at both versions. An earlier
    version's request is read under its own schema; its answer is checked
    against its own response schema and refused taskFailed when it cannot carry
    it. Invite 0.3 requires an https:// URL of at most 2,048 characters.
  - SDK: sign_authenticate_doc emits 0.4 (sign_authenticate_doc_v0_3 added);
    auth_light redeems at 0.4 and, on a first 401 or unsupported answer (what a
    VTA before 0.4 gives), once more at 0.3; revoke_sessions sends 0.3 with a
    0.2 fallback. vta-mobile-core builds 0.4 / 0.3 and adds the _v0_3 / _v0_2
    builders.

  oob prove 0.5 and redeem 0.4 are pinned only: their predecessors are not
  served here yet.

- **persona**: Serve the persona versions that admit a post-quantum DID (trust-tasks-tf #1552) ([#3256](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3256))

Pin and serve the persona task versions trust-tasks-tf #1552 published. Each
  extends its predecessor with DID members of up to 4,096 characters rather than
  2,048, so an ML-DSA-65 or -87 did:key fits: binding/get 1.1, binding/set 1.1,
  local/binding/set 1.1, profile/compose 1.2, disclosure/preview 1.1,
  disclosure/history 1.1 and contact/put 1.3.

  The VTA serves each beside its predecessor, on the same handler and class. A
  request asked at the predecessor is parsed with the predecessor's generated
  type first, so it still refuses a DID over 2,048 characters. The handler then
  works on the newer type, and authorizes under the URI the caller asked for.
  The schemas differ only in the request's DID maxLength; the responses are
  unchanged, so an older version is never answered with what its schema cannot
  carry. The predecessors stay pinned and served, with targeted
  allow(deprecated) where their generated modules are named.

  vta-sdk asks each new version first, and its predecessor of a VTA that does
  not serve it (dispatch_newest_or). pnm/cnm compose through profile/compose
  1.2. Breaking: VtaClient::persona_profile_compose takes and returns
  profile/compose 1.2's generated Payload and Response.

  TASK_* constants and ALL_URIS, retry_safety, the Reach table, dispatch rows,
  conformance rows and error_code_census cover the new versions.

- **signing**: Keys/sign-document 0.5 admits ML-DSA-65 and ML-DSA-87 did:key signers ([#3247](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3247))

Pins and serves https://trusttasks.org/spec/keys/sign-document/0.5
  (trustoverip/dtgwg-trust-tasks-tf#1539). 0.5 extends 0.4 with one change:
  $defs/Did.maxLength (signerDid) goes from 2,048 to 4,096 characters, so an
  ML-DSA-65 or ML-DSA-87 key's own did:key (at most 3,552 characters) may be
  the signer. 0.4 is now superseded; 0.1 - 0.4 stay pinned and served.

  - vti-specs-core pins 0.5 (trust-tasks update; the 0.1 - 0.4 bundles now
    name 0.5 as their superseder).
  - The signerDid bound is per version: operations::keys::SIGNER_DID_MAX_CHARS
    is 4,096 (0.5) and SIGNER_DID_MAX_CHARS_THROUGH_0_4 is 2,048. A request at
    0.1 - 0.4 whose signer DID exceeds that version's bound is still refused
    failedPrecondition before anything is signed.
  - vta_sdk::protocols::key_management::sign_document re-exports 0.5's
    generated Payload and Response; VtaClient::sign_document asks 0.5, then
    0.4, 0.3, 0.2 of a VTA that predates each.
  - TASK_KEYS_SIGN_DOCUMENT_0_5 is in ALL_URIS, classified ReadOnly in
    retry_safety, dispatched by the same handler (its own row), named under
    owner namespaces and keys/_shared/0.3, with a conformance row whose
    signer is an ML-DSA-65 did:key.



## [0.11.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-core-v0.10.1...vti-specs-core-v0.11.0) — 2026-12-12


### Added

- **signing**: Keys/sign-document 0.4 signs mldsa44-jcs-2024 and mldsa65-jcs-2024 ([#3236](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3236))

* feat(signing)!: keys/sign-document 0.4 signs mldsa44-jcs-2024 and mldsa65-jcs-2024

  Pin keys/sign-document/0.4 (tt-tf #1538) in vti-specs-core beside 0.1 - 0.3,
  which stay served, and serve it. VTI-KEY-222 asks an attestation artefact to
  carry a proof under every algorithm its signer publishes for attestation, and
  the key-role templates publish ML-DSA-44 attestation keys, so a VTA has to be
  able to make that proof.

  0.4 adds the W3C Quantum-Resistant suites mldsa44-jcs-2024 (ML-DSA-44 over
  SHA-256 hash data) and mldsa65-jcs-2024 (ML-DSA-65, SHA-384), whose
  proofValue is multibase base64url without padding (u), beside 0.3's
  eddsa-jcs-2022 and mldsa87-jcs-2024 (base58btc, z). The key decides the
  suite. The 2,048-character signerDid bound is 0.3's: an ML-DSA-44 did:key
  fits and signs, an ML-DSA-65 one is failedPrecondition before signing. 0.4
  does not extend 0.3, so it has its own dispatch row.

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

- **external**: Credentials/issue 0.4 seals v2 to a published X-Wing key-agreement method ([#3187](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3187))

Implements trustoverip/dtgwg-trust-tasks-tf#1519 (keys/_shared/0.2
  CONVENTIONS §7, external/credentials/issue/0.4), pinned from that PR's
  branch until it merges.

  - vta_sdk::sealed_transfer::xwing_vm parses and emits
    XWingKeyAgreementKey2026 (z + base58btc of the raw 1216-byte key) and
    finds it in a DID document by type, never by #id; a method that fails
    §7.2 is an error, so a sender cannot downgrade to X25519.
  - The X-Wing key is derived from the DID's X25519 key-agreement secret
    (derive_xwing_keypair_for_key_agreement): no new secret is stored or
    delivered.
  - The VTA serves issue/0.4: v2 to a published X-Wing method, else v1;
    noKeyAgreement with neither; responseTooLarge sized for the version
    sealed. 0.3 is still served and still seals v1.
  - The SDK and the VTC send 0.4 and fall back to 0.3 at a VTA without it;
    a consumer publishing an X-Wing key refuses a v1 answer.
  - DID templates gain an opt-in keyAgreement slot with algorithms
    ["xwing"], rendered from the ka slot's secret. No built-in declares it.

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

- **vta-service**: Keys/rename refuses DID-bound keys with keys:invalidArgument ([#3225](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3225))

trustoverip/dtgwg-trust-tasks-tf#1528 changed keys/rename/0.2 in place: it
  now declares keys:invalidArgument and adds consumer item 3a, which refuses
  with it (a) a keyId naming a key bound to a DID document the custodian
  maintains, (b) a newKeyId that is a DID URL, and (c) a DID-URL keyId sent
  with keyOwner (CONVENTIONS 6.3 item 3). #3207 already refused (a) and (b),
  but answered malformedRequest because 0.2 did not declare the code.

  - Re-pin keys/rename/0.2 in vti-specs-core (trust-tasks update): the
    published bundle's only change is the added errorCodes entry. No other
    pinned task moved.
  - operations::keys::rename_key_typed returns KeyRenameError, keeping the
    item 3a refusals typed; rename_key keeps its signature and maps them to a
    validation error. A DID-URL newKeyId is now refused before the key is
    looked up; the DID-document check still runs after the caller-scope
    lookup, so an unreachable key stays keys:notFound. permissionDenied
    (not an administrator) still comes first.
  - The keys/rename handler answers keys:invalidArgument on 0.2 for (a) and
    (b); (c) was already refused with it by key_names::resolve. 0.1 declares
    no such code and keeps malformedRequest.
  - did:key identity and admin-credential keys are still renamed; the
    key.rename denied audit row is unchanged.
  - The SDK already maps keys:invalidArgument to VtaError::Rejected with the
    code (now pinned by a test), and pnm prints the refusal's fix beside it.
  - key-custody.md describes the wire code and the order.



### Security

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



## [0.10.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-core-v0.10.0...vti-specs-core-v0.10.1) — 2026-12-08


## [0.10.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-core-v0.9.0...vti-specs-core-v0.10.0) — 2026-12-05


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



## [0.9.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-core-v0.8.0...vti-specs-core-v0.9.0) — 2026-12-01


## [0.8.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-core-v0.7.2...vti-specs-core-v0.8.0) — 2026-11-28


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



## [0.7.2](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-core-v0.7.1...vti-specs-core-v0.7.2) — 2026-11-25


### Added

- **vtc**: Serve credential-exchange/present 0.2 beside 0.1 ([#2816](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2816))

* feat(vtc): serve credential-exchange/present 0.2 beside 0.1

  Pins `credential-exchange/present` 0.2 (trustoverip/dtgwg-trust-tasks-tf#1358:
  OID4VP keyed `vp_token`, either Data Integrity nonce/audience placement) in
  `vti-specs-core` alongside 0.1, and routes both to the one present handler —
  the verifier already accepts the keyed map, the bare SD-JWT-VC string, and
  both placements.

  0.1 stays pinned and served while Eucalyptus is supported; the VTA keeps
  sending 0.1, since Eucalyptus VTCs route only 0.1 and its single-presentation
  map values are not yet arrays as 0.2 requires.

  The in-place registry edits to `credential-exchange/present/0.1` and
  `vtc/directory/card/present/0.1` (description text only) are refreshed in
  their bundles.



## [0.7.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-core-v0.7.0...vti-specs-core-v0.7.1) — 2026-11-24


## [0.7.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-core-v0.6.0...vti-specs-core-v0.7.0) — 2026-11-24


## [0.6.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-core-v0.5.1...vti-specs-core-v0.6.0) — 2026-11-15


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



## [0.5.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-core-v0.5.0...vti-specs-core-v0.5.1) — 2026-11-14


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



## [0.5.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-core-v0.4.2...vti-specs-core-v0.5.0) — 2026-11-10


### Added

- **acl**: Purpose of use on ACL entries and memory reads (VTI-ACL-100 – 110) ([#2539](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2539))


## [0.4.2](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-core-v0.4.1...vti-specs-core-v0.4.2) — 2026-11-09


### Added

- **vtc**: Hand a delegated key's step-up to the person's wallet (VTI-LNK-125 – VTI-LNK-131) ([#2490](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2490))

A key a person delegated, such as their assistant's over vtc-mcp, can
  redeem an operation-bound step-up but must never make one (VTI-APV-015).
  Until now, a step-up-gated act signed by such a key could only be finished
  in the console.

  Pins `auth/step-up/requests/show/0.1` (trustoverip/dtgwg-trust-tasks-tf#1056)
  and implements the `step-up` trigger-link flow (trustoverip/dtgwg-vti-spec#106).



## [0.4.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-core-v0.4.0...vti-specs-core-v0.4.1) — 2026-11-04


## [0.4.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-core-v0.3.0...vti-specs-core-v0.4.0) — 2026-11-04


## [0.3.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-core-v0.2.0...vti-specs-core-v0.3.0) — 2026-11-03


### Added

- **git-ns**: The VTC speaks bridge job 0.7 and event 0.6 ([#2401](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2401))

* feat(git-ns): the VTC speaks bridge job 0.7 and event 0.6

  Pin git-ns/bridge/job 0.7 and git-ns/bridge/event 0.6 in vti-specs-core
  (replacing job 0.6 and event 0.5; test deployments only, no fallback).

  - Jobs go out as git-ns/bridge/job/0.7 only, and only to a bridge that
    lists 0.7 in trust-task-discovery (vgi-bridge v0.31.0 or later). The
    schema is unchanged from 0.6.
  - The VTC serves git-ns/bridge/event/0.6 only. A bindCompleted carrying
    supersedes records it in the namespace's audit history
    (gitNs.namespace.superseded, the bridge as actor); nothing is restored
    from those ids.
  - Orphaned namespaces, VTC step 1: git-ns:unknownNamespace is answered to
    an event only when the namespace's record is positively absent. A store
    read failure, or a record that exists but cannot be read, is answered
    with the framework's unavailable, since a 0.6 bridge stops acting in a
    namespace on unknownNamespace. A bridge result whose job record cannot
    be read is likewise unavailable, never unknownJob.

  The registry also republished git-ns/bridge/job/list 0.4 with a
  description-only change (JobKind now names job 0.7); its new digest is
  locked here.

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



## [0.2.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-core-v0.1.0...vti-specs-core-v0.2.0) — 2026-11-02


### Added

- **voting**: TextReleaseThreshold may be as low as 1, disclosed below 10 (VTI-VOT-065) ([#2379](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2379))

* build(specs): pin voting/election register+show 0.3, vta/pcs voter/vote/trustee next versions, vtc/elections create 0.4 + show 0.3

  The voting/_shared/0.3 manifest lets textReleaseThreshold be as low as 1
  (VTI-VOT-065); every task carrying the manifest moves a version. The old
  versions stay pinned; their bundles take the registry's deprecation note.



## [0.1.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/releases/tag/vti-specs-core-v0.1.0) — 2026-10-30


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


