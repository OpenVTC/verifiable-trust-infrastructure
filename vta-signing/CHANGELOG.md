# Changelog

Notable changes to the published crates. Generated from conventional commits by
[git-cliff](https://git-cliff.org) when a release is cut — do not edit by hand.
## [0.6.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-signing-v0.5.1...vta-signing-v0.6.0) — 2027-01-02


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



## [0.5.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-signing-v0.5.0...vta-signing-v0.5.1) — 2026-12-29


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



## [0.5.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-signing-v0.4.1...vta-signing-v0.5.0) — 2026-12-27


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



## [0.4.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-signing-v0.4.0...vta-signing-v0.4.1) — 2026-12-26


### Added

- An optional OIDC provider for wallet sign-in (vti-oidc-provider) ([#3449](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3449))

* docs(oidc): propose an optional OIDC provider for wallet sign-in

  A design note and build plan for an optional sidecar that is an auth/oob relying party on one side and an ordinary OpenID Connect provider on the other, so an existing web app can offer wallet sign-in by configuration alone. Admission is an allow list of DIDs, closed by default; apps receive a pairwise subject and never a verified email.

  The plan breaks the work into steps, each its own commit in this branch: shared-crate prerequisites (inbound cookies, the Ed25519 JWS algorithm name), the provider crate, safe identity linking, conformance, operations, back-channel logout and admission from VTC membership.



## [0.4.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-signing-v0.3.1...vta-signing-v0.4.0) — 2026-12-16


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

- **vta-signing**: Data Integrity proof sets, one assertionMethod proof per attestation key (VTI-KEY-103) ([#3326](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3326))

* feat(vta-signing): Data Integrity proof sets, one assertionMethod proof per attestation key (VTI-KEY-103)

  A node may sign an attestation artefact with every attestation key, an
  Ed25519 key and its ML-DSA-44 sibling alike, as a proof set
  (VTI-KEY-103). vta-signing made single proofs only.

  - di::prepare_proof_set builds one proof configuration and its hash data
    per ProofSetMember (suite, verification method). Every proof is
    assertionMethod (PROOF_SET_PURPOSE) and carries one created. Each is
    made over the document without proof and has no previousProof, so it
    is exactly the proof prepare_document makes for its key alone, and it
    keeps its suite's proofValue base.
  - It refuses, signing nothing: a document that already carries a proof
    (ProofPresent: a set is made whole, never added to), an empty set, a
    verification method named twice, and a document RFC 8785 cannot
    canonicalise.
  - di::finish_proof_set writes proof as an array, one signature per
    member. di::sign_proof_set does all three in one call, each suite
    decided by its key.

  The code is pure and uses only the four suites the crate already
  implements. FormatRefusal is unchanged. Nothing in the VTA emits a set
  yet: its attestation signing waits for the upstream Trust Task
  (VTI-VTA-009).

  vta-sdk's proof-set verifier is tested against these sets. Both suites
  verify under VTI-KEY-222, either proof stripped is refused, and the set
  verifies in either order.



## [0.3.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-signing-v0.3.0...vta-signing-v0.3.1) — 2026-12-15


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



## [0.3.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-signing-v0.2.0...vta-signing-v0.3.0) — 2026-12-13


### Added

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



## [0.2.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-signing-v0.1.0...vta-signing-v0.2.0) — 2026-12-12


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



## [0.1.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/releases/tag/vta-signing-v0.1.0) — 2026-11-18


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


