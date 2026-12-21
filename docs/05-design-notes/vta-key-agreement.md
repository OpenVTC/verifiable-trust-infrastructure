# VTA key agreement: unwrapping a DIDComm content-encryption key remotely

**Status:** proposal. Nothing in this note is implemented. Read against
`origin/main` at `ffb184227` (2026-12-21); every "today" claim carries that
date.

A service whose DIDComm identity the VTA manages (the Agent Gateway is the
first) has to decrypt what peers send it. Today it can only do that by holding
the private key-agreement keys itself. This note designs a Trust Task that lets
the VTA do the private-key half of the decryption, so the key never leaves it.

It reaches the VTA by a different route from a signature: signing is
already a VTA operation, receiving is not. The sections below say what the
operation takes and returns, which envelopes it serves, what it refuses, and
what it costs.

## What exists today

| Fact | Where |
|---|---|
| The VTA signs on a caller's behalf (`keys/sign` and siblings) under the `Sign` capability. Key-agreement keys never sign. | `vti-common/src/acl/mod.rs` `Capability::Sign`; `vta-sdk/src/keys/mod.rs` `KeyType::MlKem1024` ("Never signs") |
| No task returns the result of ECDH, decapsulation or HPKE open on a ciphertext the caller supplies. The tasks that touch key-agreement keys **release** them. (`receive_sealed_issued_credential` opens a bundle inside the VTA, `vta-service/src/operations/credential_exchange.rs`; its output stays there.) | `keys/export-secret` (`vta-service/src/operations/keys/secret.rs` `export_key_secret`); `vta/contexts/secrets/1.0` (`vta-sdk/src/trust_tasks.rs` `TASK_CONTEXTS_SECRETS_1_0`) |
| A service operating a context's DID fetches its private keys once and caches them, because it "cannot delegate that per-frame". That is the position this note revisits for receive. | `vta-sdk/src/trust_tasks.rs` doc on `TASK_CONTEXTS_SECRETS_1_0` |
| Release is gated on a capability distinct from using the key (`KeyExport`, derived by `Role::Admin` only). | `vti-common/src/acl/mod.rs` `Capability::KeyExport` |
| `keys/export-secret` refuses REST/HTTPS (`ExportChannel::HopByHop`) and accepts DIDComm or TSP end to end, sealed delivery, or local. | `vta-service/src/operations/keys/secret.rs` `ExportChannel`, `export_key_secret` |
| Key types: `ed25519`, `x25519`, `p256`, `mldsa44`, `mldsa65`, `mldsa87`, `mlkem1024`, `mlkem768x25519`. No P-384 key, and no `mlkem1024p384`. | `vta-sdk/src/keys/mod.rs` `KeyType` |
| `QuantumPosture` keeps signature and confidentiality as separate axes. | `vta-sdk/src/keys/mod.rs` `QuantumPosture` |
| The DIDComm profile for the current hybrid envelope is `didcomm/v2;env=pq-hybrid`. | `vta-sdk/src/did_peer.rs` `PQ_CLIENT_DIDCOMM_ACCEPT` |

The DIDComm pack/unpack code, the JWE decryption (`decrypt_inner`, `pq_unwrap`)
and the `SecretsResolver` seam live in the `affinidi-tdk-rs` repository, not in
this one. This note describes them as they stood at that repo's `origin/main`
on 2026-12-21; check them there before building on a line reference.

## Decision 1: keys are non-exportable

The VTA does the private-key work for each message. The key is minted in the
VTA and is never released to the service that uses it.

This is the one decision the rest follows from. The alternative, custody, is
what exists today: the VTA mints the key and releases it with
`vta/contexts/secrets/1.0`, and the service decrypts locally. Custody needs no
new task. It is also the model whose weakness motivates this work: a key held
by the service is as exposed as the service, and it stays with whoever copied
it after their authority is withdrawn (the reason `KeyExport` is a separate
capability from `Sign`).

What changes if a deployment prefers custody: nothing here applies to it. It
keeps using `vta/contexts/secrets/1.0`, and the new key type in Decision 4
still helps it, because the key type is independent of how the key is held.

A service can offer both as a setting: VTA for key agreement (the key never
leaves the VTA, more traffic) or local keys (as today, best performance).

## Decision 2: one operation, dispatching on `alg`

The working name is `unwrap-cek`. The Trust Task name and version belong to the
specification step, not to this note.

The operation is "unwrap the content-encryption key for this recipient entry".
It takes the pieces of a received JWE and returns the CEK. What the VTA does
with the private key depends on `alg`:

| | ECDH-ES / ECDH-1PU (classical) | `HPKE-10-KE` |
|---|---|---|
| Key reference | one key-agreement kid (`x25519`; `p256` see below) | one key (`mlkem1024p384`) |
| Other inputs | `alg`, `enc`; the protected header as received (`epk`, `apu`, `apv`, `skid`); the recipient entry (`encrypted_key`); for 1PU the sender's public key and the content tag | `alg`, `enc`; the recipient entry (`ek` = HPKE `enc`, `encrypted_key` = HPKE ciphertext) |
| Private-key work | ECDH with the recipient key (1PU: also with the sender's static key), the Concat KDF, AES key-unwrap | HPKE `Open`: MLKEM1024-P384 decapsulation, SHAKE256 key schedule, AES-256-GCM, with `info` = `"JOSE-HPKE rcpt" ‖ 0xFF ‖ ASCII(content_encryption_alg) ‖ 0xFF ‖ recipient_extra_info` (empty in v1) and empty `aad` |
| Returns | the CEK | the CEK |

The request carries `alg`, and the VTA dispatches to one function. A new
algorithm is a new case, not a new task.

### Served in v1

- ECDH-ES and ECDH-1PU **receive**, with `x25519` key-agreement keys.
  `p256` is a signing type in VTI (`QuantumPosture::ClassicalSigning`), so P-256
  ECDH is served only if a key created for key agreement exists; whether to add
  one is open.
- `HPKE-10-KE`.
- `psk_id` (HPKE PSK mode) is **refused**: v1 serves base mode only.

The named key must be a key-agreement key: published under `keyAgreement`,
created for that purpose, and of a type matching `alg`. The VTA refuses a
signing key, so one key is never used across protocols.

### Not served in v1

The existing hybrid `ECDH-ES/1PU+MLKEM1024+A256KW` is **not** served by the
remote operation. A service that holds those keys decrypts with local keys.
Adding the arm later is a MINOR change: the request already carries `alg`, and
the hybrid needs two key references (the classical kid and the ML-KEM kid),
which an optional field can carry.

This has a cost that should be stated plainly. A service in VTA mode and
without that arm cannot receive the current hybrid from peers that speak only
that hybrid. With a "refuse downgrade" setting on it refuses them, and with it
off it receives them classically only if the peer also offers a classical
envelope. The mitigation is the service's own setting: use local keys when it
must receive the hybrid.

The reason for leaving it out is scope. The hybrid arm is an extraction of
existing unwrap code, so it is cheap to add; the design keeps it out of the
first cut so the VTA holds one new post-quantum key type rather than two.
Whether to add it before release is open (see the end).

## Decision 3: the output boundary is the CEK

The operation returns the CEK, not the raw ECDH shared secret.

For ECDH the shared secret would be an equally workable boundary. For HPKE it
is not: the `hpke` crate's receiver API returns an opaque context
(`setup_receiver`, `single_shot_open` in `hpke` 0.15.2) and never exposes the
decapsulated shared secret, because the key schedule runs inside the library.
A boundary that works for both algorithms is the CEK. It is also the smallest
output for the hybrid, whose KDF binds both the ML-KEM ciphertext and the
content tag.

The CEK then decrypts the message body in the caller. The VTA never sees the
body.

## Decision 4: a new key type, `mlkem1024p384`

`HPKE-10-KE` is MLKEM1024-P384 (KEM id `0x0051`) with SHAKE256 (`0x0011`) and
AES-256-GCM (`0x0002`), per the JOSE HPKE post-quantum draft's table of
registered combinations. The private key is a 32-byte seed (`hpke` 0.15.2
`kem/mlkem_nistp.rs`), from which both halves follow. VTI enables only the
`aes` feature of `hpke` (`vta-sdk/Cargo.toml`); `nistp` (and `shake`) must be
added for MLKEM1024-P384.

The VTA needs a key type for it:

- `keys/_shared` gains `mlkem1024p384`, the way `keys/_shared/0.5` added
  `mlkem768x25519` for TSP (`vta-sdk/src/keys/mod.rs` `KeyType::MlKem768X25519`).
  `keys/create` supports it.
- Its `QuantumPosture` is `PostQuantumKeyAgreement`, with the P-384 half
  classical (see "What stays classical").
- Like `mlkem768x25519`, it is exported, if at all, as the unprefixed seed
  under base64url, because no multicodec names it. VTI itself uses private-use `0x300000` for
  `mlkem768x25519` ("Not in the registry", `vta-sdk/src/keys/mod.rs`); no
  multicodec exists for MLKEM1024-P384.

### Publishing it in a DID document

With no multicodec, a `publicKeyMultibase` form does not exist. The key is
published as a JWK:

```json
{ "kty": "AKP", "alg": "HPKE-10-KE", "pub": "<base64url, 1,665 bytes>" }
```

`kty: AKP`, `alg` and `pub` are the draft's own JWK form for this key. The
alternatives were two keys joined by the KEM (awkward: a verifier cannot tell
they belong together) and a provisional private-use codec (the route
`mlkem768x25519` took, `0x300000`, which has to move when a code is
registered). The JWK avoids both and needs no registry entry.

## Envelopes and negotiation

DIDComm v2.1 defines only ECDH-ES and ECDH-1PU. `HPKE-10-KE` inside DIDComm is
therefore this stack's extension; what is standard is the JOSE and HPKE layer
and the pairing of P-384 with ML-KEM-1024. Another DIDComm implementation will
not read it.

The negotiation follows what `didcomm/v2;env=pq-hybrid` already does
(`vta-sdk/src/did_peer.rs` `PQ_CLIENT_DIDCOMM_ACCEPT`): a sender uses the new
envelope only if the recipient's DID publishes the key **and** an accept
profile, and otherwise falls back. The profile string is proposed, not agreed:

```text
didcomm/v2;env=pq-hpke
```

Mark this string as a proposal until the specification fixes it. The envelope
is versioned by its `alg` value, and the VTA operation stays "unwrap the CEK
for this entry", so a revision of the draft changes the DIDComm library and
not the Trust Task.

**These are working-group drafts and can change.** The JOSE HPKE post-quantum
draft (revision 02 on 2026-12-21) lists "JOSE Implementation Requirements:
Optional" and has no final codepoint registrations. The HPKE encryption draft
it builds on (revision 22) fixes the key-encryption shape this note relies on:
`ek` carries the encapsulated secret, the HPKE plaintext is the CEK, and `aad`
is empty. Treat the wire details as provisional.

In a multi-recipient JWE using these algorithms every recipient MUST use a
quantum-resistant key management algorithm (pq-pqt-02 section 5), so a JWE
never mixes `HPKE-10-KE` with ECDH-ES recipients. A sender with a classical-only
recipient sends a separate envelope.

`HPKE-10-KE` is **anoncrypt**. HPKE's authenticated mode is not defined for
ML-KEM, so there is no sender static key to supply.

## Sender authentication: sign, then anoncrypt

A VTA-held identity sends by **signing the message with ML-DSA (the existing
`keys/sign` family) and then anoncrypting it** to the recipient's public keys.
Packing needs only public keys, so there is **no sender-side VTA key-agreement
call**. A non-exportable identity cannot send ECDH-1PU, which needs the
sender's static private key in the key derivation; ECDH-1PU send stays a
local-keys-only path.

Sign-then-anoncrypt also loses repudiability: the inner signature is
non-repudiable proof of authorship, which authcrypt's shared-key MAC was not.

Consequence: sender identity rests entirely on the inner signature. Authcrypt
used to bind the sender in the outer layer as well. With anoncrypt the receiver
learns who sent the message only by verifying the inner JWS and checking that
the signing key belongs to the claimed sender.

That moves two checks from "nice to have" to prerequisites, because the
anoncrypt design relies on them:

- A relaying mediator must bind the identity that authenticated a session to
  the `from` of what it forwards, and not accept a signature from an unrelated
  signer.
- A DIDComm library verifying the inner signature must accept it only from a
  key the claimed sender's DID lists for authentication, not from any key of
  the sender.

Both are properties of other repositories and both are tracked as open defects
there. Neither was re-verified in this tree (it contains neither the mediator
nor the DIDComm library).

## Boundary and transport

The CEK travels in the VTA's **reply**, not the request. A classical reply plus
a recorded ciphertext defeats the post-quantum layer: an attacker who later
breaks the channel recovers the CEK and so the message. Therefore:

- The **reply envelope must be post-quantum**: TSP with a hybrid key
  (`MLKEM768-X25519`) or hybrid DIDComm (`didcomm/v2;env=pq-hybrid`, ML-KEM-1024,
  `KeyType::MlKem1024`). The operation is **refused over REST/HTTPS**, where TLS
  terminates wherever the operator puts the terminator.
- The VTA checks it before unwrapping: the caller's service DID must publish a
  post-quantum key and the accept profile, and the VTA must be able to seal the
  reply to it. Otherwise it fails closed. A hybrid request with a classical
  reply is exactly the case refused.
- This needs **new plumbing**. `TransportConfidentiality`
  (`vta-service/src/trust_tasks/transport.rs`) has only `EndToEnd` and
  `HopByHop`, no post-quantum level, and `keys/export-secret` (same refusal for
  `HopByHop`, `ExportChannel` in `operations/keys/secret.rs`) accepts any
  end-to-end channel. `unwrap-cek` is stricter because a CEK recovered later is
  the very harm it exists to prevent.
- Sealing each CEK to the caller (`ExportChannel::Sealed`) is a fallback if a
  deployment cannot meet this. It is not part of v1.

Strength: TSP and DIDComm hybrid sessions use ML-KEM-768 (TSP,
`MLKEM768-X25519`) or ML-KEM-1024 (hybrid DIDComm here). The CEK is only as
protected in transit as that KEM.

## Authorization and audit

- A new capability **`key-agree`** gates the operation, together with the usual
  context scope check on the named key.
- It is never `key-export`. `key-export` means a copy of the key can leave; here
  nothing does, only a per-message result. The distinction is VTI-VTA-003's: an
  export is gated apart from use.
- The role table in `vti-common/src/acl/mod.rs` gains the capability, and a
  service that is granted a mint-and-sign set lists `key-agree` explicitly.
- The VTA validates every `epk` (and the 1PU sender key) as on the curve and
  rejects small-order points and an all-zero X25519 result. Every failure
  (invalid curve, unwrap failure, unknown key) returns **one uniform error**, so
  the operation is not a probing oracle.
- Each call writes an audit row: caller, key id, `alg`, channel, outcome.
  **It never records the CEK, the recipient entry's ciphertext, or any key
  material**, in the audit row or in an error. One row per frame is about 64
  rows per MiB; retention and aggregation for this volume are open (see the end).

## Threat model: an oracle, not a copy

| | Keys copied to the service (today) | VTA unwrap (this design) |
|---|---|---|
| Compromised service, past messages | all recorded ciphertext decryptable by whoever copied the key | anyone holding recorded ciphertext can decrypt it while the service is compromised, limited only by rate limits |
| Compromised service, future messages | attacker holds the key indefinitely | attacker can use the VTA as a decryption oracle **while it has access**; revoking `key-agree` ends that |
| Key rotation | copies persist | nothing persists outside the VTA |
| Rate and volume | unobservable | each call is audited and rate-limitable |

The per-client limit is the VTI-TRN-029 operation budget
(`vta-service/src/trust_tasks/operation_budget.rs`, 100 a second per client by
default); whether `unwrap-cek` needs a tighter budget of its own is to be
defined. The VTA cannot bind a request to a fresh envelope, because it never
sees the body: replayed entries are indistinguishable from new ones.

The VTA remains a decryption oracle for anyone who can reach the operation with
the capability. The gain is that access is revocable, observable and not a copy.
It does not defend against an attacker who controls the service for as long as
the service retains `key-agree`.

A deployment can also run the VTA beside the service, for example in a
Nitro-style enclave on the same host. That removes the network hop but not the
oracle, and no such sidecar pattern for this pair is in use today (not
checked beyond this tree). It is a deployment option, not a v1 requirement.

## Latency and availability

The service makes one VTA call per received envelope. Calculation, not
measurement: at 16 KiB chunks a 1 MiB stream is about 64 calls each way. The
Agent Gateway's stream wire limits are `MAX_CHUNK_BYTES` 16 KiB and
`MAX_FRAME_BYTES` 48 KiB (`src/proxy/fabric_stream/wire.rs` in that repo); that
file is not in this tree.

- Use **one persistent session** between the service and the VTA, not a
  session per call. Whether that suffices is to be measured, with and without
  a persistent session, per frame.
- `HPKE-10-KE` adds no extra call over the classical path: one unwrap per
  envelope for either algorithm.
- The request is single-entry. A batched form (several entries per call) is a
  later MINOR change if measurement asks for it.
- CPU cost in the VTA is unmeasured. A round trip and per-request
  authentication may cost more than one decapsulation; measure before designing
  any offload.
- If the VTA is unreachable the service cannot decrypt new messages. It fails
  the message (no silent fallback to a classical path, which would be a
  downgrade) and relies on the client's reply-timeout breaker (`REPLY_TIMEOUT_BREAKER` in
  `vta-sdk/src/client/mod.rs`). The new Trust Task needs a `vta_sdk::retry_safety`
  classification, as CLAUDE.md requires of every Trust Task.

## Sizes and limits

All figures are **calculations** from FIPS 203/204 sizes and the drafts. No
envelope was measured for this note.

| Item | Value | Basis |
|---|---|---|
| `HPKE-10-KE` `enc` (`ek`) | 1,665 bytes, 2,220 base64url characters | `hpke` 0.15.2 `kem/mlkem_nistp.rs` |
| ML-KEM-1024 ciphertext in `ek` today | 1,568 bytes, 2,091 characters | FIPS 203 |
| `encrypted_key` | 72 bytes today (A256KW of a 64-byte CEK) vs 80 bytes (64 + 16-byte GCM tag) | RFC 3394; AES-GCM |
| `epk` in the protected header | present today, absent with HPKE | calculation |
| Per recipient | about +50 bytes against the hybrid, about +140 bytes per additional recipient (all recipients post-quantum) | calculation |
| Public key in a DID document | 1,665 bytes, 2,220 characters as a JWK `pub`; the P-384 half is 97 of those | draft JWK form |
| ML-DSA-87 signature (inside a JWS inside the JWE) | 4,627 bytes, about 6,170 characters | FIPS 204 |

The signature, not the KEM, dominates a frame, and that cost already exists for
anyone signing with ML-DSA-87. The KEM changes an envelope by tens of bytes.

Limits to check before shipping:

- A `did:peer:2` carrying this key is large. The resolver cache's DID-string
  guard defaults to 1,000 bytes (`max_did_size_in_bytes` in
  `affinidi-did-resolver-cache-sdk`, `affinidi-tdk-rs` repo), so such a DID is
  refused unless the consumer raises it. `did:webvh` is unaffected: its DID
  string is short.
- `vta-sdk` already treats a `did:peer` with ML-KEM keys and the hybrid service
  as about 5,100 characters (`vta-sdk/src/identifier.rs`); the new key makes
  that larger. The length with a 2,220-character key was not measured.

## What stays classical

The design uses the CNSA 2.0 parameter sets for the KEM (ML-KEM-1024) and the
signature (ML-DSA-87). It does not claim to be compliant: compliance depends on
the whole deployment, not on this operation.

- **The P-384 half** of the hybrid is classical. The hybrid is secure if either
  half holds; it is not quantum-resistant through the P-384 half.
- **SHA-256 in the DIDComm key derivation** for the ECDH arms.
- **SHAKE256**, fixed by the draft's registered combination, is not in
  CNSA 2.0's general hash list. That is a point to raise with the draft's
  authors, not something this design can change.
- **Classical-only peers** keep using ECDH-ES and ECDH-1PU; a VTA-held identity
  receives those but cannot send 1PU.
- The mediator session token is outside this operation.

## Migration

Existing identities carry an X25519 key and an ML-KEM-1024 key.

1. Add the `mlkem1024p384` key and the accept profile to the DID document
   **beside** the existing keys (a `did:webvh` log update).
2. Keep the old keys through a **grace period**; peers that cannot do
   `HPKE-10-KE` keep using the old envelope, because senders choose the new one
   only when they see both key and profile.
3. Retire the old keys after the grace period if desired. Nothing here
   requires retiring the current hybrid; it is an additional option, not a
   replacement.

`did:peer` identities hold their keys in the DID string, so adding a key means
a new DID, i.e. re-pairing. That is out of scope for the first cut.

A relay or mediator is also a recipient: it opens the outer forward envelope
addressed to it. If a sender wraps the forward in `HPKE-10-KE`, the mediator
needs the same key and support. The inner envelope can move first and the
outer layer follow; the outer envelope reveals only sender, recipient,
algorithm and routing metadata.

## Effect on the Trust Task and key specifications

- One new Trust Task with an `alg` parameter (working name `unwrap-cek`),
  specified before it is implemented.
- `keys/_shared` gains `mlkem1024p384` and its DID-document convention.
- A new capability `key-agree` in the role table.
- The DIDComm library gains an `unwrap_cek` function extracted from the existing
  decryption code with no wire change first; the `HPKE-10-KE` arm follows.
  Building the function twice is to be avoided.
- The VTA gains `mlkem1024p384` key creation and the unwrap handler; the SDK
  gains a backend that sends the request in place of reading a local key.

## Open questions

1. **The old-hybrid arm in v1.** Serving `ECDH-ES/1PU+MLKEM1024+A256KW`
   remotely is cheap (see Decision 2) and removes the downgrade described
   there. The case for it is receive parity; the case against is a second PQ
   key type held in the VTA. Decide before release.
2. **A post-quantum reply for the CEK.** Stricter than export's. Confirm it as a
   rule (it needs a new confidentiality level), or accept sealing each CEK.
3. **The profile string** and the capability name are proposals.
4. **The `info` context** for `HPKE-10-KE` inside DIDComm: the draft binds the
   JWE `enc` header value and allows an empty `recipient_extra_info`; whether
   DIDComm binds anything there is not decided (v1: empty).
5. **Key representation.** The JWK form needs the specification repository's
   agreement; the multicodec route stays closed until a code is registered.
6. **Verify the draft vectors.** Whether `hpke` 0.15.2 (the lockfile's
   version) matches the draft's test vectors was not checked.
8. **P-256 key agreement** and **audit retention** for per-frame rows (above).
7. **Measure.** Per-frame latency with and without a persistent session; VTA
   CPU per unwrap; a real `HPKE-10-KE` envelope's size.
