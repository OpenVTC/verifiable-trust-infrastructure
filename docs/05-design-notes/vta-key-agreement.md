# VTA key agreement: unwrapping a DIDComm content-encryption key remotely

**Status:** one choice made, the design still a proposal. The first delivery
for the Agent Gateway uses custody, as today (see [First delivery](#first-delivery)).
The VTA mode this note designs is a proposal, **not accepted**, and nothing in
it is implemented. The "proposed decisions" below are what the note argues for;
none of them may be built until the specification requirements listed under
[Specification first](#specification-first) exist in the VTI specification and
the task specification exists in dtgwg-trust-tasks-tf. Read against
`origin/main` at `55315495e` (2026-12-22); every "today" claim carries that
date.

A service whose DIDComm identity the VTA manages (the Agent Gateway is the
first) has to decrypt what peers send it. Today it can only do that by holding
the private key-agreement keys itself. This note designs a Trust Task that lets
the VTA do the private-key half of the decryption, so the key never leaves it.

It reaches the VTA by a different route from a signature: signing is
already a VTA operation, receiving is not. The sections below say what the
operation takes and returns, which envelopes it serves, what it refuses, and
what it costs.

The operation is a **decryption oracle**: whoever can call it can read what is
encrypted to the key it names. Most of this note is about bounding that oracle
to the caller it was meant for (see [Authorization and audit](#authorization-and-audit)
and [Threat model](#threat-model-an-oracle-not-a-copy)).

## What exists today

| Fact | Where |
|---|---|
| The VTA signs on a caller's behalf (`keys/sign` and siblings) under the `Sign` capability. Key-agreement keys never sign. | `vti-common/src/acl/mod.rs` `Capability::Sign`; `vta-sdk/src/keys/mod.rs` `KeyType::MlKem1024` ("Never signs") |
| No task returns the result of ECDH, decapsulation or HPKE open on a ciphertext the caller supplies. The tasks that touch key-agreement keys **release** them. (`receive_sealed_issued_credential` opens a bundle inside the VTA, `vta-service/src/operations/credential_exchange.rs`; its output stays there.) | `keys/export-secret` (`vta-service/src/operations/keys/secret.rs` `export_key_secret`); `vta/contexts/secrets/1.0` (`vta-sdk/src/trust_tasks.rs` `TASK_CONTEXTS_SECRETS_1_0`) |
| A service operating a context's DID fetches its private keys once and caches them, because it "cannot delegate that per-frame". That is the position this note revisits for receive. | `vta-sdk/src/trust_tasks.rs` doc on `TASK_CONTEXTS_SECRETS_1_0` |
| The specification permits that: an `operational` or `messaging` key MAY be held by the node's service process (VTI-KEY-114), and a provisioning bundle MAY carry them (VTI-VTA-033). Every party a key owner delivers those keys to is recorded as a holder of record for the life of the identity (VTI-KEY-227). | VTI spec, *Identity and keys*, *The VTA* |
| Release is gated on a capability distinct from using the key (`KeyExport`, derived by `Role::Admin` only), as VTI-VTA-003 requires. | `vti-common/src/acl/mod.rs` `Capability::KeyExport` |
| `keys/export-secret` refuses REST/HTTPS (`ExportChannel::HopByHop`) and accepts DIDComm or TSP end to end, sealed delivery, or local. | `vta-service/src/operations/keys/secret.rs` `ExportChannel`, `export_key_secret` |
| A key record marked `exportable: false`, or of origin `KeyOrigin::Internal`, is refused by `export_key_secret`, which the code names as the one place every export path (`keys/export-secret`, `vta/contexts/secrets`, the offline exports) arrives. | `vta-service/src/operations/keys/secret.rs`; `vta-sdk/src/keys/mod.rs` `KeyRecord::exportable`, `KeyOrigin::Internal` |
| Key types in VTI: `ed25519`, `x25519`, `p256`, `mldsa44`, `mldsa65`, `mldsa87`, `mlkem1024`, `mlkem768x25519`. No `mlkem1024p384` yet. Upstream, `keys/_shared/0.6` (dtgwg-trust-tasks-tf #1653) has added `mlkem1024p384` and its JWK verification method (its CONVENTIONS §11); VTI does not pin it. | `vta-sdk/src/keys/mod.rs` `KeyType`; dtgwg-trust-tasks-tf `specs/keys/_shared/0.6` |
| `QuantumPosture` keeps signature and confidentiality as separate axes. | `vta-sdk/src/keys/mod.rs` `QuantumPosture` |
| The DIDComm profile for the current hybrid envelope is `didcomm/v2;env=pq-hybrid`. | `vta-sdk/src/did_peer.rs` `PQ_CLIENT_DIDCOMM_ACCEPT` |
| Every DIDComm reply the workspace sends is authcrypt, never authcrypt(sign()): the browser wallet (vti-didcomm-js) refused a JWS inside the JWE. | #3452, `vti_common::didcomm_pack::pack_authcrypt` |

The DIDComm pack/unpack code, the JWE decryption (`decrypt_inner`, `pq_unwrap`)
and the `SecretsResolver` seam live in the `affinidi-tdk-rs` repository, not in
this one. This note describes them as they stood at that repo's `origin/main`
on 2026-12-21; check them there before building on a line reference.

## Proposed decision 1: keys are non-exportable

The VTA does the private-key work for each message. The key is minted in the
VTA and is never released to the service that uses it. VTI-VTA-002 states the
general rule (a VTA MUST perform key operations for an authorized caller rather
than export the key), and two specific permissions sit beside it for these
keys: VTI-KEY-114 lets an `operational` or `messaging` key be held by the
node's service process, and VTI-VTA-033 lets a provisioning bundle carry them.
Custody of a `messaging` key by the service is therefore permitted, and VTA
mode is the stricter of the two; choosing it is a deployment's choice, not a
conformance requirement.

This is the one decision the rest follows from. The alternative, custody, is
what exists today: the VTA mints the key and releases it with
`vta/contexts/secrets/1.0`, and the service decrypts locally. Custody needs no
new task. It is also the model whose weakness motivates this work: a key held
by the service is as exposed as the service, and it stays with whoever copied
it after their authority is withdrawn (the reason `KeyExport` is a separate
capability from `Sign`).

### "Never released" has to be made true

A derived key is not non-exportable by being used remotely. Today:

- it can be released by `keys/export-secret` (under `KeyExport`) and by
  `vta/contexts/secrets/1.0`, which hands a context's operating secrets to its
  admin; and
- it is a pure function of the seed and its path, so anyone with the mnemonic
  rebuilds it.

So a key served by `unwrap-cek` **MUST** be refused by both export doors. Two
ways to get there:

1. **A derived key marked non-exportable, one way.** `export_key_secret`
   already refuses a record marked `exportable: false` on every export path.
   But that mark is **reversible** today: `keys/set-exportability` lets a
   super-admin, or an admin after a fresh step-up, make the key exportable
   again (`set_key_exportability`, `vta-service/src/operations/keys/secret.rs`;
   `KeyExportRefusal::NotExportable` is documented as "a decision that can be
   reversed"). The one-way refusal, `KeyBoundRefusal::NotPermittedForThisKey`,
   covers only `attestation` and `update` keys (`never_exportable` in the role
   key's export policy). A key `unwrap-cek` serves therefore **MUST** carry a
   one-way marking: a `messaging` key minted for VTA mode gets the same
   never-exportable policy as an `attestation` key, so `keys/set-exportability`
   refuses to lift it and a deployment that wants custody rotates to a new key
   instead. The key stays derived, so it is in the VTA's backup and
   recoverable from the seed: the operator can still obtain it, which is the
   level-2 posture. `build_did_secrets_bundle` already omits never-exportable
   role keys rather than failing the bundle, so with that policy a context
   holding such a key would keep its secrets bundle working.
2. **Mint it as `KeyOrigin::Internal`** (CSPRNG, never derived, never
   exported, not in a backup). Then "the operator cannot obtain this key" is
   true, and losing the keyspace loses the key. `KeyOrigin::Internal` is
   refused only as a `did:webvh` **update** key, for signing log entries
   (`vta-service/src/operations/did_webvh/mod.rs`; `docs/02-vta/internal-keys.md`);
   an internal key is allowed as a `verificationMethod`, so a messaging key
   needs no exception there. What blocks it is elsewhere:
   `vta_keys::internal::generate` mints only signing keys and refuses
   `x25519` ("internal keys are signing keys; X25519 is key-agreement only"),
   and its only use is signing, through the signing oracle. Option 2 means
   extending internal keys to key agreement (`x25519`, `mlkem1024p384`), and
   accepting that a lost keyspace makes the identity unable to read anything
   encrypted to that key until its document publishes a new one.

Proposed: option 1 for v1 (one-way, recoverable from the seed, stated as
such), and option 2 an open question.

### Reconciling with the key-owner rules

- **Key owner (VTI-KEY-226).** VTA mode only applies to an identity whose key
  owner is the VTA. Only the key owner publishes a change to the identity's
  keys, so only it can add the `mlkem1024p384` method (Proposed decision 4).
  An identity whose key owner is the service itself is out of scope.
- **Holder of record (VTI-KEY-227).** Delivering an identity's `messaging`
  private key to a party makes it a holder of record for the life of the
  identity. Switching an existing identity from local keys to VTA mode **does
  not** make the old key non-exportable in any useful sense: the service
  already has a copy. Moving to VTA mode therefore means **rotating to a new
  `messaging` key** minted non-exportable (VTI-KEY-122), never re-marking the
  delivered one.

What changes if a deployment prefers custody: nothing here applies to it. It
keeps using `vta/contexts/secrets/1.0`, and the new key type in Proposed
decision 4 still helps it, because the key type is independent of how the key
is held.

A service can offer both as a setting: VTA for key agreement (the key never
leaves the VTA, more traffic) or local keys (as today, best performance). The
setting is per identity, and changing it towards VTA mode is a key rotation.

## Proposed decision 2: one operation, dispatching on `alg`

The working name is `unwrap-cek`. The Trust Task name and version belong to the
specification step, not to this note.

The operation is "unwrap the content-encryption key for this recipient entry".
It takes the pieces of a received JWE and returns the CEK. What the VTA does
with the private key depends on `alg`:

| | ECDH-ES / ECDH-1PU (classical) | `HPKE-10-KE` |
|---|---|---|
| Key reference | one key-agreement kid (`x25519`; `p256` see below) | one key (`mlkem1024p384`) |
| Other inputs | `alg`, `enc`; the protected header as received (`epk`, `apu`, `apv`, `skid`); the recipient entry (`encrypted_key`); for 1PU the content tag (the sender's static key comes from `skid`, below) | `alg`, `enc`; the recipient entry (`ek` = HPKE `enc`, `encrypted_key` = HPKE ciphertext) |
| Private-key work | ECDH with the recipient key (1PU: also with the sender's static key), the Concat KDF, AES key-unwrap | HPKE `Open`: MLKEM1024-P384 decapsulation, SHAKE256 key schedule, AES-256-GCM, with `info` = `"JOSE-HPKE rcpt" ‖ 0xFF ‖ ASCII(content_encryption_alg) ‖ 0xFF ‖ recipient_extra_info` (empty in v1) and empty `aad` |
| Returns | the CEK (1PU: and the sender DID the VTA resolved) | the CEK |

The request carries `alg`, and the VTA dispatches to one function. A new
algorithm is a new case, not a new task.

### ECDH-1PU: who vouches for the sender

For ECDH-1PU, a CEK that unwraps proves the sender held the static private key
**whose public half went into the KDF**. If the caller supplies that public
key, the VTA has proved nothing about who sent the message: the caller could
supply any key. The binding to a sender DID must be made by someone, and
explicitly:

- **Proposed:** the VTA resolves `skid` itself, checks that the key is listed
  under the sender DID's `keyAgreement`, uses that key in the KDF, and returns
  the sender DID beside the CEK. A caller-supplied sender key is refused.
- The alternative is that the service resolves `skid` and binds it before
  trusting the result. That keeps a resolver out of the VTA's hot path but
  leaves the property to every caller; if chosen, the task specification must
  say so as a MUST on the caller.

### Served in v1

- ECDH-ES and ECDH-1PU **receive**, with `x25519` key-agreement keys.
  `p256` is a signing type in VTI (`QuantumPosture::ClassicalSigning`), so P-256
  ECDH is served only if a key created for key agreement exists; whether to add
  one is open.
- `HPKE-10-KE`, with an `mlkem1024p384` key (`keys/_shared/0.6` CONVENTIONS §11).
- `psk_id` (HPKE PSK mode) is **refused**: v1 serves base mode only.

The named key must be a key-agreement key: published under `keyAgreement`,
created for that purpose, and of a type matching `alg`. The VTA refuses a
signing key, so one key is never used across protocols (VTI-KEY-021). For an
identity at level 2 or 3 that means a key bound to the `messaging` role and to
no other (the key-roles table under VTI-KEY-070 onward).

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

**TSP receive is out of scope, and not for lack of time.** TSP seals the whole
message payload with HPKE to the recipient's key; there is no content-encryption
key layer between the KEM and the body. A remote "unwrap" for TSP would have to
return the plaintext, so the VTA would see every message body, which is the
opposite of Proposed decision 3. The CEK boundary cannot serve TSP. A service
in VTA mode that wants TSP receive either holds its TSP key locally or has the
VTA terminate TSP for it, which is a different design (and a different trust
position) from this note. The workspace's TSP > DIDComm preference does not
change: this note only covers the DIDComm leg.

## Proposed decision 3: the output boundary is the CEK

The operation returns the CEK, not the raw ECDH shared secret.

For ECDH the shared secret would be an equally workable boundary. For HPKE it
is not: the `hpke` crate's receiver API returns an opaque context
(`setup_receiver`, `single_shot_open` in `hpke` 0.15.2) and never exposes the
decapsulated shared secret, because the key schedule runs inside the library.
A boundary that works for both algorithms is the CEK. It is also the smallest
output for the hybrid, whose KDF binds both the ML-KEM ciphertext and the
content tag. Returning a raw static-ECDH result would also hand the caller a
value reusable across every message between the same two static keys (for
1PU's `Zs`), which the CEK is not.

The CEK then decrypts the message body in the caller. The VTA never sees the
body.

## Proposed decision 4: a new key type, `mlkem1024p384`

`HPKE-10-KE` is MLKEM1024-P384 (KEM id `0x0051`) with SHAKE256 (`0x0011`) and
AES-256-GCM (`0x0002`), per the JOSE HPKE post-quantum draft's table of
registered combinations. The private key is a 32-byte seed (`hpke` 0.15.2
`kem/mlkem_nistp.rs`), from which both halves follow. VTI enables only the
`aes` feature of `hpke` (`vta-sdk/Cargo.toml`); `nistp` (and `shake`) must be
added for MLKEM1024-P384.

The key type now exists upstream: dtgwg-trust-tasks-tf #1653 added
`mlkem1024p384` to `keys/_shared/0.6`, with its verification method and custody
in that version's CONVENTIONS §11. This note follows it rather than proposing
its own:

- VTI pins `keys/_shared/0.6` (and the `keys/create` version that accepts it)
  in `vti-specs-core`; `vta-sdk`'s `KeyType` gains the variant.
- Its `QuantumPosture` is `PostQuantumKeyAgreement`, with the P-384 half
  classical (see "What stays classical").
- Custody, per §11.4: the seed is minted from the party's own key material on
  a path or in a record of its own, **never** computed from a secret whose
  public half is published as a classical key (an X25519 or P-256 secret), and
  it decapsulates and does nothing else (it never opens a sealed transfer).
- §11.4 defines a release form (the bare 32-byte seed, unpadded base64url,
  `keyType` beside it). In VTA mode that form is never used: the key is
  non-exportable (Proposed decision 1). It matters only to a deployment in
  custody mode.

### Publishing it in a DID document

With no multicodec, a `publicKeyMultibase` form does not exist. The key is
published as a `JsonWebKey` verification method under `keyAgreement` only
(§11.1):

```json
{ "kty": "AKP", "alg": "HPKE-10-KE", "pub": "<base64url, 1,665 bytes>" }
```

`kty: AKP`, `alg` and `pub` are the draft's own JWK form for this key, and §11.1
makes them the convention: `pub` is the 1,568-byte ML-KEM-1024 encapsulation key
followed by the 97-byte uncompressed P-384 point, no `priv`, and `use` /
`key_ops` only for encryption if present. §11.2 adds the sender's checks (under
`keyAgreement` only, controller matches, exact length, FIPS 203 key check, point
on P-384), and that a failed check is an error, never a fallback to a classical
key. The alternatives this note originally weighed (two keys joined by the KEM;
a provisional private-use codec, the route `mlkem768x25519` took with
`0x300000`) are closed by §11: no multicodec is proposed.

## Envelopes and negotiation

DIDComm v2.1 defines only ECDH-ES and ECDH-1PU. `HPKE-10-KE` inside DIDComm is
therefore **non-standard**: this stack's extension, pending agreement with the
DIDComm specification's maintainers and the other implementations. What is
standard is the JOSE and HPKE layer and the pairing of P-384 with ML-KEM-1024.
Another DIDComm implementation will not read it.

The negotiation follows what `didcomm/v2;env=pq-hybrid` already does
(`vta-sdk/src/did_peer.rs` `PQ_CLIENT_DIDCOMM_ACCEPT`): a sender uses the new
envelope only if the recipient's DID publishes the key **and** an accept
profile, and otherwise falls back. The profile string is proposed, not agreed,
and is equally **non-standard** until a specification fixes it:

```text
didcomm/v2;env=pq-hpke
```

The envelope is versioned by its `alg` value, and the VTA operation stays
"unwrap the CEK for this entry", so a revision of the draft changes the DIDComm
library and not the Trust Task.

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

## Sender authentication: authcrypt, through a sender-side wrap

The specification and the workspace both point one way:

- **VTI-KEY-152:** where material sent to a single recipient need not be relied
  on by any other party, a node SHOULD authenticate it by authenticated
  encryption under its `messaging` key rather than by a signature, so the
  recipient holds no transferable proof.
- **DIDComm v2.1:** authcrypt(plaintext) is the default that SHOULD be used;
  authcrypt(sign(plaintext)) SHOULD NOT be emitted; anoncrypt(sign(plaintext))
  is for where non-repudiation to third parties is actually needed.
- **#3452:** replies are authcrypt-only because the browser wallet
  (vti-didcomm-js) refuses a JWS inside a JWE.

So the proposal is **authcrypt (ECDH-1PU) for every arm that has it**, and
sign-then-anoncrypt only where no authenticated mode exists.

### A non-exportable identity can send ECDH-1PU

ECDH-1PU needs the sender's static private key in the key derivation, but
that does not confine it to local keys: a non-exportable identity can send it
through a **sender-side wrap task** (working name `wrap-cek-1pu`). The
service:

1. generates the CEK and the ephemeral key pair, and encrypts the body
   locally, obtaining the content tag (1PU key-wrap mode binds the tag into the
   KDF);
2. sends the VTA the sender kid, the **recipient kid** (a DID URL), the
   protected header (`epk`, `apu`, `apv`, `enc`, `skid`), the ephemeral
   private key or `Ze`, the tag and the CEK;
3. receives `encrypted_key` for that recipient: the VTA computes
   `Zs = ECDH(sender static, recipient)`, the Concat KDF over `Ze ‖ Zs` and the
   tag, and the AES key-wrap of the CEK.

The VTA never returns `Zs` (a static-ECDH result reusable across messages), only
the wrapped CEK.

**The recipient key must be validated, and preferably resolved by the VTA.**
The caller knows the CEK and `Ze`, so from the returned `encrypted_key` it can
test guesses about `Zs`. If the recipient point is a caller-supplied raw key,
an invalid or small-subgroup point turns the task into an invalid-curve oracle
on the sender's static private key: for P-256 (if a key-agreement P-256 key is
ever added) that recovers the key; for X25519 a low-order point forces a
predictable `Zs`. So:

- the VTA **resolves the recipient kid** from the recipient DID's
  `keyAgreement` itself and uses that key, refusing a raw recipient key
  (proposed); and in every case
- it applies the same point checks as unwrap: on the curve, not small-order,
  and an all-zero X25519 result refused, each refusal logged with
  `security_alert = true`;
- a recipient that is **another identity this same VTA operates** is flagged
  and, in v1, refused: the VTA would be vouching to itself, and a caller
  scoped to one identity could use the wrap to speak, authenticated, to an
  identity it cannot operate on the same appliance. A deployment that needs
  identities on one VTA to talk to each other can lift that later with a
  reasoned exception.

### The trade-off is an authentication oracle

The task makes the VTA vouch, as the sender identity, for content it never
sees. That is the spirit of **VTI-VTA-004** ("A VTA MUST NOT sign material
whose structure it cannot parse and constrain"), applied to authentication
instead of signature. The argument that it is still acceptable, and the
constraints that make it so:

- **What leaks is weaker than a signature.** Authcrypt is repudiable: the
  recipient can compute the same wrap itself, so the output is no transferable
  proof and no third party can rely on it. VTI-VTA-004's harm (a signature
  anyone can verify and rely on) does not arise. The harm that remains is to
  the one recipient, who will believe the message came from the identity.
- **The sender identity is scoped exactly as unwrap is** (item 1 of
  [Authorization and audit](#authorization-and-audit)): the key is reached
  through `key_custody::require_referenced_key_in_scope` (which only checks
  that it is in the context's subtree), **and** a separate, new check that it
  belongs to an identity this ACL entry is authorised to operate; the VTA's
  own identity keys and VTA-fixed-id keys are refused outright.
- **A capability of its own**, distinct from receive (`key-agree` reads; the
  wrap task authenticates), so a service that only receives cannot speak as
  the identity (the VTI-VTA-007 distinction between constrained and general
  grants).
- **Audited per call** like unwrap: caller, sender kid, recipient kid, `enc`,
  a SHA-256 of the protected header and of the tag (never the CEK), outcome,
  and the audit row is a precondition of the result leaving.

Whether this is acceptable is a specification decision (see
[Specification first](#specification-first)); the note's position is that it
is, with these constraints, and that it is preferable to sign-then-anoncrypt
for every classical and hybrid recipient.

### `HPKE-10-KE`: sign-then-anoncrypt, recorded as a divergence

For the `HPKE-10-KE` arm there is no authenticated mode, so sender
authentication can only come from a signature inside the envelope:
anoncrypt(sign(plaintext)).

- The signature is a JWS from **`keys/sign-jws`** (0.3 serves `mldsa87`),
  under the `SignJws` capability, never the generic `keys/sign`: this VTA frames
  `keys/sign` payloads under `OPAQUE_SIGNING_DOMAIN_V1`
  (`vta-signing/src/framing.rs`), so a `keys/sign` signature cannot be a JWS.
  A new, more constrained type (a JWS whose payload must be a DIDComm plaintext
  with `from` equal to the signer's DID) is worth considering, under VTI-VTA-005.
- **ML-DSA JWS inside DIDComm is outside DIDComm v2.1's algorithm list**
  (`EdDSA`, `ES256`, `ES256K`). Another implementation will not verify it;
  `EdDSA` keeps the signature classical.
- It contradicts VTI-KEY-152's SHOULD (the recipient gets transferable proof
  of authorship, which authcrypt's shared-key MAC never gave). That is a
  **divergence**, and it needs a specification decision before it is built:
  either the specification accepts it for post-quantum envelopes with no
  authenticated mode, or the arm waits for one. Until decided it goes in the
  divergence register (Appendix F), not in code.
- **The browser wallet cannot read it today.** #3452 found vti-didcomm-js
  refuses a JWS inside a JWE; whether it reads anoncrypt(sign()) at all has
  to be checked, and until it does the `HPKE-10-KE` arm cannot reach it.

Where sign-then-anoncrypt is used, sender identity rests entirely on the inner
signature. The receiver learns who sent the message only by verifying the inner
JWS and checking that the signing key belongs to the claimed sender. That makes
two checks prerequisites:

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

### Who the caller is

The caller of `unwrap-cek` is **not** the managed identity. It is a separate
**client identity** of the service, with its own key held locally by the
service, and that client DID is both the ACL subject and the transport identity
of the session. This has to be so: the VTA's reply is encrypted to the caller's
key-agreement key, and if the caller were the managed identity, that key would
be one only the VTA holds, and the reply would be unreadable. It also keeps the
two authorities apart: the client identity is what the ACL grants `key-agree`
to; the managed identity is what the grant ranges over. (The same shape as
`key-custody.md`'s rule that a DID's own key is never an ACL subject.)

### The reply must be post-quantum

The CEK travels in the VTA's **reply**, not the request. A classical reply plus
a recorded ciphertext defeats the post-quantum layer: an attacker who later
breaks the channel recovers the CEK and so the message. Therefore:

- The **reply envelope must be post-quantum**: TSP with a hybrid key
  (`MLKEM768-X25519`) or hybrid DIDComm (`didcomm/v2;env=pq-hybrid`, ML-KEM-1024,
  `KeyType::MlKem1024`). The operation is **refused over REST/HTTPS**, where TLS
  terminates wherever the operator puts the terminator.
- The VTA checks it before unwrapping: the caller's client DID must publish a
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

### 1. Which keys a caller may unwrap with

The usual context scope check is **not enough**. A context holds the
key-agreement keys of every identity in it; a check that the named key is "in
a context the caller may act in" lets any `key-agree` holder unwrap for every
such key, which is a decryption oracle for messages not addressed to the
caller. So:

- The named key **MUST belong to an identity this ACL entry is authorised to
  operate**: the decryption analogue of VTI-VTA-005's "its stated issuer is the
  principal" for signing. How an entry names the identities it operates (a
  grant "for an identity", as VTI-ACL-112 does for `sign-attestation`, or a
  resource qualifier on the capability) is for the specification to define.
- The key id is caller-supplied, so it **MUST** be reached through
  `key_custody::require_referenced_key_in_scope` before any derivation (custody
  rule 7, `docs/05-design-notes/key-custody.md`: choosing a key is holding it).
  A raw `get_key_secret_internal` on a caller's key id is the FTL-29904 class.
  Rule 7 is **necessary but not sufficient**: that function checks only that
  the key lies in the context's subtree (`custody::check_key_in_scope`), not
  which identity it belongs to. The identity check above is a separate check,
  new with this task.
- **The VTA's own identity keys, and every key whose id the VTA fixes
  (`{vta_did}#key-0` and the like), are refused outright**, whatever the
  caller's role. Unwrapping with the VTA's own key-agreement key would decrypt
  traffic addressed to the VTA, including other clients' requests.

### 2. Key state, checked on every call

Key states are those of `vta/dids/_shared/0.6` CONVENTIONS §8: a key moves
`active` → `retiring` → `retired` on a planned rotation, or to `revoked` on
compromise, and `retired` and `revoked` are terminal. Only `retiring` has an
in-transit allowance.

- **Retiring:** a `messaging` key still listed during a planned rotation is
  served, for VTI-KEY-122's in-transit allowance ("MAY remain listed for as
  long as messages encrypted to it can still be in transit, and MUST NOT be
  used to encrypt"), until the overlap end the VTA recorded when the rotation
  began, checked on every call. Past that end it is refused.
- **Retired:** a key retired by `vta/dids/keys/retire` or by
  `previousKeys: retire` is refused. A retired `messaging` key is destroyed
  when the change is published (`vta/dids/keys/retire` 1.5, summary, rationale
  and behaviour item 4: it "can never sign or decrypt again"), so there is
  nothing to serve in any case. That task cites VTI-KEY-125, but VTI-KEY-125
  binds only `attestation` keys; destroying a retired `messaging` key is not
  yet a VTI requirement (see [Specification first](#specification-first)).
- **Revoked:** a key revoked by `vta/dids/keys/revoke` (which is for
  compromise only), by `previousKeys: revoke`, or listed with CID `revoked`
  (set only for compromise, CONVENTIONS §9.1) is refused immediately, with no
  overlap (VTI-KEY-123); the VTA stops unwrapping with it in the same step that
  records the revocation.
- **Revoked by `keys/revoke`:** a key record not bound to a key-role identity,
  revoked by the generic `keys/revoke` (status `revoked`), is refused too.
- Every refusal (a retiring key past its overlap end, a retired key, a revoked
  key) is logged with `security_alert = true`.
- The sender-side wrap task uses neither a retired nor a revoked key, and never
  a retiring one either.
- The capability, the identity scope and the key state are checked **on every
  call**, against the live ACL entry and key record. Nothing is cached in the
  persistent session (see [Latency and availability](#latency-and-availability)):
  revoking `key-agree`, revoking the key or narrowing the entry takes effect on
  the next frame.

### 3. The capability

- A new capability gates the operation: **`key-agree`** in VTI's kebab-case
  ACL form, and in camelCase where the upstream task specification registers it
  (as `keys/sign-jws` registers `signJws`), working name **`keyAgree`**. The
  sender-side wrap task has its own (Sender authentication, above).
- It is never `key-export`. `key-export` means a copy of the key can leave; here
  nothing does, only a per-message result. The distinction is VTI-VTA-003's: an
  export is gated apart from use.
- The role table in `vti-common/src/acl/mod.rs` gains the capability, and a
  service that is granted a mint-and-sign set lists `key-agree` explicitly.

### 4. Inputs and errors

- The VTA validates every `epk` (and the 1PU sender key) as on the curve and
  rejects small-order points and an all-zero X25519 result.
- A caller **without the capability** gets `permissionDenied`, decided first
  and before any lookup, as `keys/_shared` CONVENTIONS §6.4 orders it: it says
  nothing about any key.
- Every other failure (invalid curve, unwrap failure, unknown key, key out of
  scope, key not of an identity the entry operates, key revoked or retired)
  returns **one uniform error**, so the operation is not a probing oracle and
  does not say which keys exist; "out of scope" and "absent" answer alike, as
  §6.4 does for names a producer may not reach. The mapping has to sit
  **above** `require_referenced_key_in_scope`, which itself returns a distinct
  `NotFound` for an absent key and a custody violation for an out-of-scope
  one.
- The **specific reason** goes to the audit row and the log, never the reply.

### 5. Audit, failing closed

- Each call writes an audit row: caller, key id, the managed identity, `alg`,
  `enc`, channel, outcome, and the internal reason on refusal. For the
  VTI-VTA-006-style record of what was done, the row carries a **SHA-256 of the
  recipient entry** (header plus `encrypted_key` / `ek`), so a later
  investigation can match a frame without the trail holding it.
- **It never records the CEK, the recipient entry's ciphertext, or any key
  material**, in the audit row or in an error.
- Refusals for scope, key state or a missing capability, and **every
  invalid-curve or small-order input**, are logged with `security_alert = true`
  (invalid points are how invalid-curve attacks probe).
- **The audit fails closed**, as the signing oracle does since #3120: the
  success row is a precondition of the CEK leaving. A store that refuses the
  write refuses the unwrap. No unwrap without its audit row.
- One row per frame is about 64 rows per MiB; retention and aggregation for
  this volume are open (see the end). Aggregation must not weaken the
  fail-closed rule.

## Threat model: an oracle, not a copy

| | Keys copied to the service (today) | VTA unwrap (this design) |
|---|---|---|
| Compromised service, past messages | all recorded ciphertext decryptable by whoever copied the key | anyone holding recorded ciphertext can decrypt it while the service is compromised, limited only by rate limits |
| Compromised service, future messages | attacker holds the key indefinitely | attacker can use the VTA as a decryption oracle **while it has access**; revoking `key-agree` ends that on the next call |
| Another caller with `key-agree` in the same context | n/a (it would need the key) | refused by the new identity check (the key must belong to an identity that entry operates); `require_referenced_key_in_scope` alone would not refuse it, since it checks only the context subtree |
| Any caller naming the VTA's own key-agreement key | n/a | refused outright, so the VTA's own inbound traffic is never decryptable through the task |
| Key revoked for compromise | copies keep decrypting | refused from the revocation (VTI-KEY-123) |
| Key rotation | copies persist | nothing persists outside the VTA; the retiring key is served only until its recorded overlap end (VTI-KEY-122); once retired it is refused and destroyed (`vta/dids/keys/retire` 1.5) |
| Sender-side wrap (1PU) | the service authenticates as the identity with its copy | the service can authenticate as the identity, to one recipient, repudiably, while it holds the wrap capability; audited per call |
| Wrap with a crafted recipient point | n/a | recipient resolved from its DID by the VTA and point-checked, so no invalid-curve oracle on the sender's static key; recipients the same VTA operates refused in v1 |
| Invalid-curve / probing | n/a | points validated; one uniform error; `security_alert` |
| Audit store down | n/a | unwrap refused (fails closed) |
| Rate and volume | unobservable | each call is audited and rate-limitable |

The per-client limit is the VTI-TRN-029 operation budget
(`vta-service/src/trust_tasks/operation_budget.rs`, 100 a second per client by
default); whether `unwrap-cek` needs a tighter budget of its own is to be
defined. The VTA cannot bind a request to a fresh envelope, because it never
sees the body: replayed entries are indistinguishable from new ones.

The VTA remains a decryption oracle for anyone who can reach the operation with
the capability, for the identities their entry operates. The gain is that access
is revocable, observable, scoped and not a copy. It does not defend against an
attacker who controls the service for as long as the service retains
`key-agree`.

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
  a persistent session, per frame. The session saves the handshake and
  transport setup, **not the authorization**: the capability, the identity
  scope and the key's state are checked against live records on every call,
  never cached in the session (Authorization, item 2).
- `HPKE-10-KE` adds no extra call over the classical path: one unwrap per
  envelope for either algorithm.
- The request is single-entry. A batched form (several entries per call) is a
  later MINOR change if measurement asks for it; each entry would still be
  checked and audited on its own.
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
| Public key in a DID document | 1,665 bytes, 2,220 characters as a JWK `pub`; the P-384 half is 97 of those | `keys/_shared/0.6` CONVENTIONS §11.1 |
| ML-DSA-87 signature (inside a JWS inside the JWE; `HPKE-10-KE` arm only) | 4,627 bytes, about 6,170 characters | FIPS 204 |

On the `HPKE-10-KE` arm the signature, not the KEM, dominates a frame, and that
cost already exists for anyone signing with ML-DSA-87. The authcrypt arms carry
no signature. The KEM changes an envelope by tens of bytes.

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
  CNSA 2.0's general hash list (as `keys/_shared/0.6` CONVENTIONS §11 also
  notes). That is a point to raise with the draft's authors, not something this
  design can change.
- **Classical-only peers** keep using ECDH-ES and ECDH-1PU; a VTA-held identity
  receives those, and sends 1PU only through the sender-side wrap task.
- The mediator session token is outside this operation.

## Migration

Existing identities carry an X25519 key and an ML-KEM-1024 key.

1. Add the `mlkem1024p384` key and the accept profile to the DID document
   **beside** the existing keys (a `did:webvh` log update, published by the key
   owner, VTI-KEY-226). The new key is minted non-exportable (Proposed
   decision 1).
2. Keep the old keys through a **grace period**; peers that cannot do
   `HPKE-10-KE` keep using the old envelope, because senders choose the new one
   only when they see both key and profile.
3. Retire the old keys after the grace period if desired, as a planned rotation
   (VTI-KEY-122). Nothing here requires retiring the current hybrid; it is an
   additional option, not a replacement.

Moving an existing identity's classical receive into VTA mode is also a
rotation, not a re-marking: its current `messaging` key was delivered to the
service, which is a holder of record for it (VTI-KEY-227), so VTA mode starts
with a new key the service never held.

Key state during and after migration:

- During the overlap the retiring key is served by `unwrap-cek` for messages
  still in transit (VTI-KEY-122), until the recorded overlap end, and never by
  the sender-side wrap task. Once retired it is refused, and destroyed
  (`vta/dids/keys/retire` 1.5).
- A key revoked for compromise is refused at once, with no overlap
  (VTI-KEY-123), even mid-migration. Messages encrypted to it and not yet
  received are lost; that is the point of revocation.
- Every refusal is audited with `security_alert = true`.

`did:peer` identities hold their keys in the DID string, so adding a key means
a new DID, i.e. re-pairing. That is out of scope for the first cut.

A relay or mediator is also a recipient: it opens the outer forward envelope
addressed to it. If a sender wraps the forward in `HPKE-10-KE`, the mediator
needs the same key and support. The inner envelope can move first and the
outer layer follow; the outer envelope reveals only sender, recipient,
algorithm and routing metadata.

## Specification first

The workspace implements the VTI specification, and Trust Task wire types come
from dtgwg-trust-tasks-tf. Everything below lands there before any code here.

**VTI specification (new requirements).** The VTA requirements for a signing
oracle (VTI-VTA-004 to VTI-VTA-007) have no decryption counterpart. This design
needs one, at least:

- a VTA performing key agreement for a caller MUST check that the named key
  belongs to an identity the requesting entry is authorised to operate (the
  VTI-VTA-005 analogue; beyond the context-subtree check custody rule 7
  gives), and MUST refuse its own identity's keys;
- a key served by key agreement MUST NOT be exportable, and the marking MUST
  be one-way;
- it MUST record what it unwrapped, for which caller, under which authority,
  without recording ciphertext or key material (the VTI-VTA-006 analogue), and
  MUST NOT return a result whose record was not written;
- a capability to request key agreement MUST be distinct from a capability to
  export the key (VTI-VTA-003) and from one to authenticate as the identity
  (the VTI-VTA-007 distinction);
- refusal at unwrap of every retired or revoked key, and of a retiring key
  past its recorded overlap end (tying VTI-KEY-122 and VTI-KEY-123 to the
  operation);
- destruction of a retired `messaging` key: `vta/dids/keys/retire` 1.5 requires
  it but cites VTI-KEY-125, which binds only `attestation` keys, so the VTI
  requirement is still to be added;
- a decision on the sender-side 1PU wrap task, as an authentication oracle
  (VTI-VTA-004's spirit), and on sign-then-anoncrypt for `HPKE-10-KE` against
  VTI-KEY-152 (a divergence until decided, recorded in Appendix F).

**dtgwg-trust-tasks-tf.**

- `unwrap-cek` as a `keys/*` task specification (with `alg` dispatch, the
  uniform refusal, and the reply-confidentiality requirement), and the
  sender-side wrap task beside it.
- `keys/_shared/0.6` already carries `mlkem1024p384` and its JWK method (#1653,
  CONVENTIONS §11); VTI pins it.
- The capabilities registered upstream in camelCase (`keyAgree`, and one for
  the wrap task), as `signJws` is.

**Then this workspace.**

- `vti-specs-core` pins the new versions; the generated types are used, never
  hand-written.
- The role table gains the capabilities.
- The DIDComm library gains an `unwrap_cek` function extracted from the existing
  decryption code with no wire change first; the `HPKE-10-KE` arm follows.
  Building the function twice is to be avoided.
- The VTA gains `mlkem1024p384` key creation (non-exportable), the unwrap and
  wrap handlers through `key_custody`, and the fail-closed audit; the SDK gains
  a backend that sends the request in place of reading a local key.

## First delivery

**Decided:** the first delivery for the Agent Gateway uses custody, the
alternative [Proposed decision 1](#proposed-decision-1-keys-are-non-exportable)
describes and the specification permits: the VTA creates the service's
`messaging` keys and delivers them, and the service decrypts locally
([key roles](key-roles.md)).

The VTA mode stays a proposal, for deployments that want the key never to
leave the VTA; it is separate, later work, and the proposed decisions above are
unchanged. Moving an identity into it later is a rotation to a fresh key, as
[Migration](#migration) says.

## Open questions

1. **The old-hybrid arm in v1.** Serving `ECDH-ES/1PU+MLKEM1024+A256KW`
   remotely is cheap (see Proposed decision 2) and removes the downgrade
   described there. The case for it is receive parity; the case against is a
   second PQ key type held in the VTA. Decide before release.
2. **A post-quantum reply for the CEK.** Stricter than export's. Confirm it as a
   rule (it needs a new confidentiality level), or accept sealing each CEK.
3. **The profile string** and the capability names are proposals.
4. **The `info` context** for `HPKE-10-KE` inside DIDComm: the draft binds the
   JWE `enc` header value and allows an empty `recipient_extra_info`; whether
   DIDComm binds anything there is not decided (v1: empty).
5. **Non-exportable how:** a derived key with a one-way never-exportable
   marking (recoverable from the seed and backup), or `KeyOrigin::Internal`
   (unrecoverable; needs internal keys extended to key-agreement types).
   Proposed decision 1 picks the first for v1.
6. **Verify the draft vectors.** Whether `hpke` 0.15.2 (the lockfile's
   version) matches the draft's test vectors was not checked.
7. **Measure.** Per-frame latency with and without a persistent session; VTA
   CPU per unwrap; a real `HPKE-10-KE` envelope's size.
8. **P-256 key agreement** and **audit retention** for per-frame rows (above).
9. **How an ACL entry names the identities it operates**: a per-identity grant
   (VTI-ACL-112's shape) or a resource qualifier on `key-agree`.
10. **1PU sender binding:** the VTA resolves `skid` (proposed), or the caller
    binds it as a MUST.
11. **The sender-side wrap task:** accept it as a constrained authentication
    oracle, or keep ECDH-1PU send local-keys-only.
12. **`HPKE-10-KE` sender authentication:** sign-then-anoncrypt as a recorded
    divergence from VTI-KEY-152, or wait for an authenticated post-quantum mode.
