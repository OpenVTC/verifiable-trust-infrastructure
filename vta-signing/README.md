# vta-signing

The VTA's signing core: the one place that turns a key and a request into
signed bytes, shared by the VTA (`vta-service`, `vta-keys`) and by any service
that signs with keys of its own.

It holds everything that is the same wherever a key signs:

- **Keys** — `SigningSecret` holds an Ed25519 seed, a P-256 scalar or an
  ML-DSA-44 / -65 / -87 seed (FIPS 204 `ξ`), zeroizes it on drop and signs (ML-DSA:
  pure, empty context, deterministic, as RFC 9964 specifies for JOSE);
  `PublicKey` verifies and converts to and from a `did:key` / `Multikey`
  multibase; the `Signer` trait is what a hardware or remote key implements.
- **Framing** — what a signature over bytes the signer did not build means
  (`SigningDomain`, the opaque-signing domain tag).
- **JWS** (`keys/sign-jws/0.1`) — the header rules (`alg` is the custodian's;
  `crit`/`b64`/`jwk`/`jku`/`x5u` are never signed), the RFC 8785 signing input,
  the compact serialisation, and verification.
- **Data Integrity** (`keys/sign-document`) — the proof configuration, hash
  data, proof and verification of `eddsa-jcs-2022` (Ed25519, SHA-256) and
  `mldsa87-jcs-2024` (ML-DSA-87, SHA-512, `keys/sign-document/0.3`), and of
  the W3C Quantum-Resistant `mldsa44-jcs-2024` (ML-DSA-44, SHA-256) and
  `mldsa65-jcs-2024` (ML-DSA-65, SHA-384) (`keys/sign-document/0.4`, and
  `0.5`, which admits a signer DID of up to 4,096 characters so an ML-DSA-65
  or -87 `did:key` may sign), the suite chosen by the key and its
  `proofValue` base by the suite (base58btc `z`, or base64url `u` for the two
  W3C suites), a proof in another base refused. **Proof sets**
  (VTI-KEY-103): `prepare_proof_set` / `finish_proof_set` / `sign_proof_set`
  make one independent `assertionMethod` proof per key over the unsigned
  document, all with one `created`, written as a `proof` array — how a node
  signs an attestation artefact with every `attestation` key.
  `prepare_proof_set_for` makes the same set for another purpose: the VTA's
  `authentication` set over a Trust Task reply once its DID lists an ML-DSA
  authentication key. A document that already carries a proof is refused, as
  for a single proof.
- **SSHSIG** (`keys/sign-sshsig/0.1`) — the statement an SSH signature covers.
- **HTTP message signatures** (`keys/sign-http-message/0.1`, `http_sig`) — the
  RFC 9421 signature base built from checked covered components and the
  signature parameters (`created`, `expires`, `nonce`, `alg`, `keyid`, `tag`),
  and the `Signature-Input` and `Signature` members: `ed25519` and
  `ecdsa-p256-sha256` (64-octet `r‖s`). Every component is checked against the
  message type and its parameters, and a base that covers neither
  `@authority` nor `@target-uri` is refused. RFC 9421 B.2.6 is reproduced and
  B.2.4 verified byte for byte.
- **Signer rules** — which key may sign as which DID, read from a DID document.

Every format is built in phases so a signer that wraps the signature in its own
gates (the VTA's access control, key custody, quota and audit) and one that holds
the key build the same bytes: `prepare_*` builds what is signed, the signature
is made however the key is held, `finish_*` builds the artefact. `sign_*` is the
three in one call for a `Signer`.

It holds no storage, no access control, no audit and no transport: those are
what the VTA wraps *around* a signature, and what a service that signs with its
own keys does not need. It has no async code and no I/O, and depends on nothing
in this workspace, so it builds in seconds and pulls in none of the service's
dependencies.

A fix to how a signature is made lands here once, and every signer gets it.

## Not yet here

Signing code the VTA still keeps for itself, each moved deliberately in a later
change rather than here:

- **Certificate signing requests** (`keys/sign-csr/0.1`): the DER builders take
  the generated wire types and an X.509 encoder.
- **Trust Task proofs, holder presentations and consent receipts**, which sign
  through `affinidi-data-integrity` over its own key type — but for a hybrid
  VTA's reply proof set, whose bytes this crate builds and the resident keys
  sign.
- **Room, voting and witness signatures**, and the `did:webvh` log updates.

Part of the [Verifiable Trust Infrastructure](https://github.com/OpenVTC/verifiable-trust-infrastructure)
workspace. Apache-2.0.
