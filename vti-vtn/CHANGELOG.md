# Changelog

Notable changes to the published crates. Generated from conventional commits by
[git-cliff](https://git-cliff.org) when a release is cut — do not edit by hand.
## [0.29.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-vtn-v0.29.0...vti-vtn-v0.29.1) — 2026-12-13


## [0.29.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-vtn-v0.28.0...vti-vtn-v0.29.0) — 2026-12-12


### Added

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



### Security

- Pin the attested KMS key in pnm bootstrap connect (VTI-B034); guard VTN deliveries (VTN-M1) ([#3171](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3171))

* security(pnm): pin the attested KMS key with `bootstrap connect --expect-key-arn` (VTI-B034)

  Nothing called `verify_config_attestation(expected_key_arn)`, and
  `pnm bootstrap connect` pinned PCR0 and PCR8 only. On a fleet image
  (`BAKE_CONFIG=false`) one PCR0 serves every tenant and the parent host
  supplies `tee.kms.key_arn` at boot. The enclave seals its first-boot seed
  under that key, so a hostile parent could name a key it controls, and the
  connect would still succeed.

  - `--expect-key-arn <ARN>` (env `PNM_EXPECT_KEY_ARN`): before the claim is
    sent, `connect` asks for a fresh `vta/attestation/config-report/0.1`
    with a 32-byte nonce of its own and verifies it with
    `ConfigAttestationReport::verify`, which is `verify_config_attestation`
    plus the outer-metadata cross-check: Nitro root, nonce, pinned
    PCR0/PCR8, and `tee.kms.key_arn == ARN`. Any failure, including a VTA
    that serves no config report, refuses the connect before
    `/bootstrap/request`, so the one-shot carve-out stays unspent and the
    claim DID is not enrolled.
  - The ARN is syntax-checked with the PCR pins before any network I/O, in
    the shape the tenant overlay accepts. It needs `--expect-pcr0`, because
    the key is read from the configuration the pinned image reports.
  - Without the flag, `connect` warns and does not refuse. On a baked image
    the key ARN is inside the PCR0 measurement and the check is redundant.
    `connect` cannot tell a baked image from a fleet image before the check,
    and refusing would break baked-image operators for no gain. The warning
    says that fleet tenants must pass the flag.
  - pnm has no config-file pin for `connect` (the PCR pins are flags too),
    so the config-file equivalent is the environment variable.
  - Documented in pnm-cli/README.md, deploy/nitro/README.md and
    docs/02-vta/tee-architecture.md.



## [0.28.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-vtn-v0.27.0...vti-vtn-v0.28.0) — 2026-12-08


## [0.27.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-vtn-v0.26.0...vti-vtn-v0.27.0) — 2026-12-06


### Security

- **vta-sdk**: Accept only the cryptosuites VTI verifies policy for ([#3065](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3065))

Data Integrity verification across the workspace now restricts the proof cryptosuite to the JCS suites (eddsa-jcs-2022, ecdsa-jcs-2019, mldsa44-jcs-2024), listed once in vta_sdk::data_integrity_suites. Proofs in other suites, including RDFC-canonicalized ones, no longer verify. The vault records a received DI credential's format from its verified proof suites.



## [0.26.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-vtn-v0.25.0...vti-vtn-v0.26.0) — 2026-12-05


## [0.25.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-vtn-v0.24.0...vti-vtn-v0.25.0) — 2026-12-04


## [0.24.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-vtn-v0.23.0...vti-vtn-v0.24.0) — 2026-12-03


## [0.23.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-vtn-v0.22.0...vti-vtn-v0.23.0) — 2026-12-02


## [0.22.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-vtn-v0.21.0...vti-vtn-v0.22.0) — 2026-12-02


## [0.21.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-vtn-v0.20.0...vti-vtn-v0.21.0) — 2026-12-01


## [0.20.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-vtn-v0.19.0...vti-vtn-v0.20.0) — 2026-12-01


## [0.19.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-vtn-v0.18.0...vti-vtn-v0.19.0) — 2026-11-28


## [0.18.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-vtn-v0.16.0...vti-vtn-v0.18.0) — 2026-11-24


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



## [0.16.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-vtn-v0.15.0...vti-vtn-v0.16.0) — 2026-11-24


## [0.15.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-vtn-v0.14.0...vti-vtn-v0.15.0) — 2026-11-24


## [0.14.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-vtn-v0.13.0...vti-vtn-v0.14.0) — 2026-11-18


## [0.13.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-vtn-v0.12.0...vti-vtn-v0.13.0) — 2026-11-15


## [0.12.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-vtn-v0.11.0...vti-vtn-v0.12.0) — 2026-11-14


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



## [0.11.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-vtn-v0.10.0...vti-vtn-v0.11.0) — 2026-11-12


### Fixed

- **status-list**: Bound every size read from a fetched Bitstring Status List ([#2674](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2674))

* fix(status-list): bound every size read from a fetched Bitstring Status List

  A fetched BitstringStatusListCredential is someone else's document, and
  the VTC sized its decode from it: `credentialSubject.statusSize` was taken
  as the list length, unbounded, and handed to the decoder, which allocates
  in proportion. In W3C Bitstring Status List v1.0 `statusSize` is the bits
  per entry, on the BitstringStatusListEntry (§2.1), not a list length — so
  a list carrying the conformant `"statusSize": 1` was also read as a
  one-entry list and refused for any index past 0.

  vtc-service (`recognition::verify`, used by recognise, join presentation
  and invitation checks):
  - The bit is read by `read_status_bit`, which bounds everything before
    decoding: the index (at most 4,194,304 entries, checked before the fetch
    too), the `encodedList` length, and the decoded length, which is the
    larger of `index + 1` and the spec minimum of 131,072 entries. Nothing
    the list declares sizes a buffer.
  - A list shorter than 131,072 entries, or than the index, is refused
    (§3.2 steps 9 and 10).
  - `statusSize` on an entry, or on a list, must be 1: the reader supports
    only 1-bit entries, which §1.3 allows. Anything else is refused rather
    than read as one bit.
  - A multibase `u`-prefixed `encodedList` (§2.2) is now read.

  The same reads elsewhere:
  - vta-sdk `vetting::status`: `MAX_STATUS_LIST_BITS` is now 1 << 22 (was
    1 << 26), since the decoder allocates about a byte per entry read; an
    entry whose `statusSize` is not 1 reads as Unknown.
  - vta-vault `status`: the resolver-supplied list size and `encodedList`
    length are bounded before decoding, the index is checked against the
    size first, and an entry whose `statusSize` is not 1 is refused.
  - vti-vtn: `VtnClient::get_url` reads the body under a 2 MiB cap
    (`MAX_FETCHED_BODY`) instead of buffering it whole; `StatusChecker`
    refuses an index past the end of the list (it read as clear) and an
    entry whose `statusSize` is not 1. `Bitstring::len_bits` is new.

  Behaviour changes: entries declaring `statusSize` other than 1 are
  refused (status Unknown / error) everywhere; in vtc-service a list
  carrying `statusSize: 1` is now read in full, one carrying any other
  value is refused, and a list longer than 131,072 entries is read past
  that point (it used to be read only to the first 131,072); indexes past
  4,194,304 are refused in vtc-service and vta-sdk; vti-vtn's checker
  errors on an out-of-range index instead of reporting Valid.



## [0.10.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-vtn-v0.9.0...vti-vtn-v0.10.0) — 2026-11-10


## [0.9.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-vtn-v0.8.0...vti-vtn-v0.9.0) — 2026-11-09


## [0.8.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-vtn-v0.7.0...vti-vtn-v0.8.0) — 2026-11-05


## [0.7.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-vtn-v0.6.0...vti-vtn-v0.7.0) — 2026-11-05


## [0.6.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-vtn-v0.5.0...vti-vtn-v0.6.0) — 2026-11-05


## [0.5.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-vtn-v0.4.0...vti-vtn-v0.5.0) — 2026-11-04


## [0.4.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-vtn-v0.3.0...vti-vtn-v0.4.0) — 2026-11-04


### Added

- **vti-vtn**: Verify the network's proof on every Trust Task answer ([#2439](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2439))

A client accepts a #response only with the network DID's valid
  authentication proof (ClientError::Unverified otherwise), and sends no
  task without a resolver (VtnClient::verifying). New `resolve` feature:
  VmKeyResolver, the purpose-checking DID resolver the VTC, the VTN and
  the NNM share. The VTC verifies every network answer; an unverified one
  is a mismatch.



## [0.3.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-vtn-v0.2.0...vti-vtn-v0.3.0) — 2026-11-04


### Added

- **vtc-service**: Talk to networks over vtn/* Trust Tasks ([#2422](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2422))

The community's VTN client signs each request as the community (vtn/entries/show,
  vtn/membership/{offer,acknowledge,repudiate}, the signed vtn/groups/register
  request) instead of signing in and calling the REST routes the VTN removed.
  Answers are read as their generated #response types.



## [0.2.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-vtn-v0.1.0...vti-vtn-v0.2.0) — 2026-11-03


### Added

- **vti-vtn**: Group registration is the signed vtn/groups/register request; A20 lifetimes ([#2416](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2416))

- groups::register_as signs a vtn/groups/register/0.1 request; verify_registration checks
    its type, issuer, recipient and authentication proof. servesRole/1 is retired.
  - groupRegistered binds registration_digest: JCS over the request including its proof.
  - Registered endpoints are https.
  - room_pass refuses a lifetime over 24h; relay::new_message and relay::verify refuse a
    broadcast lasting more than 7 days after sentAt.
  - request::{request_document, sign_request} move out of the client feature;
    vti_vtn::specs re-exports the vtn/* types.

- **vti-vtn**: The vtn/* Trust Task client ([#2413](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2413))


## [0.1.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/releases/tag/vti-vtn-v0.1.0) — 2026-11-03


### Added

- **vti-vtn**: Listings and repudiations use the registered DTG predicates ([#2403](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2403))
- **vti-vtn**: The Verifiable Trust Network protocol as a workspace crate ([#2398](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2398))

* feat(vti-vtn): the Verifiable Trust Network protocol as a workspace crate

  The VTN protocol — listings, membership offers and acknowledgements,
  repudiation, the entry lifecycle, Bitstring Status Lists, the signed
  network index and DTG graph, directory search, role/group registration
  (servesRole / groupRegistered), signed broadcast envelopes and hop
  chains, and network room passes (VTI-VTN-001..063) — as a crate both
  sides use. vtc-service will act as a network member with it; the VTN
  service (OpenVTC/verifiable-trust-network) depends on it from crates.io,
  so dependencies run one way: the VTN repository on VTI, never the
  reverse.

  Moved from that repository's vtn-core and vtn-client, with one change:
  verification accepts a proof set, as a VTC holding an ML-DSA key
  alongside its Ed25519 one signs. Every proof must come from a key of the
  expected signer, for the expected purpose, and verify; at least one is
  required. dtg-credentials' DTGCredential carries a single proof, so the
  claims are parsed with the proof set split off.

  Feature `client` adds VtnClient (DID sign-in bound to the expected
  network DID), vtn-signin: links and a status-list StatusChecker.


