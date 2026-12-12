# W3C Quantum-Resistant Cryptosuites test vectors

The files in this directory are published test vectors of the W3C
[Quantum-Resistant Cryptosuites v1.0](https://w3c.github.io/vc-di-quantum-resistant/)
specification, copied byte for byte from
[`w3c/vc-di-quantum-resistant`](https://github.com/w3c/vc-di-quantum-resistant)
at commit `464de00eec564ac10afc35e5d38976724896b871` (2026-12-08), by way of
`affinidi-data-integrity` 0.10.1, which vendors the same files under
`tests/fixtures/vc-di-quantum-resistant/`. They are copied rather than read from
that crate because its tests directory is not part of its API. Do not edit them:
`src/trust_task_proof/mldsa_vectors_tests.rs` checks VTI's verifier against the
specification's own values.

| File | Upstream path (under `testVectors/`) | SHA-256 |
|---|---|---|
| `KeysMLDSA.json` | `inputs/KeysMLDSA.json` | `e22fd0f5bd9f9753aa665d9a7214ddc60a3bbc959c1242640b86a4dc509b360c` |
| `hashing-combined.json` | `commonAlgs/hashing-combined.json` | `6d51a673b1429653dd34e0df9561cf68c45050efdd01fbf832ceb049463e921a` |
| `signed-mldsa44-jcs-2024.json` | `mldsa44-jcs-2024/signed-mldsa44-jcs-2024.json` | `359bc3bac35e10753e2f18616b35d15c77186828b6b1f04f945c34b79b753d15` |
| `signed-mldsa65-jcs-2024.json` | `mldsa65-jcs-2024/signed-mldsa65-jcs-2024.json` | `d3693f371f7f943b30aed59de941ea8e9311e2ba9ade8d16e44280d4af5c4387` |
| `signed-mldsa65-rdfc-2024.json` | `mldsa65-rdfc-2024/signed-mldsa65-rdfc-2024.json` | `d955de51cad73275dc268d02cb0b51620fbdac898794c23c0bc1a810a368b15a` |

`signed-mldsa44-jcs-2024.json` was copied straight from
`w3c/vc-di-quantum-resistant` at the same commit, not by way of
`affinidi-data-integrity`.

`../mldsa87-jcs-2024.json` is not a W3C vector: W3C defines no ML-DSA-87
suite. It is `affinidi-data-integrity` 0.10.1's reference vector for
`mldsa87-jcs-2024` (`tests/fixtures/mldsa87-jcs-2024.json`, SHA-256
`bda209c4943adcb89d411af2cdc42228fb123a50a398db5ff13f9f82432601da`), the same
bytes `vta-signing/tests/fixtures/mldsa87-jcs-2024.json` holds with a trailing
newline.

## The keys are public test vectors

`KeysMLDSA.json` holds the specification's ML-DSA-44 and ML-DSA-65 key pairs,
private seeds and keys included. They are published in the specification so
that implementations can reproduce its signatures; anyone can read them, so
they protect nothing. They must never be used outside tests: not to sign a
credential, not as an identity, not as a default or example key in code that
ships.
