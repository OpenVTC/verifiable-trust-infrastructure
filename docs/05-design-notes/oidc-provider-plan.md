# Plan: the optional OIDC provider

Status: **proposal for review, not a plan.** Becomes "plan, no step done (steps 0-4)" if
[`oidc-provider.md`](oidc-provider.md) is accepted.
Companion to: [`oidc-provider.md`](oidc-provider.md) (design and decisions).
Owner: Brendan A. Miller (proposer); implementer named when accepted.
Last updated: 2026-12-17.

Each step, and each task inside a step, can be handed to one implementer (a person or a coding agent) with no memory of
the discussion, in one working session. The design note is normative; where this plan and the note disagree, the note
wins and this plan is the bug.

## 0. Baseline, conventions and how to use this plan

- **Baseline.** VTI `origin/main` `2ea752cb3` (2026-12-17). Every path below was read there. Re-read a cited path if
  `main` has moved; a moved symbol is a stop-and-ask (§0.3) only if its contract changed.
- **Assumed decision G1** (note §5): the crate lives in this workspace at `vti-oidc-provider/`, `publish = false`,
  outside `default-members`.
- **Branches and PRs.** One PR per task marked "PR", into `main`, branches `feat/oidc-provider-<task>` from
  `origin/main`, conventional titles (`feat(vti-oidc-provider): …`), every commit signed and signed off, no `version =`
  edits, requirement ids in commit bodies and in test names where a test holds one.
- **Step 0 comes first and is separate.** It adds RS256 to `vta-signing` (note §3.8, G2) as its own PR, before any
  provider code. It is written so the maintainers can take it themselves or hand it to us; either way it is reviewed
  as a change to the signing core, not as part of the provider.
- **The core stands alone.** Nothing in this plan depends on, or mentions in code, any follow-up named in the note §1.

### 0.1 Commands every step uses

```sh
cargo nextest run -p vti-oidc-provider --no-fail-fast
cargo test -p vti-oidc-provider --doc
cargo clippy -p vti-oidc-provider --all-targets -- -D warnings
cargo fmt --all -- --check
python3 scripts/check-docs.py        # crate map, crate counts, docs index, links
cargo deny check
node --test vti-oidc-provider/web/   # the sign-in page's own tests (Node's built-in runner; no npm install)
```

Before a PR that touches a shared crate (step 0 only), run the workspace set in the root `CLAUDE.md` instead; a
per-crate run compiles a fraction of the tests.

### 0.2 Definition of done (every task)

1. The task's tests exist, are named for the behaviour (requirement id first where one applies, e.g.
   `vti_ses_021_a_did_removed_from_the_allow_list_gets_no_code`), and pass under §0.1.
2. Clippy clean with `-D warnings --all-targets`; `cargo fmt` clean; `check-docs.py` passes (crate map regenerated with
   `python3 scripts/check-docs.py --write` when the crate is added; a row for the note in `docs/README.md`).
3. `cargo deny check` passes, and `cargo tree -p vti-oidc-provider -e normal -i rsa` and `-i openssl-sys` find nothing.
4. No direct dependency outside the table in §2.3.
5. The crate's `CLAUDE.md` and `README.md` say what changed; this plan's `Status:` line names the step completed.
6. The PR body has: what and why (§6), requirement ids, commands run with test counts, what was not run, and a
   "Repo rules" section for every root `CLAUDE.md` rule the diff touches.

### 0.3 Stop and ask (every task)

Stop, write down what was found, and ask the maintainer before continuing when:
- **any new dependency is needed** (a crate, a feature on an existing one, a dev-dependency, or any JavaScript package):
  no dependency outside §2.3 without the maintainer's approval, even one already elsewhere in the workspace;
- a change to any crate other than `vti-oidc-provider` seems needed (including `vti-oob-server`, `vti-common`), beyond
  step 0's change to `vta-signing`;
- a Trust Task type is missing from the generated crates, or a new version would need pinning;
- `cargo deny` fails (do not add a `wrappers` or `skip` entry);
- an `OobHost` contract (doc comment) cannot be met as written;
- a design-note rule (claims, lifetimes, fail-closed) seems wrong in practice: propose a note change, do not diverge.

## 1. Crate layout, configuration and state

### 1.1 Files

```text
vti-oidc-provider/
  Cargo.toml            publish = false, with the comment why (as vti-witness/Cargo.toml)
  CLAUDE.md             what it is; what it never does (holds VTA keys, links by email, verifies a JWT it did not sign)
  README.md             operator guide: config, DID, allow list, app setup, key rotation, backup
  src/main.rs           clap: `serve --config`, `check --config`, `keys generate --out` (RSA 2048, for RS256),
                        `clients new-secret`
  src/lib.rs            library target, so every core is testable without sockets
  src/config.rs         ProviderConfig (§1.2), load + validate
  src/admission.rs      Admission, Decision, Unavailable, AllowList (note §3.4)
  src/store.rs          keyspace names (§1.3), opened through vti-common Store
  src/oob_host.rs       ProviderOobHost: impl OobHost
  src/subject.rs        pairwise sub, synthetic email
  src/signer.rs         TokenSigner over vta_signing::RsaSigningKey (step 0), key loading, JWKS
  src/qr.rs             QR encoder (byte mode, level M, versions 1-11) and SVG output
  src/cookie.rs         Set-Cookie / Cookie for the __Host- authorization cookie
  src/op/{mod,discovery,authorize,token,userinfo,clients,errors,link}.rs
  src/http.rs           router assembly, /v1/trust-tasks door, rate limits, body cap, health
  web/signin.html       the sign-in page (no inline script; strict CSP)
  web/signin.js         hand-written ES module: K_b, JCS, request, redeem (ported from the admin UI's oob.ts, jcs.ts)
  web/signin.test.js    node:test tests for the module
  tests/                integration tests; tests/support/ holds the fake wallet and a temp-dir guard
```

### 1.2 Configuration (`provider.toml`)

```toml
[server]
public_url = "https://signin.example.org"     # https, DNS host, no port; equals the SignInPortal origin
listen = "0.0.0.0:8443"
trusted_proxies = ["10.0.0.0/8"]               # X-Forwarded-For honoured only from these (vti-common rate_limit)

[identity]
service_did = "did:webvh:…"                    # note §3.9
service_name = "Example sign-in"
step_key_file = "/run/secrets/step-key.pem"    # Ed25519, the DID's assertionMethod key
did_resolver = { … }                           # as the other host services configure theirs

[admission]
allow_file = "/etc/vti-oidc-provider/allow.toml"   # note §3.4; absent or empty = nobody

[tokens]
issuer = "https://signin.example.org"
code_ttl_secs = 60
id_token_ttl_secs = 300
access_token_ttl_secs = 600
refresh_token_max_secs = 28800

[signing]
keys = [ { file = "/run/secrets/rs256-a.pem", alg = "RS256", kid = "rs256-a", active = true } ]

[subject]
secret_file = "/run/secrets/subject-secret"     # 32 random bytes; back up

[[clients]]
client_id = "app-1"
client_secret_sha256 = "…"                      # from `clients new-secret`; absent for a public client
token_endpoint_auth_method = "client_secret_basic"   # or client_secret_post, or none (public)
redirect_uris = ["https://app.example.org/oidc/callback"]
require_pkce = false                            # always true for public clients
sector_identifier = "app.example.org"           # default: host of the first redirect URI
id_token_signed_response_alg = "RS256"          # the only algorithm in the core (note §3.8)
refresh_tokens = false
groups = false                                  # send the allow list's static groups
email = "none"                                  # or "synthetic"
synthetic_email_domain = "users.signin.example.org"
```

`check --config` validates every rule: https URLs without a port, redirect URIs absolute without fragments, secret files
readable and mode 0600 or stricter, exactly one active RS256 key, a
`client_secret_sha256` for each confidential client, the synthetic domain set when `email = "synthetic"`, and the allow
file (each DID once across `did` and `previous_dids`). Unknown keys are refused (`deny_unknown_fields`). Secrets are
zeroized on drop.

### 1.3 Stored state

Keyspaces in the provider's own `vti-common` `Store`, named as `const`s in `src/store.rs`:

| Keyspace | Key | Value | Lifetime |
|---|---|---|---|
| `oob_records` | `auth/oob` request id | `vti-oob-server`'s record | the library's |
| `oob_accepted_ids` | document id | accepted marker | the library's |
| `authz_requests` | 128-bit id (cookie) | client, redirect URI, state, nonce, PKCE challenge, max_age, approved DID, `not_after`, `auth_time` | claim window + 5 min |
| `codes` | SHA-256 of the code | authz request id, issued-at, used flag | 60 s |
| `sessions` | session id | DID, client ids, `auth_time`, `not_after` | until `not_after` |
| `access_tokens` | SHA-256 of the token | session id, client, expiry | 600 s |
| `refresh_tokens` | SHA-256 of the token | session id, client, family id, expiry | ≤ 8 h, ≤ `not_after` |

No token, code or secret is stored in clear. A sweeper removes expired rows every 60 s. Nothing here needs a backup: the
subject secret (a file) and the allow list (a file) are what must be backed up.

## 2. Dependencies: the rule, the table, what we write ourselves

### 2.1 The rule

**We write our own code, or rely only on very high quality crates.** A crate may be a direct dependency (normal, build
or dev) of `vti-oidc-provider` only if it meets all of:

- **(a) Maintainers.** Published and maintained by more than one person, or by an established organisation.
- **(b) Use.** Wide real-world use: tens of millions of downloads or thousands of dependent crates.
- **(c) Security record.** Its advisories (RustSec, GitHub) were fixed promptly, normally in a release on or near the
  day of publication; none open that touches what we use.
- **(d) Licence** on `deny.toml`'s allow-list.
- **(e) No `rsa` and no OpenSSL**, under any feature we enable (`deny.toml` bans both).

Crates of this workspace are in-house. A crate that fails is not used: we write the part we need, small and tested. A
crate already in the workspace's build is not exempt, but using it adds nothing to the build, which is weighed where a
crate is borderline. The same rule applies to JavaScript: the sign-in page uses **no npm packages**.

### 2.2 In-house crates

`vti-oob-server` (`OobHost`, the handlers, `trigger_link`), `vti-trust-task-server` (the receive pipeline, proof
verification), `vti-common` (`Store`, `AppError`, feature `rate-limit` for per-IP limits and trusted-proxy attribution,
`store::test_fixture`), `vti-specs-core` (the `auth/oob` types), `vta-sdk` (`trust_task_sign`, `trust_task_proof`),
`vta-signing` with feature `rs256` (step 0: `RsaSigningKey`, `sign_jws`, the public JWK).

### 2.3 Third-party direct dependencies

Evidence read live from crates.io, GitHub and the RustSec advisory database on 2026-12-17. "Dependents" is crates.io's
reverse-dependency count.

| Crate | Version | Role | Owner / organisation | Verdict | Evidence |
|---|---|---|---|---|---|
| `axum` | 0.8 (ws) | HTTP server | tokio-rs | pass | 685M downloads, 12,040 dependents, 474 contributors; no advisories |
| `tokio` | 1 (ws) | runtime | tokio-rs | pass | 1.36B downloads, 91,036 dependents; 2026 advisories (Interval race in 1.54.0, `AsyncFd` soundness) fixed in 1.54.1 / 1.53.3; workspace lock is patched |
| `serde` | 1 (ws) | serialisation | serde-rs | pass | 1.95B downloads, 154,730 dependents; no advisories |
| `serde_json` | 1 (ws) | JSON | serde-rs | pass | 1.86B downloads, 137,356 dependents; three advisories dated 2026-12-06 (one a stack overflow parsing untrusted input) fixed in 1.0.156 / 1.0.157 the next day; workspace lock is 1.0.157. Require ≥ 1.0.157 |
| `toml` | 1 (ws) | configuration | toml-rs | pass | 1.31B downloads, 24,424 dependents; no advisories. Most commits by one maintainer under the organisation |
| `clap` | 4 (ws) | command line | clap-rs, rust-cli | pass | 1.48B downloads, 54,299 dependents, 620 contributors; no advisories |
| `tracing`, `tracing-subscriber` | 0.1, 0.3 (ws) | logs | tokio-rs | pass | 1.21B / 854M downloads; one low advisory (ANSI log injection) fixed in 0.3.20 |
| `aws-lc-rs` | 1.19 (ws) | RSA key generation (`rsa::KeyPair::generate`, PKCS#8 export), HMAC-SHA256, SHA-256, random, constant-time compare; ID tokens are signed through `vta-signing`, which uses it under `rs256` | AWS | pass | 383M downloads, 866 dependents, AWS team; 2026 advisories are in X.509, PKCS7 and block-cipher paths the provider does not use, all fixed on publication; workspace lock is patched |
| `url` | 2 (ws) | URL parsing and origin checks | servo | pass | 1.22B downloads, 20,029 dependents; one 2026 advisory (stack overflow in `origin()` on nested `blob:`) fixed the same day in 2.5.9; workspace lock is 2.5.9 |
| `zeroize` | 1 (ws) | wiping secrets | RustCrypto | pass | 1.04B downloads, 7,118 dependents; no advisories |
| `base64` | 0.23 (ws) | base64url and Basic authentication | two owners | pass | 2.28B downloads, 24,172 dependents, 62 contributors; last advisory 2017. Already in the build through `vti-oob-server` |
| `async-trait` | 0.1 (ws) | the `OobHost` and `Admission` traits | one maintainer | **borderline**, accepted | 933M downloads, 28,716 dependents, no advisories; fails (a) by the letter. Accepted because `OobHost` is declared with it, so implementing the in-house trait requires it; compile-time macro only |
| `trust-tasks-rs` | ws | `TrustTask`, `FreshnessPolicy` in `OobHost` | the Trust Tasks specification group | **borderline**, accepted | 200k downloads, 47 dependents, 12 contributors; no advisories. The specification's own library, named by the in-house trait; every VTI service depends on it |
| `affinidi-did-resolver-cache-sdk` | ws | DID resolution for proof verification | Affinidi | **borderline**, accepted | 209k downloads, 30 dependents; one 2026 advisory in a sibling crate fixed on publication. The workspace's DID resolver; needed to build `TrustTaskVmResolver` |
| `tower` (dev) | 0.5 (ws) | `oneshot` for in-process HTTP tests | tower-rs | pass | 975M downloads, 6,970 dependents; no advisories |
| `ed25519-dalek` (dev) | 3 (ws) | the fake wallet's keys in tests | dalek-cryptography | pass | 326M downloads, 4,226 dependents; last advisory 2022 |

Through `vti-common`'s `rate-limit` feature the build also gets `affinidi-rate-limit` and `ipnetwork` (each with one
publisher); the provider does not name them. If it must, that is a stop-and-ask.

### 2.4 Not used, and what we write instead

| Instead of | Why not | We write | Size |
|---|---|---|---|
| `jsonwebtoken` | one owner, personal repository; three advisories in 2026, two on the verification side. The provider only signs | nothing in the provider: `vta_signing::sign_jws` over `RsaSigningKey` (step 0; RFC 7515 / 7520 vectors there). A JWS module of the provider's own is rejected (note §7) | step 0: ~250 lines + ~250 lines of tests in `vta-signing`; provider `signer.rs` ~80 lines |
| `qrcode` | one maintainer (fails (a)), though widely used and already in the workspace | `src/qr.rs`: byte mode, level M, versions 1-11 (a trigger link is at most 251 bytes), Reed-Solomon, masks, SVG; golden-matrix tests and a scan in the lab | ~450 lines + tests |
| `argon2` | not needed: client secrets are provider-generated 256-bit values | SHA-256 digest + constant-time compare (`aws-lc-rs`) | ~40 lines |
| `hmac`, `sha2`, `subtle`, `rand` | `aws-lc-rs` already provides each | nothing | |
| `tempfile` (dev) | one owner | `tests/support/tempdir.rs`: a directory under the system temp dir removed on drop | ~25 lines |
| `hex`, `uuid`, `http-body-util` | one owner / not needed | `std` formatting; ids from `aws-lc-rs` random; `axum::body::to_bytes` | |
| cookie crates | not needed | `src/cookie.rs`: one `__Host-` cookie, set and read | ~60 lines |
| npm packages (QR, test runners, bundlers) | rule §2.1 | `web/signin.js` as plain ES module, QR server-side, `node:test` | ~350 lines + tests |
| any Rust OIDC provider crate | each either depends on `rsa`, issues no ID tokens, or fails (a) and (b) (e.g. a provider crate first published days before this plan, with under a thousand downloads) | the provider layer, §4 | the core of this plan |

**Assumption (QR).** We write `src/qr.rs`, because `qrcode` fails (a). Fallback, same tier: if the maintainer prefers,
reuse the workspace's existing `qrcode` pin, which is already in VTI's build; `src/qr.rs` then shrinks to the SVG output.

**Ory Hydra** was the earlier fallback for the provider layer. Re-checked: Go, a SQL database, one organisation, and a
public repository with no commit since 2026-07-29 and no release since 2026-03-20. It is a rejected alternative (note §7),
not a fallback. If the conformance run (step 3) fails, we fix our layer; an operator who wants a certified issuer in
front can broker this provider behind an existing identity provider by configuration.

## 3. Interfaces

```rust
// admission.rs — note §3.4, verbatim
pub enum Decision { Admit { groups: Vec<String>, subject_key: String }, Refuse }
pub struct Unavailable(pub String);
#[async_trait::async_trait]
pub trait Admission: Send + Sync {
    fn known(&self, did: &str) -> bool;
    async fn decide(&self, did: &str) -> Result<Decision, Unavailable>;
}
pub struct AllowList { /* path, last mtime, parsed entries behind a lock */ }

// subject.rs
pub fn pairwise_sub(secret: &SubjectSecret, sector: &str, subject_key: &str) -> String;   // 43 chars
pub fn synthetic_email(sub: &str, domain: &str) -> String;                                // u-<32 hex>@domain

// signer.rs — signs through vta-signing (step 0); no JWS code of its own
#[async_trait::async_trait]
pub trait TokenSigner: Send + Sync {
    fn kid(&self) -> &str;
    fn alg(&self) -> vta_signing::Algorithm;   // Rs256
    async fn sign(&self, claims: &serde_json::Value) -> Result<String, AppError>;
    fn public_jwk(&self) -> serde_json::Value;
}
```

`TokenSigner` exists so a KMS signer can be added later (step 4) without touching the endpoints.

## 4. Steps

```mermaid
flowchart LR
    S0["0 RS256 in vta-signing"] --> S1c
    S1a["1a crate, config, admission, store"] --> S1b["1b auth/oob host, page, QR"]
    S1a --> S1c["1c signer, subject"]
    S1b --> S1d["1d OIDC endpoints"]
    S1c --> S1d
    S1d --> S1e["1e lab run"]
    S1e --> S2["2 safe identity"]
    S2 --> S3["3 conformance"]
    S3 --> S4["4 operations"]
```
*Step 0 and tasks 1a, 1b can run in parallel; 1c needs step 0 merged (or its branch, by a path dependency, for
local work only). Tasks 1b and 1c can run in parallel after 1a.*

### Step 0: RS256 in `vta-signing` (prerequisite, PR)

**Goal.** `vta-signing` signs RS256 (RSASSA-PKCS1-v1_5 with SHA-256, RFC 7518 §3.3) through its existing JWS phases, so
the provider builds no signing input of its own (note §3.8). Library only. Size: small. **Who:** the maintainers' call
(note G2); written so either they or we can take it as it stands. Baseline read: `vta-signing` 0.4.0 at `2ea752cb3`
(`src/key.rs`, `src/jws.rs`, `src/error.rs`, `src/refusal.rs`, `CLAUDE.md`, `README.md`).

**What does not change.** No `keys/sign-jws` (or any Trust Task) change, no pinned version, no VTA key type, no custody
or `key_custody` path: the VTA neither mints nor holds an RSA key. `vta-sdk`'s `KeyType` and `SignAlgorithm` gain
nothing, so `SignAlgorithm::for_key_type` still maps no VTA key to RS256. No `FormatRefusal` variant (that enum is
exhaustive on purpose, and a new variant would be breaking). No change to the default build.

**Interface** (in the crate's existing shapes; names are proposals the implementer may adjust in review):

```rust
// Cargo.toml: [features] rs256 = ["dep:aws-lc-rs"]; aws-lc-rs = { workspace = true, optional = true }
// Off by default: the crate compiles no C today and its README promises it builds in seconds.

#[non_exhaustive] pub enum Algorithm {      // src/key.rs, already non_exhaustive
    /* EdDsa, Es256, MlDsa44, MlDsa65, MlDsa87, */
    #[cfg(feature = "rs256")] Rs256,          // jose_name() "RS256"; from_jose_name("RS256")
}

#[non_exhaustive] pub enum PublicKey {      // src/key.rs, already non_exhaustive
    /* Ed25519, P256, MlDsa44, MlDsa65, MlDsa87, */
    #[cfg(feature = "rs256")] Rsa(Box<[u8]>), // PKCS#1 RSAPublicKey DER, modulus >= 2048 bits
}
impl PublicKey {
    #[cfg(feature = "rs256")]
    pub fn rsa_from_pkcs1_der(der: &[u8]) -> Result<Self, KeyParseError>;  // refuses < 2048 bits
    /// The public JWK with `kty` and `alg` (RSA: `n`, `e`). Required for `Rsa`; recommended for every
    /// variant (OKP, EC, AKP) so it is not an RSA special case. No `kid`, no `use`: those are the caller's.
    pub fn to_public_jwk(&self) -> serde_json::Map<String, serde_json::Value>;
}
// verify(): RSASSA-PKCS1-v1_5 SHA-256 over aws-lc-rs (RSA_PKCS1_2048_8192_SHA256), so verify_jws works for RS256.
// to_multibase()/to_did_key() stay total: the did:key `rsa-pub` multicodec (0x1205), never published by anything here.
// from_did_key() keeps refusing RSA (UnsupportedCodec): no VTI party names an RSA key by DID.

#[cfg(feature = "rs256")]
pub struct RsaSigningKey { /* aws_lc_rs::rsa::KeyPair */ }   // src/rsa.rs
#[cfg(feature = "rs256")]
impl RsaSigningKey {
    /// PKCS#8 DER; refused (SecretError::Invalid) below 2048 bits, whatever aws-lc-rs would accept.
    pub fn from_pkcs8_der(der: &[u8]) -> Result<Self, SecretError>;
    pub fn modulus_bits(&self) -> usize;
}
impl Signer for RsaSigningKey {           // algorithm() = Rs256; public_key() = PublicKey::Rsa;
    /* sign(): RSASSA-PKCS1-v1_5 SHA-256, 256 bytes for 2048; an aws-lc-rs error is SignError, never a panic */
}
impl fmt::Debug for RsaSigningKey { /* algorithm and modulus bits only */ }
```

A separate type, not a new arm of `SigningSecret`, because `SigningSecret::sign_message` is documented as unable to fail
and an `aws-lc-rs` RSA signature returns a `Result`; `Signer` is the crate's seam for a key held another way. Key
generation stays out of the crate (it makes no keys today; the VTA derives them): the provider generates with
`aws_lc_rs::rsa::KeyPair::generate(KeySize::Rsa2048)` and exports PKCS#8 (`AsDer<Pkcs8V1Der>`), both in `aws-lc-rs`
1.19.0 (read in its source). `prepare_jws`, `finish_jws`, `sign_jws`, `check_jws_header` and `verify_jws` are
unchanged: they are algorithm-neutral.

**Files.** `vta-signing/Cargo.toml` (feature, optional dependency), `src/key.rs` (variants and their arms, including
the in-crate exhaustive match in `src/ml_dsa.rs`), `src/rsa.rs` (new), `src/lib.rs` (re-export under the feature),
`README.md` (RS256 under *Keys*, the feature, and that only a service's own foreign-protocol key uses it), and the root
`CLAUDE.md` crate-table row for `vta-signing` (add "RS256 behind `rs256`"). `src/di.rs` and `src/http_sig.rs` need no
change: their `_ => None` arms already refuse an algorithm with no suite.

**Tests** (in `src/rsa.rs` and `src/jws.rs`, under `#[cfg(feature = "rs256")]`):
- `rfc7515_a2_rs256_is_reproduced_byte_for_byte`: the A.2 key (built from its JWK members with
  `aws_lc_rs::rsa::KeyPair::from_components`, exported to PKCS#8), an empty header and `JwsPayload::Base64Url` of A.2's
  payload segment. A.2's header `{"alg":"RS256"}` is already RFC 8785 form, so the signing input is A.2's, and
  PKCS#1 v1.5 is deterministic, so the token is A.2's.
- `rfc7520_4_1_rs256_is_reproduced_byte_for_byte`: RFC 7520 §4.1, header `{"kid": …}`.
- `phases_and_sign_jws_give_the_same_rs256_token` (the crate rule for every format).
- `an_rsa_key_under_2048_bits_is_refused` (a 1024-bit PKCS#8 fixture).
- `every_forbidden_header_member_is_refused_for_an_rs256_signer` (`FORBIDDEN_HEADER_MEMBERS`: `alg`, `crit`, `b64`,
  `jwk`, `jku`, `x5u`).
- `an_rs256_jws_verifies_and_a_header_naming_another_alg_is_refused` (`VerifyError::Algorithm`).
- `the_rsa_public_jwk_is_kty_n_e_alg_only` (and matches A.2's `n`, `e`).
- `data_integrity_and_http_signatures_refuse_an_rsa_signer`.
- `rsa_signing_key_debug_shows_no_secret`.

**Commands.** The root `CLAUDE.md` workspace set (a shared crate), plus: `cargo nextest run -p vta-signing --features
rs256 --no-fail-fast`; `cargo test -p vta-signing --features rs256 --doc`; `cargo clippy -p vta-signing --features
rs256 --all-targets -- -D warnings`; `cargo tree -p vta-signing -e normal -i aws-lc-rs` finds nothing (default build
unchanged); `cargo tree -p vta-signing --features rs256 -i rsa` finds nothing; `cargo deny check`. CI: the
`Feature combos (all-features)` job already compiles the feature; add `cargo nextest run -p vta-signing --features
rs256` to one `Feature combos` group so its tests run.

**Semver.** `Algorithm` and `PublicKey` are `#[non_exhaustive]` (`src/key.rs`), as are `SecretError` and
`KeyParseError` (`src/error.rs`); the root `CLAUDE.md` says a new variant is breaking "unless the type is
`#[non_exhaustive]`". So this is additive: title `feat(vta-signing): RS256 signing behind the rs256 feature`, no `!`,
and `version =` is not edited. Only `vta-signing` (0.4.0) changes. Dependents read with `git grep vta_signing`:
`vta-sdk`, `vta-keys`, `vta-service`, `vtc-service`, `vti-common`. They match on these enums only with wildcard arms
(the attribute forces it), and each wildcard refuses: `vta-sdk/src/jws.rs` (the AKP reader filters `is_ml_dsa()`, the
ML-DSA mapper's `other =>`), `vta-sdk/src/provision_integration/credential.rs` (`other =>` refuses a key that "signs no
attestation artefact"), and inside the crate `http_sig::algorithm_name` and `Cryptosuite::for_algorithm` (`_ => None`).
So turning the feature on anywhere in a build changes no existing behaviour. The PR body quotes the CI semver report.

**Acceptance.** The tests above pass with the feature; the default build and its test count are unchanged; the RFC
vectors reproduce exactly.

**Stop and ask** (as §0.3, and): the `aws-lc-rs` API differs from the above; the change seems to need a `FormatRefusal`
variant, a `vta-sdk` or VTA change, or a default-on feature; the semver report reads major; the maintainers prefer key
generation in the library, or a different shape.

### Step 1: end to end, no other service

**Goal.** A person whose DID is on the allow list signs in with a wallet to an unmodified generic OIDC test client; a DID
not on the list, and a DID removed from it, get no token. Size: medium.

#### Task 1a: crate, configuration, admission, store (PR)
- Create `vti-oidc-provider/` per §1.1 with exactly the dependencies of §2.2 and §2.3, all `workspace = true` or path
  dependencies with the version pins the other host services use. Add it to `members`, not `default-members`.
- `config.rs` (§1.2) and `check --config`; `admission.rs` (`AllowList`, mtime reload, fail closed on a bad file);
  `store.rs` (§1.3).
- Tests: `config_refuses_http_public_url`, `config_refuses_a_port`, `config_refuses_world_readable_secrets`,
  `config_requires_an_rs256_key`, `config_refuses_unknown_keys`, `an_empty_allow_list_admits_nobody`,
  `known_is_true_only_for_a_listed_did`, `a_previous_did_is_not_admitted`, `a_did_listed_twice_is_refused_at_load`,
  `subject_key_is_the_oldest_previous_did`, `vti_ses_021_a_did_removed_from_the_file_is_refused_at_the_next_decide`,
  `a_corrupt_allow_file_makes_decide_unavailable`, `store_opens_every_keyspace`.
- Acceptance: tests pass; `cargo deny check` passes; crate map regenerated. Out of scope: any endpoint.

#### Task 1b: `auth/oob` host, sign-in page, QR (PR)
- `oob_host.rs`: `ProviderOobHost` per note §3.3, following `vti-oob-server/tests/flow.rs` for the minimum and
  `vtc-service/src/trust_tasks/oob_tasks.rs` for verification, accepted ids and audit.
- `http.rs`: the `/v1/trust-tasks` door as `vtc-service/src/routes/trust_tasks.rs` builds it (`HttpContext` with client
  IP from `trusted_proxies` only, User-Agent, Origin, Host; every response signed). Per-IP limits through `vti-common`'s
  `rate-limit` feature on this door, `/authorize` and `/signin/qr`; a cap of 1,000 pending `auth/oob` requests; the 1 MB
  body cap.
- `qr.rs` and `GET /signin/qr/<request id>`: renders `vti_oob_server::trigger_link` for a request in the store that is
  not yet claimed; anything else is 404.
- `web/signin.js`: port of `vtc-service/admin-ui/src/members/oob.ts` and the signing and JCS helpers it uses
  (`lib/console-key.ts`, `lib/jcs.ts`): create `K_b` (WebCrypto Ed25519, non-extractable), send `request` with
  `ext["org.openvtc.provider"].authz` (or rely on the map, per G3), show the QR image and the number in elements marked
  `data-oob-request-id` and `data-oob-match-number` (VTI-LNK-107), long-poll `redeem`, then go to `/authorize/resume`.
  No inline script, strict CSP. `web/signin.test.js` covers JCS against the Rust canonicaliser's vectors and the
  request document shape.
- Tests (Rust): `a_request_from_another_origin_is_refused`, `gate_known_refuses_a_did_not_on_the_allow_list`,
  `gate_proved_tells_a_proven_did_it_is_not_admitted`, `gate_decided_refuses_a_did_removed_meanwhile`,
  `an_unavailable_allow_list_refuses`, `complete_requires_the_authorization_cookie`, `qr_renders_only_held_requests`,
  `qr_matrix_matches_the_golden_vectors`, `rate_limit_applies_per_ip`.
- Acceptance: a full `auth/oob` exchange in-process with a fake wallet signer (as `tests/flow.rs` does) ends in an
  approved authorization request; every refusal above leaves none.

#### Task 1c: signer, subject (PR; needs step 0)
- `signer.rs`: `keys generate` writes an RSA 2048 PKCS#8 PEM, mode 0600, with `aws-lc-rs`; loading into
  `vta_signing::RsaSigningKey`; every ID token through `vta_signing::sign_jws(&key, &{"typ": "JWT", "kid": …},
  JwsPayload::Json(&claims), refuse_x5c)`; JWKS from `PublicKey::to_public_jwk` plus `kid` and `use = "sig"`, from the
  configured public keys only. No JWS code of its own.
- `subject.rs`: note §3.6 formula.
- Tests: `an_rs256_token_verifies_against_the_published_jwk` (with `vta_signing::verify_jws`),
  `generated_keys_are_2048_bit_pkcs8_mode_0600`, `the_jwks_has_no_private_members`, `alg_none_is_never_produced`,
  `vti_key_005_two_sectors_get_different_subjects`, `one_sector_gets_one_subject`,
  `a_rotated_did_keeps_its_subject_through_previous_dids`, `synthetic_email_is_unique_per_subject`.
- Acceptance: tests pass; `cargo tree -p vti-oidc-provider -i rsa` finds nothing; `git grep -n "BASE64URL\|signing input"
  vti-oidc-provider/src` finds no JWS assembly.

#### Task 1d: OIDC endpoints (PR)
- `op/*`: discovery (`issuer`, endpoints, `response_types_supported = ["code"]`, `subject_types_supported =
  ["pairwise"]`, `id_token_signing_alg_values_supported` from the keys (always `RS256`),
  `token_endpoint_auth_methods_supported` from the client set, `code_challenge_methods_supported = ["S256"]`,
  `scopes_supported = ["openid","profile","email"]`, `claims_supported`,
  `authorization_response_iss_parameter_supported = true`); `/jwks.json`; `/authorize` and `/authorize/resume`
  (note §3.2); `/token` (`authorization_code`, and `refresh_token` for clients that have it, with rotation and reuse
  detection); `/userinfo` (GET and POST, bearer in header or body); client secrets compared as SHA-256 digests in
  constant time; `clients new-secret`.
- Every rule of note §3.2 and §3.7: `prompt=none` answers `login_required`; code reuse revokes what the code issued;
  refresh never past `not_after`; `decide` at resume, token, refresh and userinfo.
- Tests: `an_unregistered_redirect_uri_is_shown_not_redirected`, `pkce_s256_is_checked`, `a_plain_pkce_method_is_refused`,
  `a_code_works_once`, `a_reused_code_revokes_its_tokens`, `an_expired_code_is_refused`,
  `client_secret_basic_and_post_both_work_as_registered`, `a_wrong_secret_is_refused`,
  `vti_ses_021_a_did_removed_from_the_allow_list_gets_no_code`, `vti_ses_021_a_did_removed_from_the_allow_list_gets_no_refresh`,
  `vti_ses_021_userinfo_refuses_a_removed_did`, `email_verified_is_never_sent`, `groups_come_only_from_the_allow_list`,
  `userinfo_matches_the_id_token`.
- Acceptance: tests pass; an in-process run with a fake wallet and a small test OIDC client in `tests/` (built on `tower`
  `oneshot`, not an OIDC client crate) completes the flow.

#### Task 1e: lab run (no PR; results in the step's last PR body)
**Lab:** a VTA and its mediator reachable from a phone over HTTPS by DNS name; a wallet that speaks the served
`auth/oob` versions, holding a test persona whose DID is in the allow list; a generic OIDC test client
(`mod_auth_openidc` in a container, client `app-1`, `OIDCPKCEMethod S256`). **Assumption:** a generic client first
separates our bugs from an app's; fallback: any OIDC client the lab already runs. No other VTI service is involved.
1. Mint the provider DID (note §3.9) with `TrustTaskHTTPS` and `SignInPortal` at its public URL; generate keys; put the
   persona DID in the allow list.
2. If the wallet does not yet sign in to a service it has not met (note G4), give the persona's VTA a vault entry for
   the provider DID by hand (`pnm vault upsert`); if the VTA refuses it, stop and record.
3. Run the provider and the test client.
4. Cases: the listed persona signs in (expect a pairwise `sub`, no `email_verified`, no DID anywhere); a DID not on the
   list is refused at `prove` with no token issued; remove the persona's DID from the allow file mid-sign-in (refused at
   the next step) and after sign-in (refresh and userinfo refused); a code replayed from the log is refused; a code used
   after 60 s is refused; the QR scans on a phone; the test client's files are unchanged.
- Acceptance: every case behaves as stated; results recorded with the versions used.

### Step 2: safe identity

**Goal.** No path lets the provider enter an existing app account by email, and existing accounts can be linked
deliberately. Size: small.

#### Task 2a: linking page (PR)
- `GET /link`, available only for 10 minutes after a sign-in, from the provider's session cookie: per client, the app's
  name and the `sub` with a copy button and one line: "Give this code to the administrator of <app> to connect your
  existing account." No `sub` for another person can be shown.
- Tests: `link_page_needs_a_fresh_session`, `link_page_shows_only_the_signed_in_subject`.

#### Task 2b: claim rules and negative tests (PR)
- Table-driven tests over the claim builder for every client configuration: `email_verified` absent; `email` absent
  unless `synthetic`; the synthetic address never in a configured real domain; no DID in any token or answer.
- An integration test with a test relying party that links by verified email (a small fixture in `tests/`) shows that
  an existing account with a matching address is not entered.
- Acceptance: tests pass; README "Connecting existing accounts" written.

### Step 3: conformance

**Goal.** The OpenID Foundation conformance suite's Config OP and Basic OP test plans pass locally. Size: medium.

- Items already designed in step 1 that the suite checks: `prompt`, `max_age` and `auth_time`, userinfo by POST, both
  client authentication methods, `alg=none` never accepted, code reuse (also after 30 s), unregistered redirect URI,
  `request` and `request_uri` correctly rejected (`request_not_supported`), essential claims handled safely, refresh when
  enabled.
- Task 3a (PR): close whatever the suite finds, each fix with a unit test named for the suite case.
- Task 3b (no PR): run the suite from its published container images, the provider on the same network with a test
  certificate whose name equals the issuer; register two static clients (basic and post); run
  `oidcc-config-certification-test-plan` and `oidcc-basic-certification-test-plan`.
- Task 3c (PR): key rotation without failed sign-ins: two RS256 keys, one active; a test signs with the new key after
  publishing it and shows an old token still verifies against the JWKS until its expiry.
- Acceptance: both plans pass with no failures (warnings listed in the PR); rotation test passes. A failure the layer
  cannot fix cleanly is a stop-and-ask, not a switch of provider.

### Step 4: operations

**Goal.** Someone other than the authors can run the provider. Size: small.

- Task 4a (PR): `/livez` and `/readyz` (store open, signer loaded, allow list readable) per
  [`../04-reference/health-probes.md`](../04-reference/health-probes.md); metrics (sign-ins started, approved, refused by
  reason; tokens issued) on a separate listener, not public, using only what the workspace already uses for metrics
  (stop-and-ask otherwise).
- Task 4b: a `TokenSigner` for one cloud KMS, behind a feature off by default, **only** if its SDK is already in the
  workspace's build; otherwise stop and ask (rule §2.1). **Assumption:** the operator's cloud offers RSA signing with
  non-exportable keys; fallback: local keys only, documented.
- Task 4c (PR): README sections: backup (the subject secret and the allow list), restore test, "provider down"
  behaviour (wallet sign-in fails closed; the app's own sign-in keeps working), key rotation, DID rotation through
  `previous_dids`.
- Acceptance: a restore from backup keeps every `sub` (test with a copied secret); probes tested.

## 5. Testing summary

| Claim | Proved by | Where |
|---|---|---|
| Closed by default; an unlisted DID gets no code | 1a, 1b, 1d; lab 1e | `vti-oidc-provider/tests/`; lab |
| A DID removed from the allow list is refused at the next step | 1a, 1b, 1d; lab 1e | `tests/`; lab |
| An expired or replayed code is refused | 1d; lab 1e | `tests/`; lab |
| The app is not changed | lab 1e | lab |
| No account entered by email | 2b | `tests/` |
| Pairwise subjects, kept across a recorded DID rotation, no DID leaked | 1c, 2b | unit |
| OIDC conformance | step 3 | local suite |
| RS256 reproduces RFC 7515 A.2 and RFC 7520 §4.1; short keys and forbidden header members refused | step 0 | `vta-signing` unit |
| No `rsa`, no OpenSSL, no dependency outside §2.3 | `cargo deny check`, `cargo tree` | CI, review |

Requested testing requirements: none beyond the acceptance tests above.

## 6. What the PR description says (motivation)

Every PR of this plan opens with the same short motivation, then its own content:

- Wallet sign-in (`auth/oob`) reaches only services that implement it. The web apps people already use will not be
  rewritten for it, but almost all of them accept a generic OpenID Connect provider by configuration.
- This crate is that provider: an optional sidecar, `publish = false`, off unless deployed. It changes no
  specification and nothing in the VTA, and it keeps an inbound OIDC surface out of the VTA. Its one shared-crate need,
  RS256 in `vta-signing` behind an off-by-default feature, is step 0's own PR.
- It is closed by default (an allow list of DIDs), never asserts a verified email, gives each app a pairwise subject, and
  signs RS256 as OIDC requires with its own key, through `vta-signing`.
- It depends only on workspace crates and a short list of widely used, organisation-maintained crates (§2.3); what does
  not meet that bar is written here and tested.
- It is tested without any other VTI service, and against the OpenID conformance suite.
- Anything beyond this core (membership and roles from a community, ending app sessions, provisioning, other protocols)
  would be a separate, optional proposal.

## 7. Blocked on whom

| Item | On whom | Blocks | Meanwhile |
|---|---|---|---|
| G1 code location | VTI maintainers | task 1a path | assumed in-tree |
| G2 RS256 in `vta-signing`, and who writes it | VTI maintainers | step 0, then task 1c | step 0 written for either to take |
| G5 a recorded exception under "Default to DIDs" | VTI maintainers | nothing in code | proposed wording in the note |
| G3 `ext` key | VTI maintainers | nothing | request-id map |
| G4 wallet signs in to a service it has not met | a separate wallet change | use beyond the lab | vault entry by hand (1e step 2) |
| QR encoder: write or reuse `qrcode` | VTI maintainers | size of 1b | write our own |
