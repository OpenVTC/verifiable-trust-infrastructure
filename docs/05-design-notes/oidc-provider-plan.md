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
- **The core stands alone.** Steps 0 to 4 are the core. Nothing in this plan depends on, or mentions in code, any
  follow-up named in the note §1. Steps 5 and 6 are later steps that the core does not need.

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

No CI job runs `node --test` today (the only JavaScript job is `Test (VTC admin UI)`, which runs `npx vitest run` in
`vtc-service/admin-ui`). Task 1b' adds one: `Test (OIDC provider page)` in `.github/workflows/ci.yml`, `actions/setup-node`
pinned by digest as that job pins it, no `npm ci`, `node --test vti-oidc-provider/web/`, gated by `affects` on the
crate's directory.

Before a PR that touches a shared crate (step 0 only), run the workspace set in the root `CLAUDE.md` instead; a
per-crate run compiles a fraction of the tests.

### 0.2 Definition of done (every task)

1. The task's tests exist, are named for the behaviour (requirement id first where one applies, e.g.
   `vti_ses_021_a_did_removed_from_the_allow_list_gets_no_code`), and pass under §0.1.
2. Clippy clean with `-D warnings --all-targets`; `cargo fmt` clean; `check-docs.py` passes (crate map regenerated with
   `python3 scripts/check-docs.py --write` when the crate is added; a row for the note in `docs/README.md`).
3. `cargo deny check` passes, and `cargo tree -p vti-oidc-provider -e normal -i rsa` and `-i openssl-sys` find nothing.
4. Every direct dependency has a row in §2.3; none is new to the workspace without the maintainer's approval.
5. The crate's `CLAUDE.md` and `README.md` say what changed; this plan's `Status:` line names the step completed.
6. The PR body has: what and why (§6), requirement ids, commands run with test counts, what was not run, and a
   "Repo rules" section for every root `CLAUDE.md` rule the diff touches.

### 0.3 Stop and ask (every task)

Stop, write down what was found, and ask the maintainer before continuing when:
- **a new dependency is needed**: no new dependency (a crate not already in the workspace, or any JavaScript package)
  without the maintainer's approval (§2.1 tier 2). A crate already in the workspace may be added, from its workspace
  pin and used as its other users use it; add its row to §2.3 in the same PR;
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
  src/main.rs           clap: `serve --config`, `check --config`, `setup --setup-key-out` / `setup --from` (as
                        vti-witness), `keys generate --kid` (RSA 2048 into the secret store), `clients new-secret`
  src/setup.rs          two-phase setup over provision-integration (note §3.9), as vti-witness/src/setup.rs
  src/keys.rs           ProviderKeyring: one versioned blob in the [secrets] SeedStore (DID secrets bundle, RS256
                        keys by kid, subject secret), as vti-witness/src/keys.rs; Debug names no secret
  templates/oidc-provider.json   the DID template the operator uploads (note §3.9)
  src/lib.rs            library target, so every core is testable without sockets
  src/config.rs         ProviderConfig (§1.2), load + validate
  src/admission.rs      Admission, Decision, Unavailable, AllowList (note §3.4)
  src/store.rs          keyspace names (§1.3), opened through vti-common Store
  src/oob_host.rs       ProviderOobHost: impl OobHost
  src/subject.rs        pairwise sub, synthetic email
  src/signer.rs         TokenSigner over vta_signing::RsaSigningKey (step 0), loaded from ProviderKeyring, JWKS
  src/qr.rs             the trigger link as an SVG QR code through the workspace's `qrcode`, as vtc-service's did_qr.rs
  src/cookie.rs         Set-Cookie / Cookie for the __Host- authorization cookie, as vtc-service's member_portal/cookies.rs
  src/binding.rs        the door's task-local (the request's authorization cookie) and the oob_bindings keyspace
                        (note §3.2 rule 3)
  src/op/{mod,discovery,authorize,token,userinfo,clients,errors,link}.rs
  src/http.rs           router assembly (pub fn router), the /v1/trust-tasks door, rate limits, body cap, health
  web/signin.html       the sign-in page (no inline script; strict CSP)
  web/signin.js         hand-written ES module: K_b, JCS, request, redeem (ported from the admin UI's oob.ts, jcs.ts)
  web/signin.test.js    node:test tests for the module
  tests/                integration tests; tests/support/ holds the fake wallet
conformance/            a separate workspace crate, vti-oidc-provider-conformance (publish = false), step 3 only
```

### 1.2 Configuration (`provider.toml`)

```toml
[server]
public_url = "https://signin.example.org"     # https, DNS host, no port; equals the SignInPortal origin
listen = "0.0.0.0:8443"
trusted_proxies = ["10.0.0.0/8"]               # X-Forwarded-For honoured only from these (vti-common rate_limit)
link_host = "link.trustoverip.org"             # trigger-link host (note §3.10); default DEFAULT_LINK_HOST

[identity]
service_did = "did:webvh:…"                    # written by `setup --from` (note §3.9)
service_name = "Example sign-in"
did_resolver = { … }                           # as the other host services configure theirs

[secrets]                                      # vti_secrets::SecretsConfig, as vti-witness: the DID's keys,
                                               # the RS256 keys and the subject secret; never in this file

[admission]
allow_file = "/etc/vti-oidc-provider/allow.toml"   # note §3.4; absent or empty = nobody

[tokens]                                       # the issuer is `public_url` exactly; there is no second setting
code_ttl_secs = 60
id_token_ttl_secs = 300
access_token_ttl_secs = 600
refresh_token_max_secs = 28800
session_max_secs = 3600                        # the provider session (note §3.7); 0 turns it off

[signing]
keys = [ { kid = "rs256-a", alg = "RS256", active = true } ]   # the key itself is in [secrets] under its kid

[[clients]]
client_id = "app-1"
client_secret_sha256 = "…"                      # from `clients new-secret`; absent for a public client
token_endpoint_auth_method = "client_secret_basic"   # or client_secret_post, or none (public)
redirect_uris = ["https://app.example.org/oidc/callback"]
require_pkce = true                             # default true; `false` only for a confidential client that needs
                                                # it (the conformance clients of step 3); always true for public
sector_identifier = "app.example.org"           # default: host of the first redirect URI
id_token_signed_response_alg = "RS256"          # the only algorithm in the core (note §3.8)
refresh_tokens = false
groups = false                                  # send the allow list's static groups
email = "none"                                  # or "synthetic"
synthetic_email_domain = "users.signin.example.org"
```

`check --config` validates every rule: https URLs without a port, redirect URIs absolute `https` URLs without fragments
(RFC 9700 §2.6 forbids `http` redirect URIs outside native loopback, which the core does not serve), the secret
store opens and holds the DID's keys, the subject secret and every configured `kid`, exactly one active RS256 key, a
`client_secret_sha256` for each confidential client, a client whose redirect URIs are on more than one host has a
`sector_identifier` (OIDC Core 1.0 §8.1), `link_host` passes `vti_oob_server::check_link_host` against `public_url`'s
host, the synthetic domain set when `email = "synthetic"`, and the allow file (each DID once across `did` and
`previous_dids`). Unknown keys are refused (`deny_unknown_fields`). Secrets are zeroized on drop.

### 1.3 Stored state

Keyspaces in the provider's own `vti-common` `Store`, named as `const`s in `src/store.rs`:

| Keyspace | Key | Value | Lifetime |
|---|---|---|---|
| `oob_records` | `auth/oob` request id | `vti-oob-server`'s record | the library's |
| `oob_accepted_ids` | document id | accepted marker | the library's |
| `authz_requests` | 128-bit id (cookie) | client, redirect URI, state, nonce, PKCE challenge, max_age, approved DID, `not_after`, `auth_time` | claim + decision windows + 60 s (300 s now; note §3.2 rule 2) |
| `oob_bindings` | `auth/oob` request id | authorization request id | as `authz_requests` |
| `codes` | SHA-256 of the code | authz request id, issued-at, used flag (a used code is kept, not deleted, so reuse is detected and revokes) | 60 s |
| `sessions` | SHA-256 of the session cookie value | DID, confirmed client ids, `auth_time`, end (note §3.7) | until its end: ≤ `auth_time` + `session_max_secs`, ≤ `not_after` |
| `access_tokens` | SHA-256 of the token | session id, client, expiry | 600 s |
| `refresh_tokens` | SHA-256 of the token | session id, client, family id, expiry | ≤ 8 h, ≤ `not_after` |

No token, code or secret is stored in clear. A sweeper removes expired rows every 60 s. Nothing here needs a backup: the
secret store (the subject secret above all) and the allow list (a file) are what must be backed up.

## 2. Dependencies: the rule, the table, what we write ourselves

### 2.1 The rule

A part of the provider comes from the first of these that fits:

1. **A dependency the workspace already uses**, taken from the root `Cargo.toml` pin (`{ workspace = true }`) and used
   the way the workspace's other services use it. `deny.toml` still applies: no `rsa`, no OpenSSL, a licence on the
   allow-list.
2. **A high-quality, well-maintained crate not yet in the workspace**, proposed to the maintainers with short evidence
   and added only with their approval (§0.3).
3. **Our own code**, small and tested, written the way the workspace's other services write the same thing.

The provider is a host service like `vti-witness` and `vtc-service`, so for each part we looked for how those services
already do it and follow that, with the same crates. Today every direct dependency is tier 1; nothing is proposed under
tier 2. JavaScript follows the same order: the sign-in page uses no npm packages (§2.4).

### 2.2 In-house crates

`vti-oob-server` (`OobHost`, the handlers, `trigger_link`), `vti-trust-task-server` (the receive pipeline, proof
verification), `vti-common` (`Store`, `AppError`, feature `rate-limit` for per-IP limits and trusted-proxy attribution,
`store::test_fixture`, `seed_store::SeedStore`), `vti-secrets` (`create_seed_store`, `SecretsConfig`: the secret store,
as `vti-witness`), `vti-specs-core` (the `auth/oob` types), `vta-sdk` (`trust_task_sign`, `trust_task_proof`,
`provision_integration`, `sealed_transfer`, `did_secrets::DidSecretsBundle`), `vta-signing` with feature `rs256` (step
0: `RsaSigningKey`, `sign_jws`, the public JWK).

### 2.3 Third-party direct dependencies

Every row is tier 1: pinned in the root `Cargo.toml` and taken with `{ workspace = true }`. "Already used by" names one
or two crates that use it the same way, not every user.

| Crate | Role in the provider | Already used by |
|---|---|---|
| `axum` | HTTP server, the `/v1/trust-tasks` door | `vti-witness`, `vtc-service` |
| `tokio` | runtime, the door's `task_local!` | every service |
| `serde`, `serde_json` | serialisation | every service |
| `toml` | `provider.toml` | `vti-witness` |
| `clap` | command line | `vti-witness` |
| `tracing`, `tracing-subscriber` | logs | `vti-witness` |
| `url` | URL parsing and origin checks | `vtc-service`, `vta-sdk` |
| `async-trait` | implementing `OobHost` and `Admission` | `vti-witness`, `vti-oob-server` |
| `trust-tasks-rs` | `TrustTask`, `FreshnessPolicy` in `OobHost` | `vti-witness`, every Trust Task service |
| `affinidi-did-resolver-cache-sdk` | DID resolution for proof verification | `vti-witness` |
| `rand` | client secrets, codes, tokens, authorization request ids | `vta-hcp/src/token.rs:44`, `vtc-service/src/member_portal/cookies.rs:53` |
| `base64` | base64url of ids, tokens and `sub`; Basic authentication | `vta-hcp/src/token.rs:45` |
| `hex` | the synthetic email's local part | `vtc-service/src/member_portal/cookies.rs:54` |
| `sha2` | SHA-256 of client secrets, codes and tokens at rest | `vta-hcp/src/token.rs:59` |
| `hmac` | the pairwise `sub` (HMAC-SHA256 under the subject secret) | `vtc-service/src/relationships/rate_limit.rs:113` |
| `subtle` | constant-time compare of digests | `vti-common/src/backup_transfer/bundle_store.rs:223-225`, `vtc-service/src/routing/csrf.rs:300` |
| `zeroize` | wiping secrets | `vta-hcp/src/token.rs` |
| `qrcode` (features `std`, `svg`) | the trigger link as an SVG QR code | `vtc-service/src/routes/community/did_qr.rs:31-39`, `vta-cli-common/src/qr.rs:24-25` |
| `aws-lc-rs` | RSA 2048 key generation and PKCS#8 export only (`keys generate`); ID tokens are signed through `vta-signing`, which uses it under `rs256` | `vti-webauthn`, `vta-signing` after step 0 |
| `tower` (dev) | `oneshot` for in-process HTTP tests | `vtc-service`, `vti-common` |
| `ed25519-dalek` (dev) | the fake wallet's keys in tests | `vta-sdk`, `vtc-service` |
| `tempfile` (dev) | temporary directories for test stores | `vti-witness` (dev, with `vti_common::store::test_fixture`), `vti-oob-server/tests/flow.rs:221` |

Through `vti-common`'s `rate-limit` feature the build also gets `affinidi-rate-limit` and `ipnetwork`; the provider does
not name them.

### 2.4 What we write, and the pattern each follows

| Part | Pattern followed | Size |
|---|---|---|
| ID-token JWS | none in the provider: `vta_signing::sign_jws` over `RsaSigningKey` (step 0; RFC 7515 / 7520 vectors there). `jsonwebtoken` is in the workspace, but the rule that `vta-signing` makes signatures rules out a second signing path (note §7) | step 0: ~250 lines + ~250 lines of tests in `vta-signing`; `signer.rs` ~80 lines |
| `src/cookie.rs`: the `__Host-` authorization cookie | `vtc-service/src/member_portal/cookies.rs`: `Set-Cookie` built with `format!` (`session_cookie`, line 13), read with `cookie_value` (line 58), appended with `append` (line 72); the `__Host-` name as `member_portal/mod.rs:63`. No cookie crate, as there | ~40 lines |
| Client secrets, codes, access and refresh tokens | `vta-hcp/src/token.rs`: 32 bytes from `rand::fill` (line 44), base64url without padding (line 45), only the SHA-256 stored (line 59), plaintext in `Zeroizing` with a redacting `Debug`; a presented secret checked as `vti-common/src/backup_transfer/bundle_store.rs:223-225` does (hash, then `subtle` `ct_eq`). No password hash: a random 256-bit secret needs none | ~60 lines |
| Pairwise `sub` | `Hmac<Sha256>` as `vtc-service/src/relationships/rate_limit.rs:113` | ~30 lines |
| QR code | nothing of our own: `qrcode` at level M with the SVG renderer and a quiet zone, exactly as `did_qr_svg` (`vtc-service/src/routes/community/did_qr.rs:31-39`) | ~20 lines |
| Test stores | `tempfile::tempdir()` with `vti_common::store::test_fixture::open_with_keyspaces`, as `vti-witness/src/dispatch/tests.rs:14` | none |
| `web/signin.js` | plain ES module, no build step and no npm packages, like the community's default site that `did_qr.rs` serves (`did_qr.rs:4-7`); JCS and the `auth/oob` client ported from the admin UI's hand-written `lib/jcs.ts` and `members/oob.ts`; tests on Node's built-in runner, so the crate has no `package.json` | ~350 lines + tests |
| The OIDC provider layer | no Rust provider crate fits: several depend on `rsa` (banned by `deny.toml`), `oxide-auth` issues no ID tokens, and the one that fits the crypto rule is too new to propose as tier 2 | the core of this plan, §4 |

**Ory Hydra** was the earlier fallback for the provider layer. It is a mature, certified issuer, but a separate Go
service with a SQL database and its own key store, outside this workspace's review and CI; the public repository's
last commit we saw was 2026-07-29 and its last release 2026-03-20. It is a rejected alternative (note §7), not a
fallback. If the conformance run (step 3) fails, we fix our layer; an operator who wants a certified issuer in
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
    S1a["1a crate, config, admission, store, setup"] --> S1b["1b auth/oob host and door"]
    S1b --> S1b2["1b' sign-in page and QR"]
    S1a --> S1c["1c signer, subject"]
    S1b --> S1d["1d OIDC endpoints"]
    S1b2 --> S1e
    S1c --> S1d
    S1d --> S1e["1e lab run"]
    S1e --> S2["2 safe identity"]
    S2 --> S3["3 conformance"]
    S3 --> S4["4 operations"]
    S4 --> S5["5 back-channel logout (later)"]
    S4 --> S6["6 app named in the wallet (later, waits on specs)"]
```
*Step 0 and tasks 1a, 1b can run in parallel; 1c needs step 0 merged (or its branch, by a path dependency, for
local work only). Tasks 1b and 1c can run in parallel after 1a; 1b' and 1d can run in parallel after 1b.*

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
  `store.rs` (§1.3); `keys.rs` (`ProviderKeyring` in the `[secrets]` store) and `setup.rs` (two-phase setup over
  `provision-integration` with `templates/oidc-provider.json`, following `vti-witness/src/setup.rs`); `keys generate
  --kid` adds an RS256 key to the keyring.
- Tests: `config_refuses_http_public_url`, `config_refuses_a_port`, `config_refuses_world_readable_secrets`,
  `config_requires_an_rs256_key`, `config_refuses_unknown_keys`, `an_empty_allow_list_admits_nobody`,
  `known_is_true_only_for_a_listed_did`, `a_previous_did_is_not_admitted`, `a_did_listed_twice_is_refused_at_load`,
  `subject_key_is_the_oldest_previous_did`, `vti_ses_021_a_did_removed_from_the_file_is_refused_at_the_next_decide`,
  `a_corrupt_allow_file_makes_decide_unavailable`, `store_opens_every_keyspace`,
  `config_requires_a_sector_identifier_for_redirects_on_several_hosts`, `config_refuses_a_link_host_on_the_provider_domain`,
  `require_pkce_defaults_to_true`, `config_refuses_an_http_redirect_uri`, `the_keyring_round_trips_and_its_debug_shows_no_secret`,
  `the_template_renders_trust_task_https_at_v1_and_sign_in_portal` (rendered with `vta-sdk`'s template renderer).
- Acceptance: tests pass; `cargo deny check` passes; crate map regenerated. Out of scope: any endpoint.

#### Task 1b: `auth/oob` host and door (PR)
- `oob_host.rs`: `ProviderOobHost` per note §3.3, following `vti-oob-server/tests/flow.rs` for the minimum and
  `vtc-service/src/trust_tasks/oob_tasks.rs` for verification, accepted ids and audit.
- `http.rs` and `binding.rs`: the `/v1/trust-tasks` door as `vtc-service/src/routes/trust_tasks.rs` builds it
  (`HttpContext` with client IP from `trusted_proxies` only, User-Agent, Origin, Host; every response signed), plus the
  binding of note §3.2 rule 3: read the `__Host-` cookie from the headers; refuse a `request` document before dispatch
  unless the cookie names a live, unapproved authorization request with no binding yet; run the library call inside
  `HttpContext::scope` and the provider's own `tokio::task_local!` holding the cookie; in `audit(stage = "requested")`
  set the authorization request's binding by compare-and-set in the provider's store (only if none is set), then write
  `oob_bindings[request_id] = authz id`; in `complete` require the task-local cookie to equal the binding for
  `approved.record.request_id`, and record the approval by compare-and-set (only if no approval is set, else
  `NotAuthorized`), then create the provider session and set its `__Host-` cookie through `HttpContext` (note §3.2
  rule 5, §3.7). Per-IP limits through `vti-common`'s `rate-limit` feature on this door and `/authorize`;
  a cap of 1,000 pending `auth/oob` requests; the 1 MB body cap.
- Tests (Rust): `a_request_from_another_origin_is_refused`, `a_request_without_a_live_authorization_cookie_is_refused`,
  `gate_known_refuses_a_did_not_on_the_allow_list`, `gate_proved_tells_a_proven_did_it_is_not_admitted`,
  `gate_decided_refuses_a_did_removed_meanwhile`, `an_unavailable_allow_list_refuses`,
  `complete_requires_the_authorization_cookie` (redeem with no cookie, and with another live request's cookie: both
  `NotAuthorized`), `the_binding_is_written_at_requested_and_read_at_complete`, `issued_ends_at_is_never_past_not_after`,
  `a_second_request_for_one_authorization_is_refused`, `concurrent_requests_for_one_authorization_bind_only_once`
  (two `request`s with one cookie raced through the door: exactly one binding, the other request never completes),
  `a_second_approval_for_one_authorization_is_refused` (the stored approval keeps the first subject DID),
  `complete_sets_a_secure_httponly_lax_session_cookie_ending_by_not_after` (with `Max-Age` up to the session's end),
  `complete_mints_a_fresh_session_id_and_deletes_the_old_row`, `a_session_id_the_provider_did_not_issue_is_ignored`,
  `a_request_for_an_authorization_already_approved_from_a_session_is_refused`,
  `rate_limit_applies_per_ip`.
- Acceptance: a full `auth/oob` exchange in-process with a fake wallet signer (as `tests/flow.rs` does, but through the
  provider's door, cookie included) ends in an approved authorization request; every refusal above leaves none. If the
  task-local is not visible in `audit` or `complete`, stop and ask (§0.3): the fallback is a prerequisite change to
  `vti-oob-server` (inbound cookies on `HttpContext`), note §6.

#### Task 1b': sign-in page and QR (PR)
- `qr.rs` (`qrcode` as `did_qr_svg` does, §2.4) and `GET /signin/qr/<request id>`: renders `vti_oob_server::trigger_link(link_host,
  …)` for a request in the store that is not yet claimed; anything else is 404. Per-IP limit on this route.
- `web/signin.js`: port of `vtc-service/admin-ui/src/members/oob.ts` and the signing and JCS helpers it uses
  (`lib/console-key.ts`, `lib/jcs.ts`): create `K_b` (WebCrypto Ed25519, non-extractable), send `request` (no `ext`;
  the cookie travels with the same-origin `fetch`), show the QR image and the number in elements marked
  `data-oob-request-id` and `data-oob-match-number` (VTI-LNK-107), long-poll `redeem`, then go to `/authorize/resume` (whose server-rendered confirmation shows the signed-in identity
  and offers "Not me", note §3.2 rule 6, so the page needs no confirmation of its own);
  also go there if the `redeem` response is lost (network error, or a retry answered as consumed or unknown), since
  resume decides from the stored approval (note §3.2 rule 6).
  No inline script, strict CSP with `frame-ancestors 'none'`, and `X-Frame-Options: DENY`. `web/signin.test.js` covers JCS against the Rust canonicaliser's vectors and the
  request document shape.
- CI: the `Test (OIDC provider page)` job of §0.1.
- Tests (Rust): `qr_renders_only_held_requests`, `the_qr_link_uses_the_configured_link_host`.
- Acceptance: tests pass, `node --test` passes locally and in the new CI job.

#### Task 1c: signer, subject (PR; needs step 0)
- `signer.rs`: `keys generate --kid` makes an RSA 2048 key with `aws-lc-rs` and adds its PKCS#8 DER to the
  `ProviderKeyring` (task 1a); loading into `vta_signing::RsaSigningKey`; every ID token through `vta_signing::sign_jws(&key, &{"typ": "JWT", "kid": …},
  JwsPayload::Json(&claims), refuse_x5c)`; JWKS from `PublicKey::to_public_jwk` plus `kid` and `use = "sig"`, from the
  configured public keys only. No JWS code of its own.
- `subject.rs`: note §3.6 formula.
- Tests: `an_rs256_token_verifies_against_the_published_jwk` (with `vta_signing::verify_jws`),
  `generated_keys_are_2048_bit_pkcs8_in_the_keyring`, `the_jwks_has_no_private_members`, `alg_none_is_never_produced`,
  `oidc_core_8_1_two_sectors_get_different_subjects`, `one_sector_gets_one_subject`,
  `a_rotated_did_keeps_its_subject_through_previous_dids`, `synthetic_email_is_unique_per_subject`.
- Acceptance: tests pass; `cargo tree -p vti-oidc-provider -i rsa` finds nothing; `git grep -n "BASE64URL\|signing input"
  vti-oidc-provider/src` finds no JWS assembly.

#### Task 1d: OIDC endpoints (PR)
- `op/*`: discovery at `/.well-known/openid-configuration`, `application/json` (`issuer` = `public_url` exactly,
  `authorization_endpoint`, `token_endpoint`, `userinfo_endpoint`, `jwks_uri`, `response_types_supported = ["code"]`,
  `response_modes_supported = ["query"]`, `grant_types_supported = ["authorization_code"]` plus `"refresh_token"` when
  a client has it (the default would wrongly include `implicit`), `subject_types_supported = ["pairwise"]`,
  `id_token_signing_alg_values_supported = ["RS256"]`, `token_endpoint_auth_methods_supported` from the client set,
  `code_challenge_methods_supported = ["S256"]`, `scopes_supported = ["openid","email"]`, `claims_supported`,
  `claims_parameter_supported = false`, `request_parameter_supported = false`, `request_uri_parameter_supported =
  false` (Discovery's default is `true`), `authorization_response_iss_parameter_supported = true`; an empty list is
  omitted, Discovery §4.2); `/jwks.json`; `/authorize` (GET and POST) and `/authorize/resume` (GET shows the
  confirmation, POST continues or answers "Not me"; note §3.2 rules 1, 2, 6); `/token` (`authorization_code`, and
  `refresh_token` for clients that have it, with rotation, reuse detection and a compare-and-set claim);
  `/userinfo` (note §3.2 rule 8); client secrets compared as SHA-256 digests in constant time; `clients new-secret`.
- Every rule of note §3.2, §3.5 and §3.7: errors redirected with `state` and `iss` once the redirect URI is trusted;
  the provider session (`prompt=none`, `max_age`, `id_token_hint`, "Not me"); code reuse revokes what the code issued;
  refresh never past `not_after`; `decide` at resume, at every session use, token, refresh and userinfo;
  `Cache-Control: no-store` and `Pragma: no-cache` on every `/token` and `/userinfo` response.
- Tests: `an_unregistered_redirect_uri_is_shown_not_redirected`, `pkce_s256_is_checked`, `a_plain_pkce_method_is_refused`,
  `a_code_works_once`, `a_reused_code_revokes_its_tokens`, `an_expired_code_is_refused`,
  `client_secret_basic_and_post_both_work_as_registered`, `a_wrong_secret_is_refused`,
  `vti_ses_021_a_did_removed_from_the_allow_list_gets_no_code`, `vti_ses_022_a_did_removed_from_the_allow_list_gets_no_refresh`,
  `vti_ses_021_userinfo_refuses_a_removed_did`, `email_verified_is_never_sent`, `groups_come_only_from_the_allow_list`,
  `userinfo_matches_the_id_token`, and, each named for the rule it holds:
  `oidc_core_3_1_2_1_authorize_accepts_post`, `rfc6749_3_1_a_repeated_parameter_is_invalid_request`,
  `rfc9207_iss_is_on_success_and_error_redirects`, `rfc6749_4_1_2_1_a_declined_sign_in_redirects_access_denied_with_state`,
  `oidc_core_3_1_2_6_request_and_request_uri_get_their_not_supported_errors`,
  `oidc_core_3_1_2_6_an_unsupported_response_mode_is_400_without_redirect`,
  `oidc_core_15_1_display_locales_acr_values_and_unknown_parameters_cause_no_error`,
  `oidc_core_3_1_2_1_prompt_none_with_another_value_is_invalid_request`,
  `oidc_core_3_1_2_1_prompt_none_without_a_session_is_login_required`,
  `oidc_core_3_1_2_1_prompt_none_with_a_session_issues_a_code_with_the_original_auth_time`,
  `oidc_core_3_1_2_6_prompt_none_for_a_client_not_confirmed_in_the_session_is_consent_required`,
  `a_session_approval_uses_the_first_and_only_compare_and_set`,
  `resume_post_without_origin_or_with_another_authorization_id_is_refused`,
  `oidc_core_3_1_2_2_an_id_token_hint_is_compared_in_its_own_aud_sector`,
  `an_id_token_hint_whose_aud_is_no_registered_client_is_invalid_request`,
  `oidc_core_3_1_2_1_prompt_login_and_max_age_0_need_the_wallet_again`,
  `oidc_core_3_1_2_2_an_id_token_hint_for_another_subject_is_login_required`,
  `oidc_core_3_1_2_2_an_id_token_hint_not_signed_here_is_refused`, `the_session_never_outlives_not_after`,
  `not_me_ends_the_session_and_redirects_access_denied`, `session_max_secs_0_means_no_session`,
  `oidc_core_2_auth_time_is_always_present`, `oidc_core_12_2_a_refreshed_id_token_keeps_sub_and_auth_time_and_has_no_nonce`,
  `vti_ses_030_concurrent_refreshes_succeed_once`, `rfc9700_2_1_1_a_code_verifier_without_a_challenge_is_refused`,
  `rfc7636_4_4_1_a_missing_challenge_for_a_public_client_is_invalid_request`,
  `oidc_core_3_1_3_2_a_code_issued_to_another_client_is_refused`,
  `rfc6749_2_3_1_basic_credentials_are_form_decoded`, `rfc6749_5_2_invalid_client_over_basic_is_401_with_www_authenticate`,
  `rfc6749_5_1_token_and_userinfo_responses_are_no_store`, `rfc6750_3_userinfo_401s_carry_www_authenticate`,
  `rfc6750_2_3_a_query_access_token_is_refused`, `discovery_says_request_uri_parameter_supported_false`,
  `every_page_refuses_framing`.
- Acceptance: tests pass; an in-process run with a fake wallet and a small test OIDC client in `tests/` (built on `tower`
  `oneshot`, not an OIDC client crate) completes the flow.

#### Task 1e: lab run (no PR; results in the step's last PR body)
**Lab:** a VTA and its mediator reachable from a phone over HTTPS by DNS name; a wallet that speaks the served
`auth/oob` versions, holding a test persona whose DID is in the allow list; a generic OIDC test client
(`mod_auth_openidc` in a container, client `app-1`, `OIDCPKCEMethod S256`). **Assumption:** a generic client first
separates our bugs from an app's; fallback: any OIDC client the lab already runs. No other VTI service is involved.
1. Upload `templates/oidc-provider.json` (`pnm did-templates create --file`), run the two-phase `setup` (note §3.9),
   `keys generate --kid rs256-a`; put the persona DID in the allow list.
2. If the wallet does not yet sign in to a service it has not met (note G3), give the persona's VTA a vault entry for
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

**Why a harness.** The suite drives dozens of authorizations, each of which needs a wallet approval, and its browser
automation cannot be expected to run the sign-in page's WebCrypto Ed25519 or scan a QR code. **Assumption:** the
suite's headless browser does not run the page's WebCrypto Ed25519 (not run here; if it does, the harness still works,
it just is not needed for the page). So the suite runs against a harness that plays the browser page and the wallet
in-process for fixture DIDs, and everything the suite checks (the OIDC layer, and the real `auth/oob` host, door,
binding, gates and `complete`) is the production code.

- **Where the harness lives, and why it cannot ship.** A separate workspace crate, `vti-oidc-provider/conformance/`
  (package `vti-oidc-provider-conformance`, `publish = false`, outside `default-members`), whose binary depends on
  `vti-oidc-provider`'s library (`router`, config, keyring). Nothing depends on it. `vti-oidc-provider` gains no cargo
  feature, no flag and no route for it, so the production binary cannot contain it in any build: a dependency cannot
  reach the crate above it. Two checks hold this: a test in `vti-oidc-provider/tests/no_test_wallet.rs` that reads the
  crate's own `Cargo.toml` and fails on any `[features]` entry or dependency naming `conformance`; and a step in the
  `Test (workspace)` job, `cargo tree -p vti-oidc-provider -e normal,build -i vti-oidc-provider-conformance`, which must
  find nothing. The harness binary also refuses to start unless every allow-list DID is a `did:key` whose secret it
  generated itself at start-up (so a real person's DID can never be signed for), and it prints a banner naming itself.
- **What it does.** It serves the production `router` behind one extra axum layer: on `GET /authorize`, it forwards to
  the real handler; a redirect (an error, or a code from a live session) goes back to the suite's browser unchanged.
  When the handler returns the confirmation page instead (a live session), the layer posts "Continue" with the
  browser's cookies. When it returns the sign-in page, the layer takes the `Set-Cookie` and acts as the page (makes `K_b`, posts
  `request` with the cookie and the provider's `Origin`) and as the wallet (`claim`, `prove` carrying `identify`,
  `respond` carrying an approving `grant`, signed by the fixture DID's key, as `vti-oob-server/tests/flow.rs` does),
  then `redeem`s with the cookie, posts "Continue" to the real `/authorize/resume`, and answers the suite's browser
  with that 302 and every cookie the production code set (the provider session included, so the suite's second
  authorization in a two-authorization test sees it). Its browser configuration is therefore only "follow redirects
  to the callback": no page script, no wait step.
- Items already designed in step 1 that the suite checks: `prompt` (`login`, `none` with and without a session),
  `max_age` (1 and 10000) and `auth_time`, `id_token_hint`, authorization by POST, userinfo by GET, POST header and
  POST body, both client authentication methods, `alg=none` never accepted, code reuse (also after 30 s, with the first
  access token refused), unregistered redirect URI, `request` and `request_uri` rejected (`request_not_supported`,
  `request_uri_not_supported`), essential claims handled safely (the `name` warning is expected), refresh when enabled.
  The tests of `oidcc-prompt-none-logged-in`, `oidcc-id-token-hint` and `oidcc-max-age-10000` need the provider session
  (note §3.7), so the harness runs with the default `session_max_secs`. Each of them makes both authorizations with the
  same client, which the first one confirms, so `consent_required` (for a client not confirmed in the session) does not
  arise there; the harness posts the confirmation with the `Origin` header and the authorization id field.
- Task 3a (PR): the harness crate and its two checks above; add it to the workspace `members` (not `default-members`),
  then regenerate the crate map with `python3 scripts/check-docs.py --write` and commit the result (`check-docs.py`
  must pass); tests in the harness that a non-`did:key` allow-list entry stops it, and that a full authorization
  through the layer yields a code.
- Task 3b (PR): close whatever the suite run (3c) finds, each fix with a unit test named for the suite case.
- Task 3c (no PR; results in 3b's PR body): run the suite from its published container images, with the harness on the
  same network and a test certificate whose name equals the issuer; register two static clients (basic and post, both
  `require_pkce = false` as the suite's Basic plan does not send PKCE); run `oidcc-config-certification-test-plan` and
  `oidcc-basic-certification-test-plan`. An agent can run this unattended where it may run containers; no phone or
  person is involved.
- Task 3d (PR): key rotation without failed sign-ins: two RS256 keys, one active; a test signs with the new key after
  publishing it and shows an old token still verifies against the JWKS until its expiry.
- Acceptance: both plans pass with no failures (warnings listed in the PR); rotation test passes; the two
  harness-exclusion checks pass. A failure the layer cannot fix cleanly is a stop-and-ask, not a switch of provider.
  The real page and a real wallet are covered by the lab run (task 1e), not by the suite.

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

### Step 5: back-channel logout (later)

**Goal.** An app that can receive a logout token ends its session when the provider withdraws access (note §1), per
OpenID Connect Back-Channel Logout 1.0. Size: small to medium.

- Task 5a (PR): per client, an optional `backchannel_logout_uri` (`https`) and the longest session the app keeps; a
  `sid` claim in ID tokens; `backchannel_logout_supported` and `backchannel_logout_session_supported` in discovery; a
  record of which `sub` and `sid` each client was given, kept for that longest session, which outlasts the provider
  session.
- Task 5b (PR): on an allow-list removal (checked at start and whenever the list is reloaded) or an early end of a
  provider session, POST a `logout_token` to each recorded client: signed as ID tokens are, `typ` `logout+jwt`, with
  `iss`, `aud`, `sub`, `sid`, `iat`, `exp`, `jti` and `events`, and no `nonce`. Sent with the workspace's HTTP client to
  the configured URI only; retried only after a failure that may pass.
- **Assumption:** an app's longest session can be stated in its client entry; fallback: keep the record for a
  provider-wide limit.
- Acceptance: a removed DID produces one valid token per recorded client with a URI; a client with none is sent nothing;
  an unreachable client does not block the others or the removal; the README says which apps this does not reach.

### Step 6: name the app in the wallet (later, waits on specifications)

**Goal.** The wallet's approval names the app (note §3.14, G5). Starts only once the `auth/oob/prove` version and the
VTI-LNK change are accepted. Size: small here; the wallet change is separate.

- Task 6a (PR): pin the new task version and serve it in `vti-oob-server`, with a way for the host to name the
  application for a request; hosts that name none are unchanged.
- Task 6b (PR): the provider names the app from the client's configuration, never from request parameters.
- The wallet shows it (a separate Keyring change).
- Acceptance: step 2 carries the configured name and origin of the client that started the request and no other; a grant
  over an altered step 2 is refused; a wallet at an older version signs in as before.

**Fallback:** the app's name on the provider's confirmation page; one provider per app where the wallet must name it.

## 5. Testing summary

| Claim | Proved by | Where |
|---|---|---|
| Closed by default; an unlisted DID gets no code | 1a, 1b, 1d; lab 1e | `vti-oidc-provider/tests/`; lab |
| A DID removed from the allow list is refused at the next step | 1a, 1b, 1d; lab 1e | `tests/`; lab |
| An expired or replayed code is refused | 1d; lab 1e | `tests/`; lab |
| The app is not changed | lab 1e | lab |
| No account entered by email | 2b | `tests/` |
| Pairwise subjects, kept across a recorded DID rotation, no DID leaked | 1c, 2b | unit |
| OIDC conformance | step 3 | local suite, against the harness (production code behind a test-only page-and-wallet layer) |
| Each requirement of the design review (note §3.13) | 1d tests named for their section | `tests/` |
| The test wallet cannot ship | 3a | `tests/no_test_wallet.rs`; `cargo tree -i` in CI |
| RS256 reproduces RFC 7515 A.2 and RFC 7520 §4.1; short keys and forbidden header members refused | step 0 | `vta-signing` unit |
| A withdrawn person's session is ended in apps that accept a logout token, and only there | step 5 | `tests/` with a fake app |
| The wallet is told only the app that started the request | step 6 | `vti-oob-server` and `tests/` |
| No `rsa`, no OpenSSL, no dependency new to the workspace without approval (§2.1) | `cargo deny check`, `cargo tree` | CI, review |

Requested testing requirements: none beyond the acceptance tests above.

## 6. What the PR description says (motivation)

Every PR of this plan opens with the same short motivation, then its own content:

- Wallet sign-in (`auth/oob`) reaches only services that implement it. The web apps people already use will not be
  rewritten for it, but almost all of them accept a generic OpenID Connect provider by configuration.
- This crate is that provider: an optional sidecar, `publish = false`, off unless deployed. The core changes no
  specification and nothing in the VTA, and it keeps an inbound OIDC surface out of the VTA. Its one shared-crate need,
  RS256 in `vta-signing` behind an off-by-default feature, is step 0's own PR.
- It is closed by default (an allow list of DIDs), never asserts a verified email, gives each app a pairwise subject, and
  signs RS256 as OIDC requires with its own key, through `vta-signing`.
- It adds no dependency new to the workspace: every crate it uses is one the workspace already uses, in the way
  `vtc-service` and `vti-witness` use it (§2.3); what it writes itself follows their patterns (§2.4).
- It is tested without any other VTI service, and against the OpenID conformance suite.
- Until a wallet offers to add a sign-in service it has not met (note G3), each person must first add the provider to
  their wallet's records by hand: VTI-LNK-101 is a MUST.
- The wallet's approval names the provider, not the app behind it. Naming the app needs a new `auth/oob/prove` version
  and a VTI-LNK change (note §3.14); that is step 6.
- Back-channel logout follows as step 5, for apps that can receive a logout token. Anything else beyond this core
  (membership and roles from a community, a relay for apps without back-channel logout, provisioning, other protocols)
  would be a separate, optional proposal.

## 7. Blocked on whom

| Item | On whom | Blocks | Meanwhile |
|---|---|---|---|
| G1 code location | VTI maintainers | task 1a path | assumed in-tree |
| G2 RS256 in `vta-signing`, and who writes it | VTI maintainers | step 0, then task 1c | step 0 written for either to take |
| G3 wallet signs in to a service it has not met (VTI-LNK-101) | a separate wallet change | use beyond the lab without a manual add | vault entry by hand (1e step 2) |
| G5 specification changes to name the app (note §3.14) | specification editors (`dtgwg-trust-tasks-tf`, `dtgwg-vti-spec`), then Keyring | step 6 | the confirmation page; one provider per app |
| G4 a recorded exception under "Default to DIDs" | VTI maintainers | nothing in code | proposed wording in the note |
