# An optional OIDC provider: wallet sign-in for existing web apps

Status: **proposal for review, not a plan.** Nothing is built. The maintainers have reviewed it and agreed it as a
design; their decisions are recorded in §5. It asks for no change to the VTA. It asks for two small, additive changes to
shared crates, each its own prerequisite PR: inbound cookies on `vti-oob-server`'s `HttpContext` (§3.2 rule 3) and the
`Ed25519` JOSE algorithm name in `vta-signing` (§3.8). Building it follows the native client libraries of the
developer-kit proposal (PR #3390), where the TypeScript library may come before the Rust client gaps.
Companion to: [`oidc-provider-plan.md`](oidc-provider-plan.md) (the steps, and the dependency rule with the pattern each part follows).
Owner: Brendan A. Miller (proposer).
Last updated: 2026-12-17.

## 0. Summary

Many web apps were written before wallets: they keep their own user table and sessions and sign people in with a
password or an institutional OpenID Connect (OIDC) provider. Most of them can already be pointed at any OIDC provider by
configuration. This note proposes an optional **OIDC provider** that lets such an app offer "sign in with your wallet"
by configuration, where the app's OIDC library can be set to expect ES256 or EdDSA ID tokens (§3.13):

- To the **wallet** it is a relying party of VTI's wallet sign-in, `auth/oob/*`, built on `vti-oob-server`.
- To the **app** it is an OpenID Provider: discovery, the authorization code flow with PKCE, an ES256 ID token (EdDSA
  per app), JWKS and userinfo. It does not sign with RS256, which OpenID Connect Discovery requires: a deliberate
  deviation with a real interoperability cost (§3.13).
- **Who may sign in** is an allow list of DIDs in the provider's configuration, closed by default.

It is a sidecar: a separate binary (`vti-oidc-provider`, `publish = false`), off unless deployed, never compiled into
the VTA. The app receives a per-app pairwise subject, never the DID. No verified email is ever asserted. The VTA mints
the provider's signing keys from its seed, the service identity key and the ID-token keys, and delivers them by
`provision-integration`; the provider signs locally through `vta-signing` and generates only a subject secret.

**Why.** Wallet sign-in today reaches services that implement `auth/oob` themselves. The apps people already use will
not be rewritten for it, but nearly all of them speak OIDC. A small provider is the shortest path from a person's
wallet to those apps, it keeps the VTA free of an inbound OIDC surface, and it gives VTI a working, tested
`auth/oob` relying party that is not tied to any other VTI service.

## 1. Scope

**In scope.** Sign-in to web apps that act as OIDC relying parties; admission by a static allow list; per-app pairwise
subjects that survive a DID rotation the operator records; explicit account linking by subject; refusal of a DID that is
not, or no longer, on the allow list at every step; a short provider session, so `prompt=none` and a second app work
without a second wallet approval (§3.7; one setting turns it off); key handling; the threat model; the dependency rule.

**Not in scope.** Dynamic client registration; the implicit and hybrid flows; `request` and `request_uri` objects;
RP-Initiated Logout; RS256 (§3.8); token revocation and introspection (RFC 7009, RFC 7662); SAML; provisioning; API
tokens; in the core, any change to the VTA or to a specification, and any change to a shared crate beyond the two
prerequisite PRs (§3.2 rule 3, §3.8).

**Lab use and community use.** The core (plan steps 0 to 4) is enough to build, test and try the provider with a static
allow list. Before it is used for community access, two more things are required, not optional (maintainers' decision):
back-channel logout (plan step 5) and admission from a community's membership at a VTC (plan step 6, §3.4).

**What it does not claim.** The provider is a full identity provider for the apps behind it: whoever controls it can
sign in as any of their users (§3.11). The core does not end a session an app has already made; short app sessions do
until back-channel logout is added.

**The wallet shows the person the provider, not the app behind it.** It shows the name it holds for the provider and the
provider's origin (VTI-LNK-104), and no `auth/oob` member carries the app, so naming the app in the wallet needs the
specification changes §3.14 proposes. Until then, where one provider serves several apps, the wallet approval does not
say which. The provider's confirmation page does (§3.2 rule 6), and the person can refuse there, before the app receives
anything.

**Back-channel logout (plan step 5, required before community use).** After the core, the provider tells an app to end its session with a
signed logout token (OpenID Connect Back-Channel Logout 1.0) when it removes a person from the allow list or ends their
provider session early. It helps only an app that can receive a logout token and is reachable from the provider. It does
nothing for other apps, for API tokens or data an app already holds, or for a change the provider does not learn of, such
as one made in the wallet or the VTA. Short app sessions are still needed.

**Possible follow-ups, each separate and optional.** A relay that ends sessions in apps that cannot receive a logout
token; provisioning, non-OIDC apps and API access. Each would be its own proposal and plugs in, where it needs to,
through the one interface in §3.4. None is needed for community use.

## 2. How it works today (read at `origin/main` `2ea752cb3` and, for keys and cookies, `27fd872f4`, 2026-12-17)

- **No OIDC provider exists in VTI.** No discovery document, ID-token endpoint or JWKS in any service. The only ID token
  minted is the SIOPv2 `did-self-issued` token of `vault/proxy-login` (`vta-service/src/operations/vault/proxy_login.rs`),
  which signs a person in *as themselves* to a site that accepts SIOP; it is not a provider an app can configure.
- **The relying-party side of wallet sign-in is a library.** `vti-oob-server` holds the request store, the clocks, the
  long poll and every refusal; a host implements `OobHost` (`vti-oob-server/src/host.rs`): `records`, `service_did`,
  `public_url`, `service_name`, `sign_step`, `verify_authentication`, `verify_assertion`, `accepted_ids`, `gate`,
  `signing_scope`, `audit`, `complete`. `gate` is asked at three points, `Gate::{Known, Proved, Decided}`. For `Known`
  the contract is: "Answer from local records only: a DID the service does not know at all is refused here, unresolved."
  `gate` as a whole is "Read from the live records each time, never from a session." `complete` receives
  `Approved { subject, not_after, record, http, .. }`; `not_after` is the grant's `sessionEndsAt` ("Whatever the host
  issues must end by it") and `record.start_key` is the browser's key `K_b`. `vti-oob-server/tests/flow.rs` is a minimal
  host; `vtc-service/src/trust_tasks/oob_tasks.rs` is the full one in the workspace.
- **Flow names and outcomes.** The wallet posts `claim`, then `prove` carrying the signed `identify` (`Gate::Known`
  before its proof is verified, `Gate::Proved` after), then `respond` carrying the signed `grant` (`Gate::Decided`);
  `grant` and `identify` are never posted alone (`vti-oob-server/src/tasks.rs`). A refusal that may be told is
  `Eligibility::RefusedTelling { reason, told, message }`. `complete` answers `Completion::Issued { display_name,
  ends_at }` (`ends_at` no later than `not_after`), `NotAuthorized` or `Declined { told }` (`src/host.rs`).
- **What the host sees, and when.** `HttpContext` (`src/http.rs`) is a tokio task-local the host's own HTTPS door enters
  with `HttpContext::scope` around the library call (`vtc-service/src/routes/trust_tasks.rs`; `tests/flow.rs`). It
  carries the client address, `User-Agent`, `Origin`, `Host` and the cookies a handler asks the door to *set*; it carries
  no inbound cookies (it has a private field, and `HttpContext::new` is called from outside the crate).
  `handle_request` creates the record and then calls `audit` with stage `requested` and the record
  (its `request_id`), inside that same scope; `redeem` calls `complete` inside the scope of the `redeem` call, with
  `Approved.record.request_id` and `Approved.http`. `HttpContext::current()` reads the context inside that scope. The
  audience is `Copy` and read only from `ext["org.openvtc.session"]` (`src/audience.rs`), so it cannot carry a
  per-request value.
- **Clocks** (`src/record.rs`): `CLAIM_WINDOW_SECS` = 120 from `request`; a claim starts `DECISION_WINDOW_SECS` = 120.
- **Trigger-link host.** `trigger_link(link_host, …)` takes the host as its first argument; `DEFAULT_LINK_HOST` is
  `link.trustoverip.org`, and `check_link_host` refuses a host on the portal's own domain (VTI-LNK-060, VTI-LNK-084;
  `src/util.rs`). The VTC configures it as `sign_in_link_host` (`vtc-service/src/config.rs`).
- **Served `auth/oob` versions** (`vti-oob-server/src/types.rs`): `request`, `claim`, `redeem` 0.2; `prove`, `respond`,
  `grant` 0.3; `identify`, `cancel` 0.1. Newer revisions are pinned in `vti-specs-core/trust-tasks.toml`; the comment in
  `types.rs` says the served set moves to them together with the wallet. The provider follows whatever
  `vti-oob-server` serves.
- **`request` is origin-locked.** `vti-oob-server/src/tasks.rs` refuses `request` unless `Origin` equals the origin of
  the host's `public_url`, so the page that starts a sign-in is served by the provider itself.
- **The trigger link is built in the library**: `vti_oob_server::trigger_link` (`vti-oob-server/src/util.rs`).
- **The browser half exists in TypeScript**: `vtc-service/admin-ui/src/members/oob.ts` with WebCrypto Ed25519 and a
  hand-written JCS (`vtc-service/admin-ui/src/lib/jcs.ts`), no crypto package.
- **`vta-signing` signs what this design needs, except one algorithm name.** `vta-signing/src/key.rs`: `Algorithm` is
  EdDSA, ES256, ML-DSA-44/65/87, with no RSA; `from_jose_name` does not accept `Ed25519` (RFC 9864's fully specified
  name for EdDSA over Ed25519). Its JWS (`src/jws.rs`: `prepare_jws` / `finish_jws` / `sign_jws` over any `Signer`)
  writes `alg` from the key and refuses `FORBIDDEN_HEADER_MEMBERS` (`alg`, `crit`, `b64`, `jwk`, `jku`, `x5u`), so a
  caller cannot write another name.
- **The VTA can mint and deliver these keys.** A DID template's `keys` block declares named slots
  (`vta-sdk/src/did_templates/mod.rs`); the VTA derives an Ed25519 or P-256 key for each from its seed
  (`vta-keys/src/lib.rs`, `derive_additional_signing_key`), and `provision-integration` returns every slot's private key
  in the sealed bundle (`vta-sdk/src/sealed_transfer/template_bootstrap.rs`, `secrets_bundle`). A slot other than
  `signing` must be published in the DID document (`did_templates/validate.rs`).
- **Rotation replaces every key of a DID.** `rotate_did_webvh_keys`
  (`vta-service/src/operations/did_webvh/update/rotate.rs`) gives every verification method a new key of the same
  algorithm and keeps its id.
- **Shared plumbing the provider reuses**: the per-IP rate limiting and trusted-proxy client attribution of
  `vti-common`'s `rate-limit` feature (`vti-common/src/rate_limit.rs`); the receive pipeline and proof verification of
  `vti-trust-task-server` (`src/http.rs`, `src/verify.rs`); Trust Task signing in `vta-sdk` (`src/trust_task_sign.rs`).

## 3. Design

### 3.1 Architecture

```text
  phone: wallet ---- auth/oob claim, prove, respond (HTTPS) -------------+
  (person's VTA signs identify/grant)                                     |
                                                                          v
  browser --- GET /authorize ---> +-----------------------------------------------+
     ^   <--- sign-in page ------ |  vti-oidc-provider serve                      |
     |   --- POST /v1/trust-tasks |   oob:       OobHost impl over vti-oob-server |
     |       request, redeem ---> |   admission: Admission (AllowList)            |
     |   --- GET /signin/qr/<id>  |   op:        discovery, jwks, authorize,      |
     |                            |              token, userinfo                  |
     +-- 302 to app with code --- |   subject:   pairwise sub                     |
                                  |   signer:    vta-signing sign_jws             |
  app ---- POST /token ---------> |              (ES256, EdDSA)                   |
      ---- GET /userinfo -------> |   store:     vti-common Store (fjall)         |
                                  +-----------------------------------------------+
```
*Read it as: every arrow into the provider is HTTPS; at sign-in it calls nothing except DID resolution to verify the
wallet's proofs. It needs the VTA at setup and at key rotation, not at sign-in.*

One provider serves one operator and a small, static set of apps (clients). Each deployment has its own DID, keys and
subject secret.

### 3.2 Sign-in flow

```mermaid
sequenceDiagram
    participant A as App
    participant B as Browser
    participant P as Provider
    participant W as Wallet and VTA
    A->>B: 302 to /authorize (client_id, redirect_uri, state, nonce, PKCE)
    B->>P: GET /authorize
    P-->>B: sign-in page, sets the authorization cookie
    B->>P: auth/oob request (page origin = provider origin)
    P-->>B: request id, number, QR as SVG from /signin/qr/<id>
    W->>P: claim, prove carrying identify (gate Known, Proved), respond carrying grant (gate Decided)
    P-->>B: redeem answers (long poll), complete checks the cookie, sets the session cookie
    B->>P: GET /authorize/resume (cookie)
    P-->>B: confirmation: the signed-in DID and the app, continue or "not me"
    B->>P: POST /authorize/resume (continue)
    P-->>B: 302 to redirect_uri with a one-use code, state and iss
    A->>P: POST /token (client authentication, code, code_verifier)
    P-->>A: id_token (pairwise sub), access_token
    A->>P: GET or POST /userinfo
```
*What to look at: admission is asked before any code exists and again at every later step; the code is bound to the
browser that started the request by the authorization cookie, not only by `state`.*

Rules:
1. `/authorize` accepts GET (query) and POST (form) (OIDC Core §3.1.2.1). It first validates `client_id` and the exact
   `redirect_uri` (simple string comparison with a registered one, RFC 3986 §6.2.1); an error there is shown on the
   provider's own page and never redirected (RFC 6749 §4.1.2.1). Every later error is redirected to that URI with
   `error`, `state` (exactly as received) and `iss` (RFC 9207 §2), never with a code: `unsupported_response_type`
   unless `response_type=code`; `invalid_scope` unless `scope` contains `openid`; `invalid_request` for a repeated
   parameter (RFC 6749 §3.1), a missing PKCE challenge where one is required (public clients and clients configured
   `require_pkce = true`) or a method other than `S256` (RFC 7636 §4.4.1); `request_not_supported`,
   `request_uri_not_supported` or `registration_not_supported` for those parameters (OIDC Core §3.1.2.6). A
   `response_mode` other than `query` is answered `400` on the provider's page with no error parameters (OIDC Core
   §3.1.2.6). `prompt`: `none` with any other value is `invalid_request`; `none` issues a code only from a live session
   (§3.7) in which the person has already confirmed this client, answers `consent_required` when the session exists
   but this client was never confirmed in it, and otherwise answers `login_required`, all with no page; `login` (or `max_age=0`) always starts a new wallet
   sign-in; `consent` and `select_account` are met by the confirmation of rule 6; unknown values are ignored.
   `max_age` older than the session's `auth_time` starts a new wallet sign-in. `id_token_hint` is verified as an ID
   token this provider signed (`vta_signing::verify_jws` against its own current and retired public keys; `exp` not
   enforced, OIDC Core §3.1.2.2); its `sub` is compared with the person's `sub` for the client its own `aud` names
   (pairwise subjects differ by sector), a hint whose `aud` names no registered client is `invalid_request`, and if
   the person who is or becomes signed in is not the hint's person the answer is `login_required`. `display`, `ui_locales`, `claims_locales`, `acr_values`, `login_hint`, `claims` and
   unknown parameters are accepted and ignored (OIDC Core §15.1 requires only that they cause no error).
2. It stores an **authorization request** under a random 128-bit id, sets it in a `__Host-` cookie (`Secure`,
   `HttpOnly`, `SameSite=Lax`, path `/`), and serves the sign-in page. The cookie and the authorization request live
   `CLAIM_WINDOW_SECS + DECISION_WINDOW_SECS` plus a 60 s margin to reach `/authorize/resume`: 300 s at the library's
   current constants, computed from them, not copied. If the browser holds a live provider session (§3.7) that rule 1
   allows and admission still admits, the wallet is skipped: the session's subject and `auth_time` are recorded against
   the new authorization request by the same first-and-only compare-and-set as rule 5, then `prompt=none` gets its
   code at once (for a confirmed client) and anything else goes to the confirmation of rule 6. Every HTML page the provider serves sends `Content-Security-Policy: frame-ancestors
   'none'` and `X-Frame-Options: DENY` (clickjacking: OIDC Core §3.1.2.3, RFC 6749 §10.13, RFC 9700 §4.16), and
   `/authorize` sends no CORS headers (RFC 9700 §2.6).
3. **Binding the `auth/oob` request to the browser.** This needs one small prerequisite change to `vti-oob-server`
   (plan step 0a): `HttpContext` also carries the cookies the request arrived with. The change is additive
   (`HttpContext::new` keeps its signature; a second constructor takes the `Cookie` header). The page creates `K_b` and
   sends `auth/oob/request` to the provider's own `/v1/trust-tasks` door (§3.3). That door puts the request's cookies on
   the `HttpContext`. For a `request` document it refuses before dispatch unless the `__Host-` cookie names a live
   authorization request that is not yet approved (by a wallet or from a session) and has no binding yet. It then runs
   the library call inside `HttpContext::scope`. `vti-oob-server` calls `audit` with stage `requested` after it creates
   the record and inside that scope (§2), so there the provider reads the cookie from `HttpContext::current()` and binds
   the two: a compare-and-set on the authorization request's record in the provider's store (set its binding to
   `request_id` only if none is set), then `request_id` → authorization request id (keyspace `oob_bindings`). The door's
   check is the fast refusal; the compare-and-set is what makes one binding per authorization request hold, so two
   concurrent `request`s for one cookie (two tabs, a replayed page) cannot both bind. If either write fails or the
   compare-and-set loses, the library's request stands but can never complete (rule 5): fail closed. The `request`
   carries no new `ext` member.
4. The page shows the QR as an SVG image from `GET /signin/qr/<request id>`: the provider renders
   `vti_oob_server::trigger_link` (with the configured `link_host`, §2) for a request it holds and has not yet seen
   claimed, and nothing else, so there is no
   endpoint that turns arbitrary text into a QR code. It renders it with the workspace's `qrcode` exactly as
   `vtc-service` renders the community DID (`did_qr_svg`, plan §2.4). The number is shown beside it.
5. The wallet posts `claim`, then `prove` carrying `identify`, then `respond` carrying `grant`; `gate` answers from
   admission (§3.4). The page's `redeem` long poll, signed with `K_b` and sent through the same door (so its
   `HttpContext` holds the `redeem` connection's cookie), ends the exchange: `vti-oob-server` checks that `K_b` sent
   it and that the grant's `sessionEndsAt` has not passed, then calls `complete` with `Approved`. In `complete` the
   provider requires the cookie on `approved.http` to equal the authorization request id bound to `approved.record.request_id`,
   asks admission again (`decide`), records the subject DID, `not_after` and `auth_time` against that authorization
   request by compare-and-set (only if no approval is set, so a second approval cannot overwrite the first before
   `/authorize/resume`), creates the provider session (§3.7) under a fresh random id, deleting any session row the
   browser's cookie named before (never reusing or accepting an id it did not just issue), and sets its `__Host-`
   cookie through `HttpContext` (as
   `auth/oob/redeem` 0.2 asks a service to deliver the session: `Secure; HttpOnly; SameSite=Lax` cookies, no token in
   the body), and returns `Completion::Issued { display_name, ends_at }`, with `display_name` the provider's
   `service_name` and `ends_at` the session's end, never later than `not_after`. A missing or different
   cookie, a missing binding, an approval already set or `Unavailable` is `Completion::NotAuthorized`; `Refuse` is `Completion::Declined { told:
   "notAdmitted" }`.
6. The page navigates to `/authorize/resume`. It does so also when the `redeem` response is lost (a network error
   after the provider completed, or a retried `redeem` answered as consumed or unknown): `vti-oob-server` spends the
   request whatever `complete` answers, so `/authorize/resume` decides from the stored approval alone. `GET
   /authorize/resume` requires the cookie and an approved record (or a live session, rule 2) and shows a confirmation:
   the signed-in DID and the app's name, with "Continue" and "Not me" (`auth/oob/redeem` 0.2 asks the starter to show
   the identity and let the person refuse it before the session is used; refusing signs out at once). The page names the
   app by its configured `app_name` (the client id when there is none), shows the DID shortened with the full value
   available, and says that "Not me" also ends the person's sign-in with this provider while an app's own "Log out" does
   not (the provider has no end-session endpoint). Every provider page, errors included, carries a viewport and the
   provider's own stylesheet under `style-src 'self'`; an error page links back to an app only when the browser's live
   session already confirmed a registered client, to the origin of its registered redirect URI. `POST
   /authorize/resume` requires an `Origin` header equal to the provider's origin (a missing one is refused) and a form
   field carrying the authorization request id, equal to the cookie's; it asks admission again; "Continue" mints a one-use code (256 random
   bits, 60 s), adds the client to the session's confirmed clients, and redirects with `code`, `state` and `iss`; "Not me" ends the provider session and redirects with
   `error=access_denied`. A sign-in that ended without approval (declined, refused by admission, expired) also
   redirects with `access_denied`, `state` and `iss` while the authorization request is live (RFC 6749 §4.1.2.1); once
   it has expired there is no trusted redirect URI left, and the provider shows its own error page. Redirects are
   `302`, never `307` (RFC 9700 §4.12).
7. `/token` takes a form body by POST only, and refuses client credentials in the query. It authenticates the client
   (`client_secret_basic`, with the id and secret form-decoded as RFC 6749 §2.3.1 requires, or `client_secret_post`,
   as registered; `none` with PKCE for a public client; §3.8): a failure is `invalid_client`, as `401` with
   `WWW-Authenticate: Basic` when the client tried Basic (RFC 6749 §5.2). It checks that the code was issued to this
   client, the `redirect_uri` is identical to the authorization request's, and `code_verifier` matches the stored S256
   challenge; a `code_verifier` for a code issued without a challenge is refused (PKCE downgrade, RFC 9700 §2.1.1). It
   marks the code used (kept until it expires, so a second use is detected, refused as `invalid_grant` and revokes the
   tokens issued from it, RFC 6749 §4.1.2), asks admission again, and returns the ID token, an access token
   (`token_type` `Bearer`, `expires_in`) and, for clients configured for it, a refresh token. Every `/token` and
   `/userinfo` response, errors included, carries `Cache-Control: no-store` and `Pragma: no-cache` (RFC 6749 §5.1,
   OIDC Core §3.1.3.3).
8. `/userinfo` accepts GET and POST, the token in the `Authorization: Bearer` header or, for POST, in a form body
   (RFC 6750 §2.1, §2.2), never in the query. It answers `application/json` with `sub` always present and equal to the
   ID token's for that client (OIDC Core §5.3.2). A missing token is `401` with `WWW-Authenticate: Bearer`; a bad,
   expired or revoked token, or a DID admission now refuses, is `401` with `error="invalid_token"` (RFC 6750 §3).

### 3.3 The `auth/oob` side

| `OobHost` item | Provider behaviour |
|---|---|
| `Audience` | one audience, the default (a `request` with no `ext["org.openvtc.session"]`), so responses carry no `ext` |
| `records`, `accepted_ids` | keyspaces in the provider's own `vti-common` `Store` |
| `service_did`, `public_url`, `service_name` | from configuration; `public_url` is the origin of the `SignInPortal` service in the provider's DID document |
| `sign_step` | `eddsa-jcs-2022` with the provider DID's `assertionMethod` key, through `vta-sdk`'s `trust_task_sign` |
| `verify_authentication`, `verify_assertion` | `vti_trust_task_server::verify::verify_received_proof` and `verify_received_approval_proof` over a `TrustTaskVmResolver` with the configured DID resolver, as `vtc-service/src/trust_tasks/helpers.rs` calls them |
| `gate(Known, did)` | `Admission::known(did)`: in memory, no I/O; `false` is `Refused { reason }` (vague, as the contract requires) |
| `gate(Proved / Decided, did)` | `Admission::decide(did)`: `Admit` is `Eligible`; `Refuse` is `RefusedTelling { reason, told: "notAdmitted", message }` (the DID has proved it is the signer's, so saying so tells a bystander nothing); `Unavailable` is `Refused` (fail closed) |
| `told_message` | `"notAdmitted"` → "This account is not allowed to sign in here." |
| `signing_scope` | `None`: nothing is signed for the app through the wallet |
| `audit` | a structured log line per event, DIDs as references, never tokens; at stage `requested`, also the `request_id` → authorization request binding (§3.2 rule 3) |
| `complete` | §3.2 rule 5 |

Inbound transport is HTTPS only: `request` and `redeem` come from the browser on the provider's origin, and the wallet
posts the others to the provider's `TrustTaskHTTPS` endpoint. That service's endpoint in the DID document is the
Trust-Task base `<public_url>/v1`, and wallets post to `<base>/trust-tasks` (HTTPS binding 0.2 §6, as
`vta-sdk/src/did_templates/sign_in_portal.rs` and `vtc-host.json`'s `TRUST_TASKS_BASE` compose it), so the door is
`POST /v1/trust-tasks`. The provider builds that door itself on the receive pipeline of `vti-trust-task-server`, as
`vtc-service/src/routes/trust_tasks.rs` does, because it must read the authorization cookie there and put it on the
`HttpContext` (§3.2 rule 3). TSP
and DIDComm are not needed: the provider has no peer of its own to reach (§3.12).

### 3.4 Admission: the allow list, and the one interface

> Admission from the members of a VTC is designed and built in [`oidc-provider-vtc-admission.md`](oidc-provider-vtc-admission.md) (plan step 6); it replaces the open VTC question below. Everything on this page about the allow list stands.

Admission is in configuration, closed by default: with no entry, nobody can sign in.

```toml
[[allow]]
did = "did:webvh:…:alice"            # the DID that signs in now
groups = ["editors"]                 # optional, static; sent as the `groups` claim to clients that ask for it
previous_dids = ["did:key:z6Mk…"]    # optional, oldest first: DIDs this person used before (§3.6)
```

The allow list is its own file, re-read when its modification time changes; a file that does not parse leaves the
provider refusing every sign-in (`Unavailable`) until a valid one is in place. A DID may appear once across all entries,
as `did` or in `previous_dids`; a DID listed only in `previous_dids` is not admitted.

**Fit with `OobHost::gate`.** `Gate::Known` must be answered from local records: the allow list is local, so `known` is
a lookup in memory. `Gate::Proved` and `Gate::Decided` must be read "from the live records each time": `decide` reads
the current allow list, so a DID removed from it is refused at the next gate. The same `decide` is asked at `complete`,
at `/authorize/resume`, at every use of the provider session (§3.7), at `/token` (code and refresh grants) and at `/userinfo`.

The one interface, so that a follow-up can supply admission from elsewhere without changing the provider:

```rust
pub enum Decision {
    /// Let the sign-in through. `groups` feeds the `groups` claim; `subject_key`
    /// is the DID the pairwise subject is derived from (§3.6).
    Admit { groups: Vec<String>, subject_key: String },
    Refuse,
}

/// The admission source could not answer. Always treated as a refusal.
pub struct Unavailable(pub String);

#[async_trait::async_trait]
pub trait Admission: Send + Sync {
    /// `Gate::Known`: local only, no I/O.
    fn known(&self, did: &str) -> bool;
    /// Every later step. Fail closed on `Err`.
    async fn decide(&self, did: &str) -> Result<Decision, Unavailable>;
}
```

The core ships one implementation, `AllowList`. There is no plug-in registry and no other trait.

**Membership at a VTC (required before community use; to be designed, plan step 6).** A second implementation,
`VtcMembers`, admits the members of one community and maps their community roles to `groups`. It is not designed yet;
what the core's interface and the code read so far settle, and what they do not:

- `known` must answer from local records with no I/O, so the provider keeps a local copy of the member DIDs, refreshed
  from the VTC (`vtc/members/list`), and `decide` asks the VTC about the one DID each time
  (`vtc/members/show/0.1`). A VTC that cannot be reached is `Unavailable`: refused.
- `members/show` needs an administrator's signature at the VTC, so the provider's DID needs an administrative entry
  there. **Assumption:** the narrowest built-in or custom role that may call it is used; fallback: ask the VTC for a
  narrow membership-status read.
- A member who rotates their DID at the VTC must keep their `sub` (§3.6): the design has to get the earlier DID from
  the VTC, or the operator records it, as for the allow list.
- Back-channel logout needs the provider to learn of a removal: **Assumption:** it re-asks the VTC, on a short interval,
  about each person it has issued a token to and whose app session may still run; fallback: a removal notice from the
  VTC to the provider, which would be a VTC change.
- It gives the provider a peer to reach, so the transport rule applies: TSP, then DIDComm, then REST (§3.12).

Until it is built, an operator can keep the allow list in step with the community's member list by hand.

### 3.5 Claims

| Claim | Value | Rule |
|---|---|---|
| `iss` | the provider's issuer URL | equals discovery `issuer` exactly |
| `sub` | pairwise (§3.6) | never the DID |
| `aud` | the client id | one audience per token |
| `exp`, `iat` | NumericDate, `exp` = `iat` + 300 s | |
| `auth_time` | when `complete` accepted the wallet grant; a session-based or refreshed token keeps the original | always sent, so `max_age` and an essential `auth_time` request are met (OIDC Core §2) |
| `nonce` | echoed exactly when sent | absent from a refreshed ID token (OIDC Core §12.2) |
| `acr`, `amr`, `azp`, `at_hash` | absent | `acr_values` is accepted and ignored (OIDC Core §15.1) |
| `groups` | the allow-list entry's static `groups`, for clients configured `groups = true` | from nowhere else |
| `email` | only for clients with `email = "synthetic"`: `u-<lowercase hex of the first 16 bytes of the HMAC output the sub encodes>@<synthetic_email_domain>` | never from the wallet or the person |
| `email_verified` | **never sent** | not `true`, not `false`, not a string |
| `name`, `preferred_username` | absent | |

The ID token and userinfo carry the same values. No DID claim is offered. `scope` values other than `openid` and
`email` are ignored, and `offline_access` is ignored too: refresh tokens here never outlive the grant (§3.7), so they are
not offline access (OIDC Core §11).

**Why no verified email.** An app that links an incoming identity to an existing account by a verified email would let
whoever controls the asserted address enter that account. The provider has verified no address, so it asserts none.
Where an app insists on an `email` claim, the synthetic address is unique per person and per sector, lives under a
domain the operator owns, and collides with no real account.

### 3.6 Subjects and account linking

`sub = base64url_nopad(HMAC-SHA256(key = subject_secret, msg = "vti-oidc-provider/sub/v1" || 0x00 || sector || 0x00 ||
subject_key))`, 43 characters. `sector` is the client's `sector_identifier` (default: the host of its first redirect URI,
OIDC Core 1.0 §8.1). `subject_key` comes from admission: for the allow list, the **oldest** DID in the entry's
`previous_dids`, or `did` when there is none. So when a person's DID rotates, the operator moves the old DID into
`previous_dids` and the person keeps the same `sub` in every app; nothing else is stored for it. Two clients on one
sector share a `sub`; others never do (OIDC Core 1.0 §8.1).

The provider never links accounts; the app does, on (issuer, `sub`). **Never by email.** For an existing account, the
person signs in once and the provider's `/link` page (served only for ten minutes after a sign-in, from the provider's
session cookie) shows the `sub` for each app with a one-line instruction for the app's administrator, who adds the link
in the app. A new person gets a new account where the app creates accounts on first sign-in.

The subject secret is backed up; losing it re-identifies every person as new.

### 3.7 Tokens and refusal at each step

- Code 60 s, one use, 256 random bits (RFC 6749 §10.10 asks at most 2^-128 guessing odds). ID token 300 s. Access token
  600 s, **opaque** (256 random bits, stored as its SHA-256), for userinfo only. Refresh token only for clients
  configured for it: opaque, rotated on each use with reuse detection (RFC 9700 §2.2.2), claimed by compare-and-set so
  exactly one concurrent use succeeds (as VTI-SES-030 asks of VTI sessions), at most 8 h and never past the grant's `not_after` (the `Approved` contract). A
  refresh may return a new ID token with the same `iss`, `sub`, `aud` and `auth_time`, a new `iat` and no `nonce`
  (OIDC Core §12.2).
- **The provider session.** `complete` creates one (rule 5 of §3.2): a `sessions` row (subject DID, `auth_time`, end,
  and the client ids the person has confirmed in it) named by a fresh random `__Host-` cookie (`Secure`, `HttpOnly`,
  `SameSite=Lax`, `Max-Age` up to the session's end), ending at the earliest of the grant's
  `not_after` and `auth_time` + `session_max_secs` (default 3600; `0` turns sessions off). It lets `prompt=none` and an
  `id_token_hint` succeed for a client already confirmed in the session, and a second app succeed after its own
  confirmation, without another wallet approval; `prompt=none` for a client not yet confirmed answers
  `consent_required` (OIDC Core §3.1.2.6), as OIDC Core §3.1.2.1 describes and the
  Basic OP test plan checks (`oidcc-prompt-none-logged-in`, `oidcc-id-token-hint`, `oidcc-max-age-10000`). Admission
  is asked at every use. "Not me" (§3.2 rule 6) ends it. **Assumption:** one hour is short enough for a shared
  computer and long enough for a person moving between the operator's apps; fallback: `session_max_secs = 0`, after
  which every sign-in needs the wallet, `prompt=none` always answers `login_required` (which OIDC Core allows) and the
  three tests above fail by design. Because the cookie is `SameSite=Lax`, silent sign-in from a cross-site iframe or a
  cross-site POST does not see the session; apps use top-level redirects.
- Admission is asked at `gate(Proved)`, `gate(Decided)`, `complete`, `/authorize/resume`, every use of the provider
  session, `/token` and `/userinfo`. A DID
  removed from the allow list gets no further code, token, refresh or userinfo answer. VTI-SES-021: "A node MUST NOT
  establish or continue a session for a subject whose entry has been removed, has expired, or no longer confers any
  authority." VTI-SES-022: "A node MUST NOT rely on authority captured at authentication when performing an operation
  later in the session, where this specification requires the authority to be current", which is why a refresh asks
  admission again rather than trusting the sign-in. The provider holds itself to both for its own sessions and tokens.
- A source that cannot answer (`Unavailable`) refuses the step and nothing else: no session is deleted and no
  refresh-token family revoked, and `/token` answers 503 `temporarily_unavailable` without spending the code or the
  refresh token. Only an answer that the DID is not admitted does either. An outage says nothing about the person.
- No ID token, access token, refresh token or session ends later than the grant's `not_after`.
- What this does not reach: a session the app made from an earlier ID token. Plan step 5 ends it for apps that accept a
  logout token (§1).

### 3.8 Keys and secrets

| Design | Pro | Con |
|---|---|---|
| **ES256 by default, EdDSA per app, keys minted by the VTA and signed with locally (chosen)** | no RSA in the workspace; both algorithms are in `vta-signing` already; the VTA custodies the keys with the DID's other keys; no signing call to the VTA, so sign-in does not wait on it | not RS256: a deviation from OIDC Discovery, and apps that only accept RS256 cannot sign in (§3.13); the private keys are also in the provider's secret store |
| RS256 in `vta-signing` behind a feature | works with every app | RSA in a published shared crate, and a key the VTA cannot mint; rejected by the maintainers, to be added later only if a real app needs it |
| VTA-held key through `keys/sign-jws` | key never leaves the VTA | every token waits on the VTA, which puts it in the sign-in path |

- **Two ID-token keys.** The provider's DID template (§3.9) declares, beside the `signing` (Ed25519) and `ka` (X25519)
  slots, the slots `id-token-es256` (P-256) and `id-token-eddsa` (Ed25519). The provider uses no key agreement, but
  `provision-integration` expects a published key-agreement key, so the template has one. The VTA mints them from its seed and `provision-integration`
  delivers them with the service identity key. A separate Ed25519 key keeps ID tokens and `auth/oob` step signatures
  apart.
- **They are published in the DID document**, because a template may not mint an unpublished key in these slots. They
  are listed in `verificationMethod` as `publicKeyMultibase` (the VTA's rotation replaces multibase keys only) and
  referenced by no verification relationship, so a VTI verifier accepts neither for authentication nor assertion. The
  JWKS publishes the same public keys, derived from the delivered private keys.
- **Signing** is `vta_signing::sign_jws(&key, header, JwsPayload::Json(&claims), refuse_x5c)` with header
  `{"typ": "JWT", "kid": …}`; `alg` is written from the key. The only JWT the provider verifies is an `id_token_hint`,
  which must be one it signed itself, with `vta_signing::verify_jws`; no JWT library is used (plan §2).
- **`kid` is the key's JWK thumbprint** (RFC 7638), not the DID URL: rotation keeps the DID URL and changes the key.
- **`Ed25519` as a name.** Discovery lists `ES256`, `EdDSA` and `Ed25519` (RFC 9864), and an app may ask for either
  EdDSA name. `vta-signing` writes only `EdDSA` today, so this needs a small additive change there (plan step 0b).
  **Assumption:** the maintainers take it; fallback: list and issue `EdDSA` only.
- **Rotation is the VTA's, and it rotates everything.** Rotating the provider's DID replaces the service identity key
  and both ID-token keys at once. The provider writes a bootstrap request (`keys request`, keeping its secret), the
  operator seals the context's secrets bundle to it (`pnm keys bundle <context> --recipient <file>`), and the provider
  opens and imports it (`keys import`). A serverless DID's log is served by the provider at the DID's own path
  (`/.well-known/did.jsonl` for a DID with no path), and the import takes the new log with `--did-log`; a log hosted
  anywhere else is republished there. From the import the provider
  signs with the new keys and serves their `kid`s; it keeps the old public keys in the JWKS until the longest-lived
  token signed with them has expired. An app that meets an unknown `kid` fetches the JWKS again (Core §10.1.1); one
  that does not fails until its cache expires. Between the VTA rotation and the import, wallet sign-in fails closed,
  because the provider still signs its `auth/oob` steps with a key the DID document no longer lists. On suspicion of
  compromise the old public keys are dropped at once. **Assumption:** the export after a rotation carries every slot's
  new key (read, not run); fallback: run `setup` again into a new DID.
- **Client secrets** are generated by the provider (`vti-oidc-provider clients new-secret`): 256 random bits shown once;
  configuration holds only their SHA-256, compared in constant time. A random 256-bit secret needs no password hash.
  This is the pattern the workspace already uses for bearer tokens (`vta-hcp/src/token.rs`, with `rand`, `sha2` and
  `subtle`; plan §2.4).
- The subject secret is the one secret the provider generates. It is stored with the keys and is not derived from them,
  so rotation leaves every `sub` unchanged.

### 3.9 Service identity and where its keys live

The provider needs a DID a wallet accepts as a contact: `did:webvh`, qualifying by route A of the contact rule
(VTI-LNK-119), with an Ed25519 key in `authentication` and `assertionMethod`, a `TrustTaskHTTPS` service at the
Trust-Task base `<public_url>/v1` (§3.3) and a `SignInPortal` service at `<public_url>/signin`, whose origin is
`public_url`'s (VTI-LNK-102). The endpoint is HTTPS on a DNS name with no port.

It is provisioned the way the other host services are (`vti-witness/CLAUDE.md`, *Setup*):

- **A template the crate ships**, `vti-oidc-provider/templates/oidc-provider.json` (kind `oidc-provider`): the key slots
  of §3.8 (with `ka` in `keyAgreement`), the two services above from `{URL}`, no messaging service and no `VTARest`. The operator uploads it to their VTA
  with `pnm did-templates create --file`; it is not a `vta-sdk` built-in, so no `vta-sdk` change.
- **Two-phase setup**, as `vti-witness`: `vti-oidc-provider setup --setup-key-out <path>` → a `pnm` grant →
  `vti-oidc-provider setup --from <toml>`, one `provision-integration` with that template. The VTA mints the keys and
  delivers them by `sealed_transfer`.
- **One secret store.** The opened bundle goes to the `[secrets]` backend through `vti_secrets::create_seed_store`, as
  one versioned blob (the shape of `vti-witness/src/keys.rs`) that also holds the retired public keys and the subject
  secret. `provider.toml` holds no secret.

### 3.10 The trigger-link host

`server.link_host`, default `vti_oob_server::DEFAULT_LINK_HOST` (`link.trustoverip.org`), the first argument of
`trigger_link`. `check --config` runs `check_link_host` against `public_url`'s host, so a host on the provider's own
domain is refused (VTI-LNK-060, VTI-LNK-084), as the VTC's `sign_in_link_host` is.

### 3.11 Threat model

| Threat | Mitigation |
|---|---|
| Provider host compromised | Cannot be prevented: it can mint tokens while it holds the keys. Dedicated host, small surface, short tokens; after recovery, rotate the DID in the VTA and drop the old public keys (§3.8) |
| A sign-in code is relayed to an attacker's page | the wallet shows the portal's host before approval (VTI-LNK-104); a reader on the same device as the page refuses a wrong origin (VTI-LNK-105). **A stated risk for a camera scan**, as for any `auth/oob` sign-in; codes are short-lived and single use |
| Someone's code or authorization is injected into another browser | the authorization cookie binds the request to the browser that started it; `state`, PKCE |
| Code interception, open redirect | exact redirect URIs; one-use 60 s codes; client authentication; `iss` in the response |
| Email-based account takeover in the app | no `email_verified`; synthetic address only on request; linking by `sub` only |
| A DID removed from the allow list keeps access | `decide` at every step (§3.7); short app sessions; from plan step 5, a logout token to apps that accept one |
| Someone else at a shared browser uses the provider session | at most an hour and never past the grant; "Not me" ends it; `session_max_secs = 0` turns it off (§3.7) |
| Silent sign-in to an app the person never chose | `prompt=none` only for clients confirmed in the session, else `consent_required` (§3.2 rule 1) |
| Session fixation, or a forged confirmation post | a fresh session id at every `complete`, old row deleted; `Origin` required and the form's authorization id must equal the cookie's (§3.2 rules 5, 6) |
| Page framed to trick a click (clickjacking) | `frame-ancestors 'none'` and `X-Frame-Options: DENY` on every page (§3.2 rule 2) |
| Tokens cached by an intermediary | `Cache-Control: no-store`, `Pragma: no-cache` on `/token` and `/userinfo` (§3.2 rule 7) |
| Allow list unreadable or corrupt | `Unavailable`, every sign-in refused |
| Stolen client secret | 256-bit, per client, stored as a digest; rotate in configuration |
| Malicious or compromised app | pairwise `sub`; minimal claims; no DID |
| QR endpoint abused to render content | it renders only a trigger link for a request the provider holds |
| Flood at `/authorize` or `request` | per-IP limits on every unauthenticated route; a cap on pending requests; 1 MB body cap |
| Logs | never codes, tokens, secrets or keys; DIDs only as references |

### 3.12 Repository rules this follows

- **Transport** (`CLAUDE.md`, "Prefer TSP, then DIDComm, then REST"): the provider's inbound HTTPS doors are
  foreign-protocol interfaces (OAuth / OIDC) and the declared HTTPS binding of `auth/oob`. It makes no
  inter-component call of its own.
- **Wire types**: `auth/oob` types come from the generated `vti-specs-core` crate; nothing is hand-written. OIDC messages
  are foreign and are plain serde types in the provider.
- **Signatures** (`CLAUDE.md`, "Runtime guards to preserve"): "Signatures are made by `vta-signing`. Do not hand-roll
  Ed25519, P-256 or ML-DSA signing, a JWS signing input […] One implementation is what lets a signing fix reach the
  VTA and every service that signs with its own keys." The ID token is a JWS, so it is signed by `vta_signing::sign_jws`
  over a `SigningSecret`; the provider builds no signing input. The `auth/oob` step signatures go through `vta-sdk` as
  the VTI rules ask.
- **`vta-signing`'s own rules** (`vta-signing/CLAUDE.md`) apply to the `Ed25519` name of step 0b: it stays a leaf,
  everything that signs does it through `Signer`, and the bytes of existing formats do not change.
- **Public keys as DIDs** (`CLAUDE.md`, "Default to DIDs wherever we handle public keys"): every VTI-facing key of the
  provider is a DID; the JWKS is the OIDC wire, a foreign protocol. The ID-token keys are Ed25519, or P-256 for a
  foreign protocol, and the VTA mints and custodies them from the seed, so no new exception is needed.
- **Crypto** (`CLAUDE.md`, "Versioning & publishing"): "crypto deps (`ed25519-dalek`, `hpke`, `jsonwebtoken`,
  `aes-gcm`, `aws-lc-rs`) pin a minimum patch. Don't reintroduce `rsa`." The provider uses no RSA and no OpenSSL
  (`deny.toml`); `cargo tree -i rsa` stays empty.
- **Dependencies** (plan §2): first a dependency the workspace already uses, under `deny.toml`; then a high-quality,
  well-maintained crate, only with the maintainers' approval; otherwise our own code, following how `vtc-service` and
  `vti-witness` do the same thing. Every direct dependency of the provider is already in the workspace; none is
  proposed as new.

### 3.13 Standards conformance (design review, 2026-12-17)

This design was checked, requirement by requirement, against the current published texts below. Nothing is built, so
this is a design review only: it does not claim the provider is compliant or certified. What only running it can show
is listed at the end.

**Checked:** OpenID Connect Core 1.0 incorporating errata set 2 and Discovery 1.0 incorporating errata set 2 (both
2023-12-15); RFC 6749, RFC 6750 (2012-10); RFC 7636 (2015-09); RFC 7515, 7517, 7518, 7519 (2015-05); RFC 8414
(2018-06); RFC 9207 (2022-03); RFC 9700 (2025-01); the OpenID conformance suite's `oidcc-basic-certification-test-plan`
and `oidcc-config-certification-test-plan` as published on 2026-12-17; and, for the wallet side, the VTI
specification (`spec/07a-links.md`, `spec/06-sessions-auth.md`, `spec/04-identity-keys.md`) and `auth/oob`
`request` 0.2, `redeem` 0.2 and `grant` 0.3 at the versions `vti-oob-server` serves. RFC 7009, RFC 7662,
RP-Initiated Logout 1.0 was read only to place it out of scope (§1); Back-Channel Logout 1.0 to scope plan step 5,
whose design has not been checked against it requirement by requirement.

| Area | Requirement | Where met |
|---|---|---|
| Mandatory OP features (Core §15.1) | RS256 **not met** (below); `prompt` incl. `none` (`login_required`, `consent_required`) and `login`; `display`, `ui_locales`, `claims_locales`, `acr_values` cause no error; `auth_time`; `max_age` | §3.2 rule 1, §3.5, §3.7, §3.8 |
| Authorization endpoint (Core §3.1.2, RFC 6749 §3.1, §4.1) | GET and POST; exact redirect URI; no redirect on a bad client or redirect URI; errors redirected with `state`; repeated parameters refused | §3.2 rule 1, rule 6 |
| `iss` in responses (RFC 9207) | in success and error responses; advertised in discovery | §3.2 rules 1, 6; plan 1d |
| PKCE (RFC 7636, RFC 9700 §2.1.1) | S256; required for public clients; downgrade refused | §3.2 rules 1, 7 |
| Code (RFC 6749 §4.1.2, §10.10) | short-lived, one use, reuse refused and its tokens revoked, bound to client and redirect URI, 256 bits | §3.2 rule 7, §3.7 |
| Token endpoint (Core §3.1.3, RFC 6749 §5) | client authentication as registered; `invalid_client` 401 for Basic; `Bearer`; `no-store`, `no-cache` | §3.2 rule 7 |
| ID token (Core §2, §3.1.3.6, §10.1) | required claims; `nonce` echoed; ES256 or EdDSA with `kid`; no `none`; no `x5u`/`jku`/`jwk` headers | §3.5, §3.8 |
| Userinfo (Core §5.3, RFC 6750) | GET and POST; Bearer header or form; `sub` always and equal to the ID token's; `WWW-Authenticate` on 401 | §3.2 rule 8 |
| Pairwise `sub` (Core §8.1) | unique per sector, not reversible, deterministic; a sector is required for redirect URIs on several hosts | §3.6; plan §1.2 |
| Refresh (Core §12, RFC 9700 §2.2.2) | bound to client; rotation with reuse detection; ID token rules | §3.7 |
| Keys (Core §10.1.1, RFC 7517, RFC 7518 §3.4, RFC 8037) | rotation with retained old keys; P-256 and Ed25519 | §3.8 |
| Discovery (Discovery §3, §4) | required metadata; RS256 **not listed** (below); `request_uri_parameter_supported` false (its default is true) | plan 1d |
| TLS (Core §16.17, RFC 9700 §2.6) | every endpoint over HTTPS; `https` redirect URIs only | `public_url` is `https`; plan §1.2 |
| Clickjacking and CORS (Core §3.1.2.3, RFC 9700 §2.6, §4.16) | no framing; no CORS on `/authorize` | §3.2 rule 2 |
| `auth/oob` (`redeem` 0.2) | session delivered as cookies; identity shown and refusable before use; membership checked again | §3.2 rules 5, 6 |

**The deliberate deviation: no RS256.** OpenID Connect Discovery 1.0 says of `id_token_signing_alg_values_supported`
that "The algorithm RS256 MUST be included", and Core §15.1 makes RS256 signing mandatory to implement. This provider
does neither, so it is not a fully conformant OpenID Provider. What that means in practice:

- **An app must not expect RS256.** A client's `id_token_signed_response_alg` defaults to RS256, so an app whose
  library keeps that default must be set to ES256 or EdDSA; some libraries follow discovery instead. An app whose
  library only accepts RS256 cannot sign in at all.
- **Libraries differ** (read in their sources on 2026-12-17, not run). Spring Security's ID-token decoder expects RS256
  unless the application's code sets another algorithm, and its list has no EdDSA. `openid-client` (Node, 5.x) expects
  RS256 unless the client's metadata says otherwise. `mod_auth_openidc` can be set to ES256 but offers no EdDSA.
  `go-oidc`, built from discovery, takes the algorithms discovery lists. So ES256 is the safe default and EdDSA only
  works where the library supports it.
- **Conformance suite** (read in its source at `2d80ecf`, not run). The Config OP plan checks that RS256 is listed, so
  it fails and the provider cannot claim that profile. The Basic OP plan's RS256 signature check does not apply to
  statically registered clients, so that plan is expected to pass.
- **Later.** RS256 can be added behind a feature if a real app needs it.

**Other deviations, all allowed.** No `email_verified` and no profile claims, though the `email` and `profile`
scopes may be asked for (Core §5.3.2 lets an OP leave out requested claims; §3.5). Client secrets rather than
asymmetric client authentication (RFC 9700 §2.5 RECOMMENDS asymmetric). Bearer, not sender-constrained, access tokens
(RFC 9700 §2.2.1, SHOULD). No CORS on `/userinfo` (Core §5.3, SHOULD): the apps in scope are server-side. No way for the
person to revoke tokens themselves (Core §16.18, SHOULD): the operator removes the DID. `sector_identifier` is set by
the operator, not fetched from a `sector_identifier_uri`, which belongs to dynamic registration (Core §8.1). Only
the OIDC discovery path is served, not RFC 8414's `oauth-authorization-server`. None of Core §15.2 (dynamic OPs) is
implemented, which is allowed for an OP with pre-configured clients.

**What only running it can prove.** That the code does all of the above; the Basic OP plan passing and the Config OP
plan failing only on RS256 (step 3); that the suite's browser holds the session cookie across its two-authorization tests; and that real wallets
and a real app interoperate (task 1e). The full matrix, with every MUST and SHOULD considered, is kept with the
proposal's working notes, not in the repository.

### 3.14 Naming the app in the wallet: specification changes (proposed)

The wallet's approval is where a person decides, and today it cannot say which app the sign-in is for. These are
proposals, read against `trustoverip/dtgwg-vti-spec` `b72a2f2` and `trustoverip/dtgwg-trust-tasks-tf` `221112ab`; none
is opened.

| Where | Today | Change proposed |
|---|---|---|
| `auth/oob/prove` (`dtgwg-trust-tasks-tf`, `specs/auth/oob/prove/`; a new version after 0.5) | The signed step 2 names the service, origin, purpose, requester signals, identity and signing scope. Its payload is closed (`additionalProperties: false`), and only `deviceEnrol` names a `client` | An optional `application` member (a name and an origin) on a `login` step 2. The service takes it from its own configuration, never from the browser's or the app's request. A wallet shows it, as what the service says, before the person decides |
| VTI-LNK-104 (`dtgwg-vti-spec`, `spec/07a-links.md`) | Before the first request a reader shows the contact's recorded name and portal origin | Add, under an identifier the editors assign or in VTI-LNK-104: where a signed reply names an application the person is being signed in to, a reader MUST show it before approval, beside the recorded name and origin and never in place of them |

- **No change needed to `auth/oob/grant`.** The grant's `contextDigest` already covers the whole signed step 2, so the
  approval is bound to the app that was shown.
- **VTI-LNK-106 then follows.** It already requires a reader to show "what the exchange's tasks require to be shown"
  before approval.
- **Adding the provider on first use needs no change by our reading.** VTI-LNK-101 lets a reader add a service and
  continue with the same link. If the maintainers read it otherwise (G3), a clarification there is needed too.
- **What follows the specifications.** The task pin in `vti-specs-core`, the new version served by `vti-oob-server` with
  a way for a host to name the app (a shared-crate change), the provider filling it in, and the wallet showing it.
- **What works without them.** Everything in the core: sign-in, admission, pairwise subjects, and the app's name on the
  provider's confirmation page. A wallet or service at an older version carries no app name, and sign-in is unchanged.
- **What waits on them.** Only the app's name on the wallet's approval. A second app reached through a live provider
  session involves no wallet approval at all (§3.7), so the confirmation page remains its consent step.
- **Fallback.** An operator who needs the wallet to name the app sooner runs one provider per app, each named after its
  app. It costs a DID, keys and a wallet record per app.
- **What it does not prove.** The name is the provider's statement. It does not verify the app.

## 4. Constraints (cited)

- OpenID Connect Discovery 1.0, `id_token_signing_alg_values_supported`: "The algorithm RS256 MUST be included."
- OpenID Connect Core 1.0 §8.1 (pairwise identifiers, sector identifier); RFC 7636 (PKCE); RFC 9207 (`iss`).
- VTI-LNK-102 (`spec/07a-links.md`): the contact's DID document "MUST list a service of type `SignInPortal` whose
  endpoint is an `https` URL".
- VTI-LNK-105 (`spec/07a-links.md`): a reader that saw the activating page compares its origin with the portal's; "If
  they differ, it MUST stop with `wrong-origin`."
- VTI-SES-021 (`spec/06-sessions-auth.md`), quoted in §3.7.

- VTI-KEY-010 / -011 (`spec/04-identity-keys.md`): "Ed25519 for signatures and X25519 for key agreement are mandatory
  to implement"; "A node MAY support further algorithms, and MUST NOT assume a peer supports any algorithm other than
  those in VTI-KEY-010." ES256 is a further algorithm here, used toward OIDC apps and never assumed of a VTI peer.
  VTI-KEY-012 (identify the algorithm of every published key) is met by the key type in the DID document, and in the
  JWKS by `alg` on the P-256 key and `crv` on the Ed25519 key, which carries no `alg` because it serves both the `EdDSA`
  and the `Ed25519` name. No divergence entry and no VTI specification change is needed.

**Where each change is specified.** The core (plan steps 0 to 4) changes no specification and no pinned task; naming
the app in the wallet would change both (§3.14), and membership admission is designed in plan step 6. The provider consumes
`auth/oob/*` at the versions `vti-oob-server` serves, and adds no new `ext` name or other wire name (§3.2 rule 3).

## 5. Decisions

Taken by the maintainers in review:

- **No RSA.** ID tokens are ES256 by default, EdDSA per app, with keys the VTA mints (§3.8). The missing RS256 is a
  recorded deviation (§3.13). No RS256 change to `vta-signing`, and no new exception under "Default to DIDs".
- **G1. Where the code lives:** a `publish = false` host-service crate `vti-oidc-provider` in this workspace, outside
  `default-members`, like `vti-witness` and `vti-voting-service`.
- **G3. A wallet signing in to a service it has not met:** a wallet that adds the service on an explicit consent screen,
  before it sends anything, meets VTI-LNK-101 ("For `sign-in`, a reader MUST act only for a service already in its own
  records. For one that is not, it MUST send nothing to it until the person has added it to those records."). That
  Keyring change is planned alongside this work (plan step K); until it lands, no one can sign in without a manual step.
- **Cookies:** a prerequisite `vti-oob-server` change, not a task-local in the host (§3.2 rule 3).
- **Before community use:** back-channel logout and admission from VTC membership are required.
- **Order:** agree this design now; build it after the native client libraries of the developer-kit proposal (PR #3390).

Still open:

**G5. Naming the app in the wallet.** Recommendation: take the two specification changes of §3.14 after the core, as
their own proposals; the core does not wait for them. Alternative: leave the app's name to the provider's confirmation
page, and run one provider per app where the wallet must name it.

## 6. Assumptions (collected)

| Assumption | Where | Fallback |
|---|---|---|
| The maintainers take an `Ed25519` algorithm name into `vta-signing` | §3.8, plan step 0b | list and issue `EdDSA` only |
| The apps the operator has can be set to ES256 or EdDSA | §3.13 | RS256 behind a feature, as a later change |
| The secrets export after a VTA rotation carries every key slot | §3.8 | a new provider DID through `setup` |
| The VTC membership design: a narrow enough admin role, and polling to learn of removals | §3.4 | settled in [`oidc-provider-vtc-admission.md`](oidc-provider-vtc-admission.md) (empty-ceiling role, live `show` at every step, no VTC change); the lab results are recorded there |
| The core is useful before the wallet can name the app | §3.14 | one provider per app |
| A static, small client set per provider | §1 | none needed in the core; dynamic registration is out of scope |
| A hand-written provider layer, tested against the OpenID conformance suite, is safer than any available provider crate | §7, plan §2 | fix our layer case by case; broker it behind an existing identity provider where an operator wants a certified front |
| The provider DID is minted by the operator's VTA from the crate's own template, uploaded by the operator | §3.9 | the template becomes a `vta-sdk` built-in, if the maintainers prefer |
| A one-hour provider session is acceptable | §3.7 | `session_max_secs = 0`: no session, three Basic OP tests fail by design |

## 7. Rejected alternatives

- **A Rust OIDC provider crate as the base.** `openidconnect` (a client crate) and several provider crates depend on
  `rsa`, which `deny.toml` bans here; `oxide-auth` issues no ID tokens; the one candidate that fits the crypto rule was
  first published very recently and is not yet widely used, too new to propose as a new dependency. Plan §2.4 has the
  facts.
- **RS256.** Required by OIDC Discovery, and the default of many client libraries, but it needs RSA in a shared crate and
  a key the VTA cannot mint. Rejected for now by the maintainers; see §3.8 and §3.13.
- **Signing through the VTA (`keys/sign-jws`).** It would put the VTA in the path of every sign-in.
- **`jsonwebtoken` for signing.** In the workspace already, so the dependency rule would allow it. The provider only
  signs, and the workspace rule is that `vta-signing` makes signatures, so a JWT library would add a second signing
  path for no gain.
- **A JWS module of the provider's own.** A second JWS signing input beside `vta-signing`'s, which the root `CLAUDE.md`
  forbids ("Signatures are made by `vta-signing`").
- **Ory Hydra with a login and consent app.** A mature, certified issuer, but a separate Go service with a SQL database
  and its own key store, which would put the token issuer outside this workspace's review, CI and dependency rule. Not
  kept as a fallback; an operator who wants such an issuer in front can broker this provider behind one.
- **A Keycloak authenticator or a Dex connector.** Java or Go code in someone else's internal plugin interface.
  Brokering *behind* such a provider, configuring this one as its upstream, needs no code and remains a supported
  deployment.
- **The VTA as the identity provider.** It would add an inbound public OIDC surface to the trust anchor, which the
  sidecar shape keeps out ([`vta-external-accounts.md`](vta-external-accounts.md) rejects plain OIDC federation for the
  same reason).
- **`@openvtc/rp-sdk` (JavaScript).** It speaks `auth/oob` 0.1; current wallets and VTAs speak 0.2 and 0.3. The Rust
  crates are the current implementation.

## 8. References

- Plan, dependencies and the pattern each part follows: [`oidc-provider-plan.md`](oidc-provider-plan.md).
- `vti-oob-server` (`src/host.rs`, `src/tasks.rs`, `src/types.rs`, `src/util.rs`, `tests/flow.rs`);
  `vtc-service/src/trust_tasks/oob_tasks.rs`; `vtc-service/admin-ui/src/members/oob.ts`.
- [`retry-and-idempotency.md`](retry-and-idempotency.md); [`tsp-enablement.md`](tsp-enablement.md);
  [`../04-reference/health-probes.md`](../04-reference/health-probes.md).
- VTI specification: `spec/07a-links.md`, `spec/04-identity-keys.md`, `spec/06-sessions-auth.md`.
- `vta-signing` (`src/key.rs`, `src/jws.rs`, `CLAUDE.md`); `vta-sdk/src/did_templates/`.
- OpenID Connect Core 1.0 and Discovery 1.0 (both incorporating errata set 2), RFC 6749, RFC 6750, RFC 7636, RFC 9207,
  RFC 9700, RFC 7515 (JWS), RFC 7517 (JWK), RFC 7518 (JWA), RFC 7519 (JWT), RFC 7638 (thumbprint), RFC 8037 (EdDSA in
  JOSE), RFC 9864 (`Ed25519`); the OpenID
  conformance suite's Basic OP and Config OP test plans (§3.13).
