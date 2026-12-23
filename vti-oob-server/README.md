# vti-oob-server

The approving side of wallet sign-in started by a trigger link: the `auth/oob/*` Trust Task family, where a wallet approves a key `K_b` that a browser holds. The crate is independent of what the service grants for that key.

Used by:
- **`vtc-service`**: member-portal and operator-console sign-in. `redeem` issues a session and its cookies.
- **The VTN service**, in [OpenVTC/verifiable-trust-network](https://github.com/OpenVTC/verifiable-trust-network). It has no cookies or sessions: `redeem` registers `K_b` as a key delegated to act as the approver for a fixed `signingScope`, for a bounded time. It depends on this crate, never the reverse.

## The flow

1. `request`: the browser opens a request under `K_b`, over HTTPS, from the service's own origin (T19).
2. `claim`: a wallet claims it with a throwaway `K_a`. The service answers with step 1, signed as the version requires (below).
3. `prove`: the wallet carries the approver's `identify`, signed for `authentication`, and the number shown on the screen. The service answers with step 2, signed like step 1.
4. `respond`: the wallet carries the approver's `grant`, signed for `assertionMethod` (grant 0.3, 0.4) or for `authentication` (grant 0.5), bound to step 2 by `contextDigest`.
5. `redeem`: the browser long-polls under `K_b`. On approval the request is consumed once and the host issues its result.
6. `cancel`: either party ends the request.

### Two exchanges

| Exchange | Wallet's tasks | Step 1 and step 2 signed |
|---|---|---|
| Operational | `claim/0.4`, `prove/0.6` (carrying `identify/0.2`), `respond/0.4` (carrying `grant/0.4`) or `respond/0.5` (carrying `grant/0.5`) | with a key the service lists under `authentication`, for `authentication`, addressed to `K_a` |
| Attested | `claim/0.2`, `prove/0.3` (carrying `identify/0.1`), `respond/0.3` (carrying `grant/0.3`) | for `assertionMethod` |

`request/0.2`, `redeem/0.7` and `0.2`, and `cancel/0.1` serve both, for `purpose: login` only. Under `redeem/0.7` "not yet" is a `trust-task-next-step/0.1` whose hint is the spec's `PendingHint`, a declined or cancelled request is the response `{ state }` (a decline decided after the person approved may carry `reason: notAdministrator`, never one at `prove`), a failed re-check at redeem is `{ state: declined }`, and a consumed request is `requestExpired`. `redeem/0.2` keeps its error-shaped answers unchanged, including the undeclared `details.reason` on `declined` (a divergence recorded until 0.2 is retired). A service at key assurance level 2 or 3 must not serve the attested exchange (VTI-KEY-087): its `OobHost::serves_attested_steps` answers `false`, and `claim/0.2`, `prove/0.3` and `respond/0.3` are refused as `unsupportedVersion` before anything is read or changed. The exchange is fixed at the claim: a `prove` of the other exchange is refused (`notAuthorized`) and declines the request. `respond` and `cancel` replies are signed as the request's last step was, or for `authentication` once the attested exchange is not served (VTI-KEY-081). `respond` accepts only the grant version its `prove` offered towards (CONVENTIONS 0.2 §5 rules 3a, 3b). `respond/0.5` carries `grant/0.5`, the version an approver at key level 2 or 3 signs with its `operational` key for `authentication` (VTI-KEY-089); it answers a `prove/0.6` offered towards grant 0.4 as well as 0.4 does.

Every `prove` refused from the first check that reads the carried `identify` on is held to a floor (`OobHost::prove_refusal_floor`, two seconds by default). `Gate::Known` refuses a DID the service does not know after one local lookup, while a DID it knows is resolved before its proof can fail; unpadded, the response time would say whether a DID is in the service's records (T15, VTI-OPS-035), although both answers are the same `notAuthorized` (prove service item 7). A successful `prove` is not held. Only the lock holder of a claimed request is held, once per request (every refusal ends it: declined, or expired if its window lapsed while the step ran; every refusal is audited as `proofFailed`, including one whose request had already expired or been cancelled). Nothing shared is held during the wait: before it, the handler gives back the slot a messaging transport handed it (`vti_common::inbound_slot`), so a burst of held answers cannot pin the transport's inbound pool. A host whose messaging transport bounds handlers with a shared pool must run each handler inside `vti_common::inbound_slot::hold` (vtc-service and `vti_common::host_session` do); otherwise the wait keeps its permit. Over HTTPS only the caller's own connection waits. A refusal is answered at `max(floor, elapsed)`, so a resolution of the approver's DID slower than the floor still shows through it. That leak is accepted: bounding resolution below the floor would refuse legitimate approvers whose DIDs are slow to resolve. Resolution is bounded only as a resource (`OobHost::carried_proof_timeout`, 10 s by default), and when that bound fires the audited reason is "approver DID did not resolve in time".

The crate owns the request store and its compare-and-set, the claim and decision clocks, the long poll and its caps, the `did:key` precheck (T21), the carried-document checks (type, issuer, recipient, freshness, purpose, proof, replay of the carried `id`, T7), the context binding, and every refusal the family defines, in the order of `design-docs/vtc-qr-login-design.md` §7.3 to §7.6.

## What a service supplies

`OobHost`, one async trait:

| Method | What |
|---|---|
| `records` | The keyspace for the `oob_req:*` rows. The host sweeps it with `sweep`. |
| `service_did`, `public_url`, `service_name` | Its DID (the carried documents' recipient), its origin, the name the wallet shows |
| `locate` | Optional: the starter's location from a local database |
| `serves_attested_steps` | Whether the service may answer the attested exchange: `false` at key assurance level 2 or 3 (VTI-KEY-087) |
| `sign_step` | Signs steps 1 and 2 and the `respond` and `cancel` answers, as the `StepProof` asked for says: `Attestation` (`assertionMethod`) or `Authentication` (a key listed under `authentication`) |
| `verify_authentication` | Verify a carried `identify` document's proof as received, for `authentication` |
| `verify_grant` | Verify a carried grant's proof as received, under the relationship its version names (`assertionMethod` for grant 0.3 and 0.4, `authentication` for 0.5 — `vta_sdk::trust_task_proof::required_proof_purpose`), and from an approver at key level 2 or 3 only under its `operational` key (VTI-KEY-089, VTI-KEY-234; `vta_sdk::key_assurance::approver::require_approver_method`) |
| `acts_for_approver` | Whether the signer is a key the host records as acting for someone (a delegated or sign-in key); such a key's grant is refused in every version (VTI-KEY-235) |
| `freshness_policy`, `accepted_ids` | The acceptance window and the accepted-id record carried documents are held to. The default window, `carried_freshness_policy`, accepts a carried document up to five minutes old (plus the skew), `issuedAt` required, and lets a stated `expiresAt` only shorten that, so a carried `id` is remembered for minutes, never the thirty days a sender's `expiresAt` could claim under the spine's window |
| `prove_refusal_floor` | The least time a refused `prove` takes to answer: two seconds by default (`DEFAULT_PROVE_REFUSAL_FLOOR`). Lower it only in tests |
| `carried_proof_timeout` | The longest verifying a carried `identify` (resolving the approver's DID) may take: ten seconds by default (`DEFAULT_CARRIED_PROOF_TIMEOUT`). A resource bound, not a timing defence |
| `gate` | Who may approve, per audience, at three fixed points (`Gate::Known` before resolution, `Gate::Proved`, `Gate::Decided`), and how a refusal reads. Only a `RefusedTelling` at `Gate::Decided` (an approving grant at `respond`) tells the starter why; at `Known` and `Proved` the person has not yet seen step 2 or approved, so the crate reads it as a plain `Refused` (VTI-OPS-035). The wallet's `notAuthorized` never carries `details` |
| `told_message` | The message `redeem` carries for a reason the starter is told |
| `signing_scope` | The `signingScope` step 2 offers, per audience |
| `audit` | The audit sink |
| `complete` | What `redeem` issues for a consumed approval: `Issued`, `NotAuthorized` or `Declined` |
| `reject_app_error`, `messages` | Optional: error rendering and the messages that name the host's surface |

Its associated type `Audience` is the host's set of audiences, read from `ext["org.openvtc.session"]` and signed into steps 1 and 2. A host with one audience implements it as a one-variant enum.

The entry points are `precheck` (in the spine's before-proof hook) and `dispatch` (for any type in `URIS`). The HTTPS door wraps the call in `HttpContext::scope`.

The request's cookies reach the host too: the door builds the context with `HttpContext::with_cookies` (the `Cookie` header values) and a host reads one with `HttpContext::cookie(name)`. Two cookies of one name are refused with `DuplicateCookie`. `HttpContext::new` is unchanged and carries no cookies, and `Debug` prints cookie names, never values.

`delegation` reads a key a grant armed as its approver: `covers` (scope match and the excluded families), `record`, and `armed`, which takes the host's row type (`DelegatedKey`) and liveness binding (`DelegationLiveness`, or `AlwaysLive`).

This crate depends on no service. It reads the generated `auth/oob` types from `vti-specs-core`, and nothing else from the specification crates.
