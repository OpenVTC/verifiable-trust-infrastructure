# Wallet sign-in with a second factor: a passkey the community checks

Status: **proposal** (2026-12-03, revised 2026-12-28 after review). Nothing here
is built or specified. In each phase the specification text (§8) comes before
the code (§12). Two decisions are open (§11.1); the note is written around the
recommended answer to each. Every `file:line` is at `main` `8da87dcc0`.

## 0. Summary

A member signs in to a community's website from an ordinary browser by
approving on a wallet (`auth/oob`: claim, identify, prove, grant, respond,
redeem). No browser extension is involved. Today that one approval is the whole
sign-in: `redeem` mints an `aal2` session for the member portal or the operator
console, and nothing on the community's side can ask for more.

This note proposes that **the community decides, per audience, whether a
wallet sign-in must be followed by a passkey the community verifies itself**:

1. A rule in the VTC's configuration, `[auth.second_factor] member|admin =
   "none"|"passkey"`, later also a consent-gated policy purpose that can only
   raise it (§4.2, §4.7).
2. The rule is met by **evidence of the passkey**, `"passkey"` in the session's
   `amr`, not by its `acr`. It applies at once to every live session, including
   those minted before the rule was raised. `acr` keeps its meaning and is
   never lowered (§4.1).
3. **Member portal.** A new second-factor ceremony over `member_passkeys`
   (§4.3); a gate that refuses a session without the evidence, except on the
   routes that provide it, end the session or read its state (§4.4); no passkey
   registration without it, except with an administrator's one-time allowance.
4. **Operator console.** The console acts through documents signed by
   **console keys**, which never consult a session. So the rule is enforced on
   the keys: under it a key is enrolled only with a passkey gesture, and only a
   key enrolled that way is accepted (§4.5).
5. An administrator who signed in with a wallet and has no extension can set up
   a console key with the identity's own authorization, carried inside an admin
   sign-in (§4.9), while the admin rule is `"none"`; under the rule, with a
   passkey (which may live on their phone and be used from the browser by QR).

**What the rule does not cover** (§11.1, D2): a document signed directly by the
administrator's or member's own DID, by a wallet, `cnm`, a bridge or an
integration. That is control of the identity itself, not a browser sign-in. The
`vti-oidc-provider` service, a separate `auth/oob` host, is also out of scope.

The second factor needs no new `auth/oob` message. The wallet's part ends at
`respond`; the passkey step runs in the browser, on the community's origin,
against a credential the community holds. A wallet can already show which
audience a sign-in opens: the VTC signs `admin` into step 1 and step 2, and a
sign-in with no audience extension is a `member` one (§1.1). §4.9, which is
about console keys only, needs one specification change (§8).

Hardening at the VTA (the VTA checking step 2, a decline grant, attestation) is
in §5; device-bound passkeys for administrators are in §6.

## 1. Where things stand

### 1.1 A wallet sign-in today

1. The SPA builds the trigger (`auth/oob/request`) with
   `ext["org.openvtc.session"].audience` set to `"member"` (the default when the
   member is absent) or `"admin"` (`vtc-service/src/member_portal/oob.rs:58-112`,
   `SessionAudience::from_ext` at :84; the SPA sets it in
   `vtc-service/admin-ui/src/members/oob.ts:289`; `pages/Login.tsx:396` passes
   `audience="admin"`). A request whose `org.openvtc.session` member has no
   `audience` is refused (`member_portal/oob.rs:94-96`).
2. For the `admin` audience the VTC puts the audience in the **payload** `ext`
   of step 1 (`vti-oob-server/src/tasks.rs:1009-1017`), and step 2 is built from
   step 1 as stored, `ext` included (:1292-1294). A `member` sign-in carries no
   `ext`, which a wallet reads as `member`. There are two exchanges. The
   attested one (claim 0.2, prove 0.3, respond 0.3) signs the steps for
   `assertionMethod` and is served only at community key level 1; the
   operational one (claim 0.4, prove 0.6 with identify 0.2, respond 0.4 or 0.5)
   signs them for `authentication`, and new communities default to level 2
   (`vtc-service/src/trust_tasks/oob_tasks.rs:1-40`). In both, the grant binds
   step 2 by `contextDigest`, which the VTC checks at `respond`. So a wallet
   that verifies the steps already knows, from community-signed data, which
   audience the session will be minted for. `vta-browser-plugin` shows it
   ("Operator console") and refuses an unknown one.
3. The member's VTA signs `identify` and the grant (`grant/0.3`, `0.4`, or
   `0.5` through `vault/sign-trust-task/0.4`) as the persona. Its sign-in check
   (`vta-service/src/operations/vault/oob_sign_in.rs:728`) reads the grant
   payload only (`GrantFields`, :220-232). It does not receive step 2, so it
   cannot check `contextDigest` against it.
4. The browser calls `redeem` (0.7; 0.2 is still served): `handle_redeem`
   (`vti-oob-server/src/tasks.rs:2060`) → `redeem_approved` (:2202) →
   `host.complete` (:2267), whose VTC host is `oob_tasks.rs`.

### 1.2 What `redeem` mints

- `AMR` is `["did","oob","uv"]` (`vti-oob-server/src/tasks.rs:216`). These are
  VTI's own values; RFC 8176's registry contains none of them (nor `passkey`).
- Member audience: `oob_tasks.rs` `mint_session` (:557) sets `acr = "aal2"`
  (:566) and stores the row in `member_sessions` with `acr_expires_at: None`.
- Admin audience: `redeem_admin` (:488) calls `routes/auth.rs`
  `mint_admin_cookie_session` (:970), which hard-codes `acr = "aal2"` (:985) and
  `acr_expires_at: None`. Console passkey login also mints through it (:901).
- Other mint sites: the deprecated SIOPv2 member sign-in
  (`routes/member_portal.rs:95`, `aal1`), console DID authenticate (`/auth`,
  `aal1`), member passkey login (`member_portal.rs:771-886`, `aal2`) and
  cross-community recognition (`recognition/recognise.rs:449-465`, an `aal1`
  `xc-` session).
- There is one session type, `vti_common::auth::session::Session`, for both
  audiences and both services.

### 1.3 Passkeys and step-up at the VTC

- Keyspaces (`vtc-service/src/store/keyspaces.rs`): `passkey` (console login),
  `step_up_passkeys` (operation-bound factors that never open or elevate a
  session), `member_passkeys` (portal), `sessions`, `member_sessions`.
- **The console can step a session up.** `passkey_login_start`
  (`routes/auth.rs:659`) with `purpose: stepUp` offers the session holder's
  `passkey` credentials; `passkey_login_finish` (:793) → `step_up_finish`
  (:1234) checks the session id and DID (:1247, :1261) and `user_verified()`
  (:1275), then on `sessions_ks` pushes `"passkey"` on `amr`, sets
  `acr = "aal2"` and `acr_expires_at = now + STEP_UP_ELEVATION_TTL_SECS`
  (:1289-1297; 900 s, :1192).
- **Every passkey authentication requires user verification**
  (`vti-webauthn/src/rp/mod.rs`, `authentication_over`), and the only writers of
  `"passkey"` into a VTC session's `amr` are the two passkey logins and
  `step_up_finish`. `refresh` carries `amr` over
  (`vti-common/src/auth/handlers/mod.rs:35`).
- **A wallet administrator holds no console passkey and cannot add a first
  one**: `vtc-service/src/auth/admin_passkeys.rs:301-311` refuses with
  `REAUTH_UNAVAILABLE`; the first comes from the install claim or
  `vtc admin emergency-bootstrap`. A passkey admin invitation creates a new
  administrator (`install/ops/invites.rs`); nothing adds a passkey to an
  existing one.
- **No portal session can be stepped up.** Portal passkeys can never open a
  console session or answer a step-up
  ([website-and-admin.md](../03-vtc/website-and-admin.md), lines 1086-1092).
  A member can register a portal passkey after a wallet sign-in:
  `POST /v1/member/passkeys/register/{start,finish}`
  (`routes/member_portal.rs:552`, :609) needs only `require_proved_did()`
  (`member_portal/extractor.rs:36-47`), which the oob `amr` satisfies.
- `acl::bound_step_up::verify_assertion_over_challenge`
  (`acl/bound_step_up.rs:1467`) is the **operation-bound** path (task-consent,
  approve-response). It elevates no session.
- **A wallet administrator may already hold an operation-bound factor**: a
  step-up approver ([vtc-approver-step-up.md](vtc-approver-step-up.md),
  implemented), an Ed25519 `did:key` distinct from the subject and its console
  keys (`acl/approver.rs:314-347`), bound by the install claim, another
  administrator's invite, self-service from a factor already held, or
  `vtc admin enrol-approver`. It answers with `approverSigned` evidence in an
  `auth/step-up/approve-response` (0.7 or 0.8) that the subject's own DID
  proves. A wallet without the extension reaches a pending step-up through a
  hand-off link: `auth/step-up/requests/show` (0.1 and 0.2,
  `trust_tasks/step_up_handoff_tasks.rs:102`), answered only to the subject's
  own key; another reader learns nothing and spends nothing.
- **The console shows the hand-off** (#3017) for acts sent through
  `postSignedWithStepUp` (`admin-ui/src/lib/signed-act.ts:93`) when the refusal
  carries `details.stepUpHandoff`. A hand-off is minted only for a subject who
  holds a live approver (`acl/bound_step_up.rs:647-663`), and never for
  console-key enrolment (§1.5).
- **Level and freshness are already separate on REST sessions.**
  `Session::elevation_active` is true only inside `acr_expires_at`, and
  `StepUpAuth` needs `acr == "aal2"` and a live window. A REST session's `acr`
  stays for its whole life; only the DIDComm/TSP path downgrades a lapsed
  elevation (`downgrade_lapsed_elevation`,
  `vti-common/src/auth/session.rs:172`, called inside `resolve_did_session` at
  :590).

### 1.4 No minimum-assurance gate, and few session-authenticated routes

`MemberAuth` (`member_portal/extractor.rs`) resolves the session row and copies
`amr`/`acr` from the token without checking them. It is the VTC's only session
extractor on member data routes. **The console has no session-authenticated
data route left**: its operations are signed documents at
`POST /v1/trust-tasks`. `AuthClaims` is taken only by
`passkey_login_{start,finish}` (as `Option<AuthClaims>`, `routes/auth.rs:659`,
:793, for `purpose: stepUp`) and `sign_out` (:1927).

With a grant `signingScope`, the browser key signs portal Trust Tasks as the
member (`member_portal/delegation.rs`, armed through `SessionLiveness` on
`member_sessions_ks`), outside the HTTP extractors.

A Trust Task handler sees `ArrivalCtx` (transport, sender, verified signer,
`vti-trust-task-server/src/context.rs:42`) and, over HTTPS, `HttpContext` (IP,
`User-Agent`, `Origin`, `Host`; `routes/trust_tasks.rs:133-138`). **Neither
tells a handler which session the request came with**, though the door does
receive the console's session cookie (it uses it to record activity,
`touch_cookie_session_for`).

### 1.5 Console keys

Console operations are signed documents authorized by `trust_tasks/mod.rs:1121`
`admin_signer`. It answers from the signer's **own** ACL row first (:1130-1134:
"unchanged for the CLI, integrations and wallets"), and otherwise through a
console-key delegation (`acl/console_key.rs`). It never consults `sessions_ks`.
A delegation lasts up to `MAX_LIFETIME_DAYS = 30` (:87). So a wallet holding the
administrator DID's key can send console Trust Tasks as that DID (through
`vault/sign-trust-task`, which signs an `acl/grant`, for one, freely:
`vta-service/src/operations/signing_classification.rs:253`) with no session and
no console key.

Enrolment (`trust_tasks/signing_key_tasks.rs` `handle_enroll`, :265; `enroll`
0.2 and 0.3) takes either the identity's signed
`auth/signing-key/authorize` (0.1 or 0.2; `verify_authorization`, :555) or a
passkey gesture bound to the enrolment (`bound_step_up::has_mark`, :334).
Besides the console, `cnm access authorize-key` (`cnm-cli/src/access.rs:52`)
makes authorizations, and `vtc-mcp` tells its user to run it
(`vtc-mcp/src/signin.rs:482`). The console signs an authorization only through
the browser extension.

The enrolment step-up accepts a passkey only, and gets no hand-off:
`request_for_enrolment` (`acl/bound_step_up.rs:778`) offers every registered
console passkey (:793), lists no approvers (:818) because doing so "would be
exactly the oracle this request is built not to be", and
`approve_with_statement` refuses `approverSigned` for it (:1334). So an
administrator who signed in with a wallet in a browser without the extension,
and whose passkeys cannot reach this browser, cannot set up console signing.
The setup page says of an approver in a wallet app that "the confirmation shows
a code to scan with it instead" (`admin-ui/src/pages/SetupSigning.tsx:115-117`).
For enrolment it does not, and the hand-off test in
`admin-ui/src/lib/signed-act.test.ts` uses an enrolment refusal the VTC never
sends.

**Holding a dedicated step-up factor closes the passkey route.** The enrolment
request offers console passkeys, not the identity's factors as `factors_of`
(`acl/bound_step_up.rs:516`) would give them, and no step-up passkey. When a console passkey answers,
`approve` refuses it with `credentialNotAccepted` if the identity holds a
step-up approver or a step-up passkey (`holds_dedicated_factor`, :539). The
comment at that check calls it unreachable, reasoning from `factors_of`, which
enrolment does not use. So once an administrator binds a dedicated factor, only
the identity's `authorization` can enrol a console key. No test covers this
(the one `credentialNotAccepted` test, in `unrestricted_admin_consent.rs`, is
about attestation). Nothing records it as intended; this note treats it as a
bug (§4.5 item 4).

### 1.6 Policy and WebAuthn

- `PolicyPurpose` (`vtc-service/src/policy/model.rs:127`);
  `decides_authority()`. `load_active_compiled` (`policy/mod.rs`) compiles on
  every call. Changing an authority policy is consent-gated
  (`acl/admin_consent.rs:200` `Act::ChangeAuthorityPolicy`;
  `trust_tasks/policy_tasks.rs` `gate_authority_policy`).
- The relying party is `vti_webauthn::rp`, with ceremonies and storage in
  `vti-passkey`. A stored `Passkey` exposes `backup_eligible()`,
  `backup_state()` and `attestation_info()`
  (`vti-webauthn/src/rp/credential.rs:277-297`). Per-role
  `[webauthn.attestation.require] member|admin|step_up` is enforced at
  registration and at every use (`vtc-service/src/webauthn.rs:469`
  `passkey_meets_requirement`).

## 2. What the specification requires

From dtgwg-vti-spec `main` `065abf7` and dtgwg-trust-tasks-tf `main`
`6f14b6638`:

- **VTI-SES-020**: authority is resolved at authentication and again at every
  refresh. A floor for authority, not a rule about assurance.
- **VTI-SES-032**: "The assurance level of a session MUST be preserved across
  refresh. A session that was elevated MUST NOT silently return to a lower
  level."
- **VTI-SES-033**: an elevated session's credential "MUST NOT be longer-lived
  than an unelevated one's".
- **VTI-APV-016**: a node binds a re-authentication factor "only on evidence
  independent of the subject's signing keys: a single-use token delivered out of
  band, a factor the subject already holds, the authority of another
  administrator exercised under that administrator's own re-authentication, or
  administrative access to the host", proving possession, and audited.
- **VTI-VTC-022**: a VTC's policy MAY only refuse what its access control model
  permits.
- **`auth/signing-key/enroll`** (0.2 to 0.4; they differ only in size bounds).
  Item 5: a request for evidence before standing is checked is completed by the
  requester and prompts none of the identity's devices. Item 13: a valid
  `authorization` is authority evidence, and the consumer "**MUST NOT** then
  also ask for a step-up". *Choosing among them*: a consumer "MAY accept either
  kind", the decision being its own. The error table has no code for refusing a
  valid authorization.
- **`auth/signing-key/authorize`** (0.1 to 0.3): producer item 4, "**MUST NOT**
  send the document on its own. It is embedded in the enrolment."; consumer
  item 1, the consumer "**MUST NOT** act on an `authorize` document received on
  its own"; consumer item 4 compares the payloads as RFC 8785 canonical JSON as
  received.
- **`auth/step-up/approve-request`** (up to 0.7): `approverSigned` may be listed
  only with at least one approver.
- **`auth/oob/grant`**: a decline needs no user verification (§5.3).

## 3. Alternatives considered

- **A sign-in policy at the member's VTA.** The community could not enforce it.
- **An `ext` requirement in `auth/oob`.** A receiver may ignore `ext`, and the
  grant cannot attest a second factor, so it does not fail closed.
- **An assurance attestation in `prove` and `grant`.** It is the member's
  agent's word: the VTA never sees step 2, the device writes the grant, and
  device classes rest on self-claims (§5.4). Verifying the factor at the
  community removes the need.
- **An audience member in the `auth/oob` specification.** New versions across
  the family; the VTI extension member already reaches the wallet in signed
  documents (§1.1).
- **Gating on `acr`** (mint `aal1` under the rule and store the required level).
  It makes `acr` mean both "assurance reached" and "has met the rule": a session
  minted before the rule is raised already reads `aal2` and passes. Rejected for
  gating on the evidence (§4.1).
- **`verify_assertion_over_challenge` as the session factor.** Operation-bound;
  elevates nothing.
- **Making the 15-minute window the session's life, or re-prompting when it
  lapses.** The first lets a sign-in gesture satisfy `StepUpAuth` for every
  consequential act; the second makes the second factor a 15-minute session.
- **The step-up approver as the admin second factor**, for the session or for
  console-key enrolment. The rule asks for a passkey the community verifies,
  bound to its origin. An approver key usually lives on the phone that made the
  wallet sign-in, and its code is not bound to any origin. Counting it for
  enrolment would let a phone-only administrator get a 30-day console key
  without ever presenting a passkey (§11.1, D1).
- **A standalone QR code for the authorization.** It binds the terms to nothing
  the person is attending, any page can render one, and it has no way back to
  the console. Carried inside an admin sign-in instead (§4.9).

## 4. Design

A wallet sign-in under a member rule of `"passkey"`; steps 5 to 8 are the
proposal:

```
browser (SPA) ──(1) auth/oob/request, audience member|admin──▶ VTC
wallet ──(2) claim, identify, prove────────────────────────▶ VTC
       ◀──── step 2 (VTC-signed; admin audience in ext) ────
wallet ──(3) sign the grant (UV) ──▶ member's VTA   (VTA never sees step 2)
wallet ──(4) respond {grant}───────────────────────────────▶ VTC checks
                                                               contextDigest
browser ──(5) redeem──────────────────────────────────────▶ VTC mints, as today
        ◀── session: amr [did, oob, uv] ────────────────────
browser ──(6) GET /v1/member/me ──────────────────────────▶ reads the row
        ◀── second factor required; every other route answers
            403 second_factor_required (§4.4)
browser ──(7) second-factor/start ────────────────────────▶ offers this DID's
        ◀── WebAuthn challenge, UV required ───────────────  member_passkeys
          navigator.credentials.get, on the browser's side
browser ──(8) second-factor/finish {assertion} ───────────▶ verifies, row
        ◀── amr + passkey ──────────────────────────────────  updated (§4.3)
```

### 4.1 Evidence of the second factor

**Assumption:** a session has met the rule when `"passkey"` is in the `amr` of
its **stored row**. Reason: only the community's own user-verified passkey
ceremonies write it (§1.3), it survives refresh, and it needs no new session
field and no change to any mint site. Fallback if another writer of
`"passkey"` appears: a `second_factor_at` field on `Session`, set only by those
three ceremonies (a breaking change to a published crate).

- A rule raised mid-session, or at rollout, applies on the next request: a
  wallet session has no `"passkey"` whenever it was minted. A console or member
  passkey login already carries it.
- **`acr` is not touched by the rule.** A wallet session is minted `aal2` as
  today, and no token lifetime changes (VTI-SES-033). So the rule never lowers
  a session's assurance, silently or otherwise (VTI-SES-032): it refuses the
  request with an explicit code and names the way to satisfy it.
- **Providing the evidence** (§4.3 member, `step_up_finish` console) pushes
  `"passkey"` on `amr`, sets `acr = "aal2"` and
  `acr_expires_at = now + STEP_UP_ELEVATION_TTL_SECS`, exactly as
  `step_up_finish` does, because the gesture is fresh. The window can lapse; the
  evidence stays.
- Tokens keep the `amr` they were minted with until the next refresh, so the
  gate reads the row, never the token. `GET /v1/member/me` reports whether a
  second factor is required and whether it has been given.

### 4.2 The rule (configuration)

- `[auth.second_factor]`: `member = "none" | "passkey"`,
  `admin = "none" | "passkey"`, both default `"none"`.
- Read from the running configuration by the gate, per request. No policy is
  evaluated and nothing is cached on the session, so raising or lowering it
  takes effect at once.
- It composes with `[webauthn.attestation.require]`: the second-factor passkey
  must meet the `member` or `admin` requirement, as at login.

### 4.3 Member second factor (new routes)

- `POST /v1/member/passkeys/second-factor/start` and `.../finish` (names are a
  proposal), in `routes/member_portal.rs`, registered beside the passkey
  registration routes (`routes/mod.rs:1178-1189`). Like those they require a
  member session and sit off the unauthenticated rate limiter. They are
  WebAuthn ceremonies, so REST is allowed; `CONTRIBUTING.md` asks that such a
  route use an auth extractor. The VTC's REST-route test
  (`routes/mod.rs:1776`, :1822-1832) passes them by the `passkey` path match;
  add them to it explicitly.
- `start`: `MemberAuthBelowRule` (§4.4) with `require_proved_did()`; offers only
  `auth.did`'s `member_passkeys` credentials; binds the ceremony state to the
  session id and DID, as `step_up_finish` does; user verification required. A
  DID with no portal passkey gets `403 {"error":"no_second_factor","fix":"…"}`.
  That answer goes only to the member's own session.
- `finish`: takes the state atomically
  (`vti_passkey::store::finish_authentication`), verifies the assertion,
  requires `user_verified()` and `passkey_meets_requirement(…, Member, …)`,
  applies §4.1 to the `member_sessions` row only, and audits
  `MemberSecondFactor { did, credential_id }` (`vtc_audit`). It never touches
  `sessions_ks`.

**A first portal passkey under the rule (the allowance).** A session without the
evidence cannot register a passkey (§4.4), so a member who has none needs
evidence independent of the wallet (VTI-APV-016):

- An administrator issues one, for one member DID, through a new Trust Task
  `vtc/member/passkey-allowance/issue/0.1` (family name a proposal) authorized
  by `admin_signer` behind the administrator's own step-up bound to that
  document, as the approver invite is
  (`trust_tasks/step_up_approver_tasks.rs:22-28`). Never for their own DID
  (`step_up_approver.rs:396`).
- A single-use token, stored hashed with the member DID, issuer and expiry
  (default 24 hours, at most 7 days), passed to the member out of band.
- `register/start` on a session without the evidence accepts an `allowance`
  member; the token must be live, unused and for `auth.did`. `finish` binds the
  passkey (meeting the `member` attestation requirement), consumes the token in
  the same write, and applies §4.1.
- Audited as issued and used, naming the evidence; `list` and `revoke` under the
  same authority. An expired or revoked token is refused like an unknown one.

**Portal passkeys registered before the rule** were bound on a session's
evidence, which VTI-APV-016 does not count as independent, and the VTC does not
record which. **Assumption:** they count, recorded in Appendix F (§8); refusing
them would make every member need an allowance once. Passkeys bound after this
change record `boundBy` (`session` or `allowance`), so the fallback, counting
only `allowance`-bound ones, stays available.

### 4.4 The gate

- **Member.** In `MemberAuth::from_request_parts` (not
  `authenticate_member_token`): when the member rule is `"passkey"` and the row
  lacks the evidence, refuse with a new `AppError` variant answering
  `403 {"error":"second_factor_required"}`. Routes such a session may use take a
  non-gating extractor, `MemberAuthBelowRule`: the two §4.3 routes and
  `GET /v1/member/me`. Sign-out, `POST /v1/member/session` and token refresh
  are already outside `MemberAuth`.
- **Passkey registration keeps the gating extractor**, with the allowance the
  one exception (VTI-APV-016).
- **Delegated signing.** The `SessionLiveness` check behind
  `member_portal/delegation.rs` applies the same test, so a browser key cannot
  sign as the member before the passkey.
- **The gate is never put inside `AuthClaims`.** `passkey_login_start` and
  `finish` take `Option<AuthClaims>`: a gate that rejected there would turn a
  session without the evidence into `None`, and `purpose: stepUp` would fail as
  unauthenticated. Those two routes and `sign_out` are the console's only
  `AuthClaims` users (§1.4) and all three must accept such a session. A console
  route added later that reads data on a session takes a separate gating
  extractor; a test pins that `AuthClaims` itself accepts a session without the
  evidence.

### 4.5 Console second factor and console keys

1. **The session.** The existing `purpose: stepUp` ceremony gives the evidence;
   no wire change. The console SPA asks for it after a wallet sign-in under the
   rule (§4.6). Because console operations are signed documents (§1.4, §1.5),
   **this prompt is not what protects them**; items 2 and 4 are.
2. **Console keys.** While `admin = "passkey"`:
   - `handle_enroll` refuses an `authorization` (identity-signature evidence,
     which is what a wallet sign-in can produce) with `secondFactorRequired`,
     declared in a new `enroll` version (§8). A key is enrolled only with a
     bound passkey gesture. `cnm access authorize-key`, `vtc-mcp`'s enrolment
     and the extension's "Set up signing with the wallet" therefore stop
     working for new keys. `cnm` and other direct signers keep working.
   - **Existing keys.** The delegation records how it was enrolled (`evidence:
     passkey | authorization`), and `console_key::resolve_delegated_admin`, the
     one resolver behind `admin_signer`, accepts only `passkey` ones. A row with
     no record is refused. So raising the rule also reaches keys enrolled before
     it, at once. **Assumption:** that is wanted, since a key is the console's
     real live session; fallback: let older keys run out (at most 30 days) and
     list them on the signing-keys page for revocation.
3. **A first console passkey for a wallet administrator** needs evidence
   independent of the wallet, and none exists short of the host (§1.3).
   Proposed: another administrator issues a one-time console-passkey invite for
   an existing administrator DID, behind their own step-up, a self-invite
   refused, the passkey meeting the `admin` attestation requirement. Both this
   and the allowance are kinds VTI-APV-016 names. It ships before
   `admin = "passkey"` is accepted by the configuration.
4. **Enrolment by the identity's own factors** (a fix on its own, rule or no
   rule; it needs no specification change):
   - **First, the narrow fix.** On an enrolment request only, a console passkey
     answering for an identity that holds a dedicated factor is refused exactly
     as an unregistered credential is, so the answer says nothing about the
     identity's factors. A test of today's behaviour lands before it, and the
     comment on the check is corrected. The setup page's sentence about a code
     (`SetupSigning.tsx:115-117`) and the `signed-act.test.ts` fixture are
     corrected too.
   - **Then, when the request comes with the identity's own session**, offer
     what `factors_of` gives for that identity (its step-up passkeys if it has
     any, else its console passkeys), as any other bound step-up does. Step-up
     credential ids are then shown only to their subject. Without such a
     session the request is as today, and step-up ids are never published to
     anonymous enrolers.
   - **How the session reaches `handle_enroll`.** The HTTPS door
     (`routes/trust_tasks.rs`) authenticates the admin session cookie with the
     non-gating path and puts `{did, session_id}` in a task-local that only
     `handle_enroll` reads, beside `HttpContext`. CSRF enforcement already
     covers cookie requests to this route. DIDComm and TSP have none. The
     session **may lack the second factor** (the usual case is a fresh wallet
     sign-in), and its subject **must equal `identityDid`**, else it is ignored.
     `vti-common` gains a public helper for this, as
     `touch_cookie_session_for` is one.
   - An administrator whose only dedicated factor is an approver has no passkey
     to offer. Under `admin = "passkey"` they cannot enrol until another
     administrator invites a step-up passkey for them, or revokes the approver;
     the refusal to their own session says so.
5. What works:

   | The administrator holds | Admin rule | Passkey gesture | Extension or CLI authorization | Authorization in a sign-in (§4.9) |
   |---|---|---|---|---|
   | console passkey, no dedicated factor | `"none"` | yes (today) | yes (today) | proposed |
   | a step-up passkey | `"none"` | proposed (item 4) | yes (today) | proposed |
   | an approver only | `"none"` | no | yes (today) | proposed |
   | console passkey, no dedicated factor | `"passkey"` | yes | refused (item 2) | not offered |
   | a step-up passkey | `"passkey"` | proposed (item 4) | refused | not offered |
   | an approver only, or no passkey | `"passkey"` | no: invite first | refused | not offered |

"A passkey in this browser" includes one on the person's phone, used from the
browser through the platform's QR flow, which the setup page already explains.
No administrator needs an extension.

The approver still does everything it does today (bound step-ups, and their
hand-off). It gains no enrolment route; §11.1 D1 describes the alternative.

### 4.6 Pages (admin-ui)

- `admin-ui/src/members/WalletSignIn.tsx` (both audiences): after `redeem`,
  read the session state; when the rule is unmet, run the second factor at
  once: member → a new `members/second-factor.ts` calling §4.3; admin →
  `lib/step-up.ts` `stepUpSession()` (defined, called nowhere today).
- On `no_second_factor`, show the fix. On a cancelled or failed ceremony, offer
  "Try again" and "Sign out".
- Proposed copy: "Confirm with your passkey" ("Use passkey", "Sign out"); for a
  member with none, "This community asks for a passkey after the wallet. You
  haven't added one here. Ask an administrator for a passkey allowance, then use
  it here."; for an administrator, "This community asks administrators for a
  passkey after the wallet. You have no console passkey. Another administrator
  can invite you to add one, or use `vtc admin emergency-bootstrap` on the
  server."
- New routes regenerate `openapi.json` and `wire.ts` (`npm run wire:generate`).

### 4.7 The rule as a policy purpose

- `PolicyPurpose::SignInAssurance` (name a proposal), package `vtc.sign_in`.
  Input `{audience, actor: {did, role, member, manager}, now}`. Output
  `{"second_factor": "passkey"}` or `{}`.
- The effective rule is the stricter of configuration and policy
  (VTI-VTC-022). It decides authority, so publishing or changing it is
  consent-gated.
- Evaluated at `redeem` and refresh only, because every evaluation compiles.
  This phase alone adds a session field for the result, set at mint and
  re-resolved at refresh through a new `AuthBackend` hook (the VTA's returns
  nothing). A policy change therefore applies at the next refresh; a
  configuration change still applies at once. A policy timeout falls back to the
  configuration.
- For the admin audience the policy's answer must also reach the console-key
  checks of §4.5 item 2, which have no session: they evaluate it for the
  delegating administrator, cached until the policy changes. **Assumption:**
  one rule for both audiences is worth that cache; fallback: the admin audience
  takes configuration only.

### 4.8 Session mint sites

The configuration rule changes no mint site (§4.7 later adds a field for the
policy's answer). What each gives under a `"passkey"` rule:

| Mint site | Audience | `amr` has `passkey` | Under the rule |
|---|---|---|---|
| `oob_tasks.rs` `mint_session` | member | no | second factor required |
| `redeem_admin` → `mint_admin_cookie_session` | admin | no | second factor required |
| Console passkey login | admin | yes | met |
| Member passkey login | member | yes | met |
| SIOPv2 member sign-in (deprecated) | member | no | required |
| Console DID authenticate (`/auth`) | admin | no | required, though no console route reads data on it |
| Cross-community `recognise` | neither | no | reaches no console or portal route |

`vtc/auth/admin-session` turns a token into cookies for an existing session and
mints none.

### 4.9 A console-key authorization carried in an admin sign-in

While the admin rule is `"none"`, an administrator whose wallet is on a phone,
in a browser with no extension, can enrol a console key with the identity's own
`auth/signing-key/authorize`. The VTC already accepts it in place of a passkey.
What is missing is a way for the terms to reach the wallet bound to something
the person is attending, and for the signed document to come back to the
console. An `auth/oob` admin sign-in has both: VTC-signed steps the wallet
verifies, naming the browser's key and the requesting browser; a `respond`
payload with an `ext` (the grant inside it is closed and signed by the VTA, so
it does not change); and a `redeem` only the browser holding the start key can
call, whose answer carries an `ext`.

**This changes `authorize`.** Producer item 4 says the document is not sent on
its own and is embedded in the enrolment; here it travels inside `respond`
first. **Assumption:** an `authorize` 0.4 whose item 4 and consumer item 1 also
allow it to travel inside another task's document to the consumer, which holds
it, acts on it only as part of the enrolment, and hands it to the enrolling
party. Fallback if the editors refuse: build nothing here, and extension-free
enrolment stays passkey-only.

1. **The request.** The console makes a **fresh** console key and puts the
   enrolment's terms, less `identityDid` and `authorization`, in
   `ext["org.openvtc.session"].consoleKey` of an admin sign-in's trigger:
   `signingKeyDid`, `scope: "console"`, `expiresAt`, and `deviceLabel` and
   `replaces` when set (names are proposals). It does so on a first wallet
   sign-in in a browser with no console key and no extension (the wallet offers
   allow or skip), and from "Set up signing", which records the session's
   subject and starts a fresh admin sign-in. `expiresAt` is required, at most 14
   days as proposed by the console. The console shows the key's fingerprint
   beside the code (the last eight characters of the `did:key` multibase, two
   groups of four). The VTC accepts `consoleKey` only for the `admin` audience
   while the admin rule is `"none"`, refuses an `expiresAt` in the past or
   beyond `MAX_LIFETIME_DAYS` (enrolment would cap it silently, `capped_expiry`,
   `acl/console_key.rs:363`), and signs `consoleKey` into step 1's `ext`, so
   step 2 carries it.

   The key rules (`alreadyEnrolled`, `keyRevoked`, `keyHoldsStanding`) are
   **not** checked here. The request carries no proof that its sender holds
   `signingKeyDid`, so answering `keyHoldsStanding` would tell anyone whether
   any `did:key` has an ACL entry. At enrolment, `keyNotIssuer` proves
   possession first. A fresh key never fails these rules; the VTC checks them at
   `respond`, after the approver is known to be an administrator.
2. **The wallet** that verifies steps 1 and 2 shows the community, "Operator
   console" and the key's terms (fingerprint, label, scope, expiry, replaced
   key), as `authorize` producer item 3 asks. If the person allows the key, the
   identity signs an `authorize` document whose `payload` is the terms with
   `identityDid` added, `recipient` the VTC, and `expiresAt` no later than five
   minutes after the decision deadline (`DECISION_WINDOW_SECS = 120`,
   `vti-oob-server/src/record.rs:33`). The wallet sends it in the `respond`
   payload's `ext["org.openvtc.session"].authorization`. Skipped, or the member
   unknown: the grant alone, and the sign-in completes as today.

   The wallet's VTA signs `authorize/0.1` only, and only on a **UV decision over
   that exact document** (#3020: exact schema, `identityDid` the persona, an
   Ed25519 `did:key`, one signature per `id`;
   `vta-service/src/operations/vault/oob_sign_in.rs:62-72`). So the wallet sends
   `ext["org.openvtc.uv-consent"]` for it as for the grant, and the person makes
   **two** decisions. #3020 is the prerequisite that makes "signed after user
   verification" something the VTA enforces. An `authorize` 0.4 must be added
   to that gate, which refuses other versions.
3. **The VTC at `respond`** (all three versions) runs the checks of
   `verify_authorization` against the terms it signed into step 1, with
   `identityDid` the identified administrator, runs the key rules, and refuses
   an `expiresAt` beyond the bound. A mismatch fails the sign-in. It stores the
   document **as received** with the sign-in record and does not act on it.
4. **`redeem`** (0.2 and 0.7) returns it once in
   `ext["org.openvtc.session"].authorization` to the holder of the start key,
   and **removes it from the sign-in record in the same transition**. From "Set
   up signing", the console compares the redeemed subject with the one it
   recorded; on a mismatch it does not enrol, signs out, and says another
   identity approved. Otherwise it checks the returned terms are the ones it
   asked for, and sends `enroll` with `payload` = the **returned
   `authorization.payload`, unchanged**, plus `authorization`. Echoing the
   payload, not rebuilding it, keeps the `expiresAt` string as signed, which
   consumer item 4 compares. The VTC's existing checks apply, including single
   use by `id` and administrator standing.
5. **Under the admin rule** the VTC never puts `consoleKey` in step 1.

```
console: no extension; makes a fresh console key K_c
browser ──(1) auth/oob/request, admin, consoleKey {K_c, …}──▶ VTC: rule "none"?
                                                              signs consoleKey
                                                              into step 1
wallet ──(2) claim, identify, prove ────────────────────────▶ VTC
       ◀──── step 2 (VTC-signed): audience, consoleKey, sessionKey, requester
          wallet: show community, K_c fingerprint, terms; allow or skip;
          UV decision for the grant, and one for the authorization
wallet ──(3) respond {grant, ext: authorize} ───────────────▶ VTC checks, holds
browser ──(4) redeem ──────────────────────────────────────▶ VTC
        ◀──── session + ext: the authorization (once, then removed)
          console: same subject? terms as asked?
browser ──(5) enroll signed by K_c {echoed terms, authorization} ─▶ enrolled
```

**What could go wrong.**

- **A page naming its own key.** Anyone can start an admin sign-in at the real
  VTC naming their key, show its code on their own page and lure an
  administrator into approving it. That is the existing risk of a relayed
  sign-in; here it also yields a console key until its expiry. The fingerprint
  does not help, since the attacker's page shows the matching one. The answers
  are the wallet's display of the requesting browser and location (step 2's
  `requester`), a separate decision for the key with its expiry, the audit
  record (`evidence = "authorization"`), revocation on the signing-keys page,
  and the admin rule, under which this route is not offered. The two-digit
  number is **no defence against a relay** and is not counted as a binding.
- **Replay.** `redeem` is single use, the authorization's `id` is spent at
  enrolment, and its `expiresAt` ends minutes after the decision deadline.
- **Old wallets and old VTCs** ignore the member and sign in as today; the
  console falls back to today's setup message.

A console `signingScope` on the admin sign-in was also considered: it would make
the browser key sign console operations for the session, which the console
deliberately does not offer.

## 5. Hardening at the VTA (later)

The community verifies the second factor whatever the wallet or VTA does.

### 5.1 Replacing a UV key (done)

Since the first draft, a heartbeat that replaces a UV key of any kind needs the
current key's approval (#3059;
[wallet-sign-in-uv-keys.md](../02-vta/wallet-sign-in-uv-keys.md), *Replacing a
UV key*). What remains is **first** enrolment, which needs no operator or
out-of-band evidence (Q4).

### 5.2 The VTA checks step 2 and names the audience

The wallet passes step 2 in `vault/sign-trust-task`'s `ext` (member name a
proposal: `org.openvtc.oob-step2`). The VTA verifies the VTC's proof,
recomputes `contextDigest`, compares it with the grant's, and names the audience
in `RemoteAsk` (`oob_sign_in.rs:594`) and `sign_in_summary`
(`trust_tasks/vault.rs:1913`). A grant without it is signed as today.

### 5.3 A decline grant

`GrantFields` has no `decision`, and the VTA always demands an approving UV
decision, so a wallet declines with `auth/oob/cancel`. The VTC already accepts a
decline. Proposed: the VTA signs a `decision: "decline"` grant with no UV
decision, as the specification allows (Q5).

### 5.4 Device attestation

`register_device` (`vta-service/src/operations/device.rs:158-264`) accepts
self-asserted `hardwareBacked`/`biometricGated` and stores `attestation`
unverified. A wallet's App Attest or Android key attestation gains nothing until
the VTA verifies it (Q6).

## 6. Device-bound passkeys for administrators (later)

`[webauthn.attestation.require] admin` already restricts which authenticators an
administrator may use, at registration and at every use (§1.6). What it does not
express is "no synced passkey". `[auth.second_factor] admin_device_bound = true`
would refuse an admin assertion whose `AuthenticationResult::backup_eligible()`
is true (`vti-webauthn/src/rp/credential.rs:356`), and the same at
registration, with a message naming the fix.

## 7. Security considerations

- **The community verifies the second factor** on its own origin, so an old or
  hostile wallet or VTA cannot forge it. What the rule binds is the browser:
  portal sessions, the portal's delegated browser key, and console keys.
  **A DID's own key signing directly is not gated** (D2), so a wallet or VTA
  that holds the administrator's key can still act as the administrator, apart
  from acts that already need a bound step-up. The same holds for a member
  signing member Trust Tasks directly.
- **Registration without the evidence is refused** (§4.4); a first passkey
  under the rule needs independent evidence (allowance, invite). Portal
  passkeys bound before the rule are accepted (§4.3).
- **The admin rule is enforced on keys, not on the sign-in prompt** (§4.5). A
  wallet sign-in in a browser that already holds a passkey-enrolled console key
  can use it: the passkey was given when the key was made, up to 30 days ago.
- **Lockout.** Under `admin = "passkey"` an administrator with no usable passkey
  (none, an approver only, or one that fails the attestation requirement) cannot
  set up the console. Recovery: `cnm` or another direct signer, another
  administrator's invite, or host access (`vtc admin emergency-bootstrap`, or
  setting the rule to `"none"`). The wallet and `cnm` recovery that
  `vtc-service/src/webauthn.rs` relies on for attestation lockouts still holds
  for `cnm`, not for a wallet in a browser.
- **The session offer of §4.5 item 4** reveals an identity's factors only to a
  session of that identity.
- **An authorization carried in a sign-in** (§4.9) is offered only while the
  admin rule is `"none"`. A relayed sign-in would also yield a console key of at
  most 14 days, listed and revocable.
- **Where the passkey lives.** A synced passkey, or one used from a phone by QR,
  may sit on the same device as the wallet. The rule guarantees an origin-bound
  credential, registered independently of the wallet, verified by the community;
  it does not guarantee a second device. §6 narrows this.
- **First-factor strength** depends on the VTA's UV gate.
- **Privacy.** No new data leaves the wallet; the VTC records how a console key
  was enrolled and how a portal passkey was bound.

## 8. Specification changes

Proposed for dtgwg-vti-spec `spec/06-sessions-auth.md`; identifiers are the
editors':

- A node that requires a further factor for an audience refuses every request of
  a session without it, except those that provide it, end the session or read
  its state, and decides this from evidence of the factor, not the session's
  assurance level.
- A further factor is bound on evidence independent of the factor that
  authenticated the session (VTI-APV-016).
- A requirement of this kind also applies to credentials the session's subject
  delegated (console keys).

For dtgwg-trust-tasks-tf:

- **`auth/signing-key/enroll` 0.5** (0.4 is current): item 13 and the error
  table, so that a consumer whose policy requires a second factor MAY refuse a
  valid `authorization` with `secondFactorRequired`; the producer then sends the
  enrolment without it and answers the step-up. **Assumption:** a declared code
  is clearer than the alternative that needs no new version, refusing with the
  framework's `permissionDenied` under *Choosing among them*; that is the
  fallback.
- **`auth/signing-key/authorize` 0.4**: producer item 4 and consumer item 1, the
  carriage of §4.9.
- The `org.openvtc.session` extension gains `consoleKey` (request, steps 1 and
  2) and `authorization` (`respond` and `redeem`). These are `ext` members; no
  `auth/oob` version changes.

Appendix F, as its own pull request (`CONTRIBUTING.md` keeps divergence records
apart from change proposals): portal passkeys bound before a rule
(VTI-APV-016), and anything in §4.3 to §4.5 not built when the text lands.

## 9. Compatibility, migration and rollout

- Both rules default to `"none"`: no behaviour change, except the two
  enrolment fixes of §4.5 item 4.
- No stored session changes. Console-key delegations gain `evidence`
  (`serde(default)`; absent means not passkey).
- Turning `admin` on immediately stops console keys without recorded passkey
  evidence, including every key enrolled before the upgrade. The configuration
  change says so, and the setup page offers re-enrolment.
- Wallets need no change for the second factor. §4.9 needs a wallet that signs
  and sends the authorization; others sign in as today.
- Rollback: set the rule to `"none"`, effective at once.

### 9.1 Decisions in this note

| Decision | Options considered | Reason |
|---|---|---|
| The community verifies the second factor | VTA policy; `ext` requirement; attestation in `prove`/`grant` | Only that fails closed (§3) |
| Gate on `passkey` in the stored `amr` | Mint `aal1` and store a required level; a new `second_factor_at` | Reaches live sessions, changes no mint site or lifetime (§4.1) |
| No passkey registration without the evidence; first one by allowance or invite | Registration on the wallet session | VTI-APV-016 |
| Admin rule enforced at console-key enrolment and use | A session gate only | Console operations never consult a session (§1.5) |
| Without an extension, under `"none"`: authorization carried in an admin sign-in | Standalone QR; camera or paste return; console `signingScope` | Bound to an attended ceremony; needs one spec change (§4.9) |
| Enrolment offers dedicated factors only to the identity's own session | Offer every step-up passkey to anyone; accept console passkeys despite a dedicated factor | Publishes no member-only credential ids and keeps the factor-union rule |

## 10. Tests

Test names cite the requirement they hold. The refusal paths are the point.

- **§4.1, §4.4 member:** under `member = "passkey"`, a redeemed session and one
  minted **before** the rule was raised both answer
  `403 second_factor_required` on every member route but the allowlist;
  registration and delegated signing are refused; after the second factor they
  pass; still pass after the window lapses and after a refresh, with `acr`
  unchanged (VTI-SES-032); `"none"` behaves as today, and lowering takes effect
  at once.
- **§4.3:** no portal passkey → `no_second_factor`; another DID's passkey, no
  UV, another session's challenge, or a passkey below the attestation
  requirement → refused; `sessions_ks` untouched.
- **Allowance:** only behind the issuer's step-up, never for their own DID;
  used, expired, revoked or other-DID tokens refused; audited.
- **`AuthClaims`** accepts a console session without the evidence;
  `purpose: stepUp` works from it; sign-out works.
- **§4.5:** under `admin = "passkey"`, `authorization` →
  `secondFactorRequired`; a bound gesture enrols; a delegation without passkey
  evidence is refused by every door that resolves it; raising the rule stops
  such a key on its next request; a direct signer is unaffected.
- **§4.5 item 4** (first, today's behaviour: an identity with a live approver or
  step-up passkey whose console passkey answers is refused): then the refusal
  matches an unregistered credential's; a request without a session, and one
  whose session is another DID's, offer exactly today's set and no step-up
  credential id; with the identity's session (with or without the second
  factor) it offers that identity's factors and a step-up passkey enrols; an
  approver answer is still refused.
- **§4.9:** terms appear in steps 1 and 2 only for `admin` under `"none"`;
  missing, past or over-long `expiresAt` refused; a `respond` authorization that
  differs in any member, is signed by another key, names another recipient,
  names a key holding standing, or outlives the bound is refused; `redeem`
  returns it once and the record no longer holds it; the echoed enrolment
  succeeds and a second one is refused; an anonymous request naming an
  administrator's `did:key` is answered like any other; the grant's bytes are
  unchanged; each `respond` and `redeem` version.
- **§4.6, §4.7, §5, §6:** as each is built (admin-ui vitest beside the pages; a
  policy can raise but not lower the rule).
- End to end: a wallet sign-in against a lab VTC with the rule on and off, with
  a software authenticator in a real browser; platform passkeys and security
  keys by hand.

## 11. Open decisions and questions

### 11.1 Open decisions

**D1. Does a step-up approver count toward the admin rule?**
**Recommendation: no.** The rule exists to add something the wallet sign-in does
not: an origin-bound passkey the community verifies.

- *For "no":* consistent with §3; no new `approve-request`, `enroll` item 5 or
  VTI-LNK text; no code that any web page can show and that would mint a 30-day
  key; a phone-only administrator still has a route, a passkey on the phone used
  by QR.
- *Against:* that administrator needs a console passkey invite first; one who
  holds only an approver needs a step-up passkey or to drop the approver.
- *If "yes":* the rule then means "a second, separately bound key", and the note
  says so. Count only approvers bound by another administrator or the operator.
  Enrolment requests carrying the identity's session (§4.5 item 4) add
  `approverSigned` and a hand-off shown by the console; that needs a new
  `approve-request` version (approvers unlisted, or listed to the subject's own
  session), `enroll` item 5 to allow a shown link, and VTI-LNK-126/127 to cover
  a key not yet delegated. The console shows the key's fingerprint beside the
  code.

**D2. Are documents signed directly by the DID's own key gated?**
**Recommendation: no; the rule covers browser sign-ins and the keys they make.**

- *For:* control of the DID is the identity itself at this community; `cnm`,
  bridges and integrations keep working and remain the lockout recovery;
  high-impact acts already need a bound step-up from any signer.
- *Against:* a phone wallet holding the administrator DID's key can act on the
  console surface with no passkey, so the rule is not "no administrator action
  without a passkey".
- *If gated:* a separate rule at `admin_signer`'s own-row path, requiring a
  bound step-up for every mutating act signed directly, with its own migration
  for `cnm` and integrations. It would be a separate design.

### 11.2 Questions still open

- **Q4.** Is VTI-APV-016 meant to cover a **first** UV-key enrolment, and is
  operator evidence acceptable for it?
- **Q5.** Should the VTA sign a decline without UV, and what should a `login`
  decline carry for `sessionEndsAt`?
- **Q6.** Will the VTA verify device attestation, and will `DeviceAttestation`
  gain an Android Key Attestation kind?
- **Q11.** The console's "Open it in your wallet" link names
  `link.trustoverip.org`, which had no DNS record on 2026-12-03, so no wallet
  can claim it as an app link. Who serves that host? Scanning works meanwhile.

The earlier questions on the routes, the rule's shape, the console allowlist,
the first passkey, approver evidence, dedicated factors and the carriage of the
authorization are settled in §4 and §8, subject to D1 and D2.

### 11.3 Assumptions to correct if wrong

| Assumption | Where | Fallback |
|---|---|---|
| `passkey` in the stored `amr` is sound evidence | §4.1 | a `second_factor_at` session field |
| Portal passkeys bound before the rule count | §4.3 | count only allowance-bound ones |
| Raising the admin rule should stop console keys with no passkey evidence | §4.5 item 2 | let them expire and list them |
| A policy answer should bind console keys too | §4.7 | the admin audience takes configuration only |
| `authorize` 0.4 can allow the carriage in `respond` | §4.9 | no extension-free route without a passkey |
| `enroll` 0.5 declares `secondFactorRequired` | §8 | framework `permissionDenied`, no new version |

## 12. Order of work

| Phase | Deliverable |
|---|---|
| P0 | §8 session text proposed to dtgwg-vti-spec. §4.5 item 4's test and narrow fix, then the session offer (no spec change). Then the member side: §4.3 and the allowance, §4.1, §4.2, §4.4, §4.6; the Appendix F entry |
| P1 | `enroll` 0.5, then the console side: the passkey invite (item 3), delegation `evidence`, enrolment refusal (item 2), §4.6 for admins, and only then accept `admin = "passkey"`. `authorize` 0.4, then §4.9. §4.7 |
| P2 | §5.2 to §5.4 at the VTA; §6 |
