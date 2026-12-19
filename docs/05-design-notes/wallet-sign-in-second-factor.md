# Wallet sign-in with a second factor: a passkey the community checks

Status: **proposal** (2026-12-03). Nothing here is built or specified. In each
phase the specification text (§8) comes before the code (§12), and the
questions in §11 come before either. Every `file:line` is at `main`
`45acd345d`.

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
2. Under the rule, `redeem` mints the session at `aal1`, and the session records
   the level it needs (§4.1).
3. A new member-portal second-factor ceremony over `member_passkeys` raises a
   portal session to `aal2` (§4.3). The console already has one
   (`purpose: stepUp`, `step_up_finish`).
4. A gate on every request refuses a session below its rule, except the routes
   that raise it, end it or read its state. A session below its rule cannot
   register a passkey (§4.4), except with an administrator's one-time
   allowance (§4.3).
5. For the console the rule also gates console-key enrolment, because console
   keys authorize document-signed operations for up to 30 days without
   consulting the session (§4.5). An administrator who signed in with a wallet
   and has no extension gets two ways to enrol a console key, in this order:
   while the admin rule is `"none"`, the identity's own authorization of the
   key, signed by the wallet inside an admin sign-in and handed back at
   `redeem` (§4.9); and, under the rule as well, an answer to the enrolment
   step-up from their step-up approver, through the step-up code the console
   already shows for other operations (§1.3), once an enrolment request
   carries a hand-off (§4.5 item 4).
6. Today, holding a step-up approver or a step-up passkey closes the passkey
   route to enrolling a console key (§1.5). §4.5 item 4 proposes that an
   enrolment request accept a dedicated factor instead; Q9 asks whether the
   present behaviour is intended.

Nothing changes on the `auth/oob` wire for the second factor (§4.9 adds `ext`
members for console keys only). The wallet's part ends at `respond`;
the second factor runs in the browser, on the community's origin, against a
credential the community holds. A wallet can already show which audience a
sign-in opens: the VTC signs `admin` into step 1 and step 2, and a sign-in
with no audience extension is a `member` one (§1.1).

Later hardening of the first factor at the VTA (current-factor proof for every
UV key kind, the VTA checking step 2, a decline grant) is in §5; device-bound
passkeys for administrators are in §6.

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
   of step 1 (`vti-oob-server/src/tasks.rs:629-635`; the request's at :461),
   and step 2 is built from step 1 as stored, `ext` included (:827-829). A
   `member` sign-in carries no `ext` ("None for the default audience, whose
   step 1 carries no extension", :630-631), which a wallet reads as `member`.
   Both documents carry the VTC's `assertionMethod` proof, and the grant binds
   step 2 by `contextDigest`, which the VTC checks at `respond`. So a wallet
   that verifies step 1 and step 2 already knows, from community-signed data,
   which audience the session will be minted for. `vta-browser-plugin` shows it
   ("Operator console") and refuses an unknown one.
3. The member's VTA signs `identify/0.1` and the grant (`grant/0.3`) as the
   persona through `vault/sign-trust-task`. Its sign-in check,
   `oob_sign_in::authorize` (`vta-service/src/operations/vault/oob_sign_in.rs:520`),
   reads the grant payload only
   (`GrantFields`, :151-180). It does not receive step 2, so it cannot check
   `contextDigest` against it.
4. The browser calls `redeem`: `handle_redeem` (`vti-oob-server/src/tasks.rs:1245`)
   → `redeem_approved` (:1366) → `host.complete` (:1430), whose VTC host is
   `vtc-service/src/trust_tasks/oob_tasks.rs`.

### 1.2 What `redeem` mints

- `AMR` is `["did","oob","uv"]` (`vti-oob-server/src/tasks.rs:81`). These are
  VTI's own values; RFC 8176's registry contains none of them (nor `passkey`).
- Member audience: `oob_tasks.rs` `mint_session` (:468) sets `acr = "aal2"`
  (:477) and stores the row in `member_sessions` with `acr_expires_at: None`
  (:509).
- Admin audience: `redeem_admin` (:409) calls `routes/auth.rs`
  `mint_admin_cookie_session` (:931), which hard-codes `acr = "aal2"` (:946) and
  `acr_expires_at: None` (:975). Console passkey login also mints through it
  (:862).
- Other mint sites: the deprecated SIOPv2 member sign-in
  (`routes/member_portal.rs:94`, `aal1`), console DID authenticate (`/auth`,
  `aal1`), member passkey login (`member_portal.rs:664-751`, `aal2`).
- There is one session type, `vti_common::auth::session::Session`, for both
  audiences and both services. A new field touches every struct literal of it in
  `vti-common`, `vtc-service` and `vta-service`; `serde(default)` covers stored
  rows only.

### 1.3 Passkeys and step-up at the VTC

- Keyspaces (`vtc-service/src/store/keyspaces.rs`): `passkey` (:18, console
  login), `step_up_passkeys` (:268, operation-bound factors that never open or
  elevate a session), `member_passkeys` (:283, portal), `sessions` (:14),
  `member_sessions` (:276).
- **The console can step a session up.** `passkey_login_start`
  (`routes/auth.rs:652`) with `purpose: stepUp` offers the session holder's
  `passkey` credentials; `passkey_login_finish` (:786) → `step_up_finish`
  (:1195) checks the session id and DID (:1208, :1222) and `user_verified()`
  (:1236), then on `sessions_ks` (:1250) pushes `"passkey"` on `amr`, sets
  `acr = "aal2"` and `acr_expires_at = now + STEP_UP_ELEVATION_TTL_SECS`
  (:1253-1257; 900 s, :1153).
- **A wallet administrator holds no console passkey and cannot add a first
  one**: `vtc-service/src/auth/admin_passkeys.rs:267-279` refuses with
  `REAUTH_UNAVAILABLE`; the first comes from the install claim or
  `vtc admin emergency-bootstrap`.
- **No portal session can be stepped up.** Portal passkeys "can never open a
  console session or answer a step-up"
  ([website-and-admin.md](../03-vtc/website-and-admin.md), lines 1076-1082).
  A member can register a portal passkey after a wallet sign-in:
  `POST /v1/member/passkeys/register/{start,finish}`
  (`routes/member_portal.rs:483`, :532) needs only `require_proved_did()`
  (`member_portal/extractor.rs:36-47`), which the oob `amr` satisfies.
- `acl::bound_step_up::verify_assertion_over_challenge`
  (`acl/bound_step_up.rs:1351`) is the **operation-bound** path (task-consent,
  approve-response). It elevates no session.
- **A wallet administrator may already hold an operation-bound factor**: a
  step-up approver ([vtc-approver-step-up.md](vtc-approver-step-up.md),
  implemented), an Ed25519 `did:key` distinct from the subject and its console
  keys (`acl/approver.rs:282-307`), bound by the install claim (R1), another
  administrator's invite (R2, `auth/step-up/approver/invite/0.2`), self-service
  from a factor already held (R3) or `vtc admin enrol-approver` (R4,
  `vtc-service/src/main.rs:457`; the binding records `enrolledVia`,
  `vtc-service/src/step_up_approver.rs:21-26`). It answers with `approverSigned`
  evidence: an `auth/step-up/approver/attest/0.1` statement (`purpose`,
  `subject`, `audience`, `challenge`, `boundTo`) inside an
  `auth/step-up/approve-response/0.7` that the subject's own DID proves
  (`acl/bound_step_up.rs:99`, verified through `approve_with_statement`, :1203).
  A wallet without the extension reaches a pending step-up through a hand-off
  link: `auth/step-up/requests/show/0.1`
  (`trust_tasks/step_up_handoff_tasks.rs:47`) returns the VTC-signed
  `approve-request/0.5` and the operation as received (:99-111), and the wallet
  recomputes `boundTo` from them (VTI-LNK-125 to VTI-LNK-131). `boundTo` is
  `wire_digest` (`acl/bound_step_up.rs:134`) over the domain tag
  `vtc/step-up/v1\0` (:105), the type, the JCS payload and the challenge.
  A hand-off is minted only for a subject who holds a live approver
  (`acl/bound_step_up.rs:607-625`).
- **The console shows the hand-off** (#3017). For every act it sends through
  `postSignedWithStepUp` (`admin-ui/src/lib/signed-act.ts:93`), when the
  request neither accepts `webauthn` with options nor names an approver the
  extension can answer (`answerableAtAll`, :107; `lib/bound-step-up.ts:232-263`)
  and the refusal carries
  `details.stepUpHandoff`, the confirmation shows the `step-up` link as a QR
  code with an "Open it in your wallet" link (`components/StepUpHandoff.tsx`).
  The link is `https://link.trustoverip.org/t#_from=<community DID>&_id=<handle>&_exp=<epoch seconds>&_type=/vti/flow/step-up/0.1`,
  with `&`, `=`, `#` and `%` of the DID percent-encoded, the handle 22 to 86
  base64url characters, and `_exp` the hand-off's expiry capped at 300 s from
  now (`lib/bound-step-up.ts:186-216`, byte for byte as
  `vtc-client/src/step_up.rs:50-76`). On a phone, tapping that link opens a
  wallet only where the platform routes `link.trustoverip.org` to it; that
  host had no DNS record when looked up on 2026-12-03, so it serves no
  app-link association (Q11), and a wallet reads the code with its scanner.
  "I've approved it — continue"
  (`signed-act.ts:69`) sends the identical document again; a re-send that finds
  no recorded approval is refused with a fresh step-up and hand-off and the
  console shows the new code (`handOffToWallet`, :127-145). The console never
  answers on this path. The git-namespace screens
  (`plugins/repos/actions.ts`) and the step-up passkey screens run their own
  step-up flows and show no hand-off, and console-key enrolment gets none
  (§1.5).
- **Level and freshness are already separate on REST sessions.**
  `Session::elevation_active` (`vti-common/src/auth/session.rs:157`) is true only
  inside `acr_expires_at`; `StepUpAuth` (`vti-common/src/auth/extractor.rs:656-700`)
  needs `acr == "aal2"` and a live window. `downgrade_lapsed_elevation`
  (`session.rs:172`) resets `acr` to `"aal1"`, but only from
  `resolve_did_session` (:590), the DIDComm/TSP intrinsic-sender path. A REST
  session's `acr` "stays there for its whole life" (:70-82). Refresh copies `acr`
  and `acr_expires_at` (`vti-common/src/auth/handlers/refresh.rs:253`, :319).

### 1.4 No minimum-assurance gate

`MemberAuth` (`member_portal/extractor.rs:20-117`) resolves the session row
(:71) and copies `amr`/`acr` from the token (:114) without checking them.
`AuthClaims` (`vti-common/src/auth/extractor.rs:54`, `authenticate` :200) and
`AdminAuth` (:605) do not check them either. `sign_out`
(`routes/member_portal.rs:326-334`) and `POST /member/session` (:241) call
`authenticate_member_token` directly. `GET /v1/member/me` (`routes/mod.rs:1150`,
`member_portal.rs:374`) is the SPA's session read.

With a grant `signingScope`, the browser key signs portal Trust Tasks as the
member (`member_portal/delegation.rs`, armed through `SessionLiveness` on
`member_sessions_ks`; `vtc-service/src/routing/trust_task_admission.rs:893`),
outside the HTTP extractors.

### 1.5 Console keys

Most console operations are signed documents authorized by
`trust_tasks/mod.rs:1093` `admin_signer`, often through a console-key delegation
(`acl/console_key.rs`), and "`admin_signer` never consults `sessions_ks`"
(:42-43). A delegation lasts up to `MAX_LIFETIME_DAYS = 30` (:86). Enrolment
(`trust_tasks/signing_key_tasks.rs` `handle_enroll`, :229) takes either the
identity's signed `auth/signing-key/authorize/0.1` (`verify_authorization`,
:516) or a passkey gesture bound to the enrolment (`bound_step_up::has_mark`,
:298). The console signs the authorization only through the browser extension
(`admin-ui/src/lib/console-keys-api.ts:341-369`;
[website-and-admin.md](../03-vtc/website-and-admin.md), lines 970-980).

The enrolment step-up accepts a passkey only, and gets no hand-off link:
`request_for_enrolment` (`acl/bound_step_up.rs:712-718`) "accepts `webauthn`
only: listing the identity's step-up approvers would be exactly the oracle this
request is built not to be", it mints no hand-off (:769), and
`approve_with_statement` refuses `approverSigned` for it (:1220-1225). So an
administrator who signed in with a wallet in a browser without the extension,
and whose only passkey is in another browser, cannot set up console signing
here. The console's setup page points to a browser with the extension
(`admin-ui/src/pages/SetupSigning.tsx:89-112`). Since #3017 it also tells a
wallet administrator whose approver is in a wallet app that "the confirmation
shows a code to scan with it instead" (:106-108). For enrolment it does not:
`enrolThisBrowser` sends the enrolment through `postSignedWithStepUp`
(`admin-ui/src/lib/console-keys-api.ts:275`), but the refusal carries no
`stepUpHandoff`, so the console falls back to its guidance. The hand-off test
in `admin-ui/src/lib/signed-act.test.ts` uses an `enroll/0.2` refusal with
`approverSigned` and a hand-off, which the VTC does not send today. Read
together, the phone-approver route works for every other `postSignedWithStepUp`
act, but only for an administrator who already holds a console key in this
browser; setting one up is still not possible from a phone approver.

**Holding a dedicated step-up factor closes the passkey route.** The
enrolment request offers every registered console passkey
(`get_all_passkeys(&state.passkey_ks)`, `bound_step_up.rs:734`), not the
identity's factors as `factors_of` (:475-494) would give them, and no step-up
passkey. When a console passkey answers, `approve` refuses it if the identity
holds a step-up approver or a step-up passkey (`holds_dedicated_factor`,
:496-505): `credentialNotAccepted` (:1127-1134). The comment above it
(:1121-1126) calls the check "unreachable through this door alone", reasoning from `factors_of`,
which the enrolment request does not use. A step-up passkey cannot answer
either, because the request did not offer it. So once an administrator binds
an approver or a step-up passkey, the only way left to enrol a console key is
the identity's own `authorization` (the extension, or
`cnm access authorize-key`). No test covers this case: the enrolment tests in
`vtc-service/tests/it/signed_step_up.rs` (:932-1442) never bind a dedicated
factor. Whether it is intended is not recorded in the code or the design
notes (Q9).

### 1.6 Policy and WebAuthn

- `PolicyPurpose` (`vtc-service/src/policy/model.rs:123`, `Admission` :165);
  `decides_authority()` (:219-232). `load_active_compiled`
  (`policy/mod.rs:66`) compiles on every call; nothing caches. Changing an
  authority policy is consent-gated (`acl/admin_consent.rs:190`
  `Act::ChangeAuthorityPolicy`; `trust_tasks/policy_tasks.rs:274`
  `gate_authority_policy`).
- `webauthn-rs` 0.5.5 with the stored type `Passkey`. The backup flags are
  readable at assertion (`AuthenticationResult::backup_eligible()`,
  `backup_state()`), not on a stored `Passkey`. No attested registration is
  used.

## 2. What the specification requires

From dtgwg-vti-spec `main` `1704728` and dtgwg-trust-tasks-tf `main`
`122ebe23a`:

- **VTI-SES-020**: "A node MUST resolve the subject's authority from its access
  control entry at authentication, and again at every refresh." That is a
  floor for authority, not a rule about assurance, and it does not forbid a
  per-request check. This note borrows its cadence by choice: the rule is
  resolved at `redeem` and at refresh and stored on the session (§1.6 for the
  cost of evaluating it more often).
- **VTI-SES-032**: "The assurance level of a session MUST be preserved across
  refresh. A session that was elevated MUST NOT silently return to a lower
  level."
- **VTI-SES-033**: "The lifetime of an access credential MUST be a function of
  the assurance level … an elevated session's credential MUST NOT be
  longer-lived than an unelevated one's."
- **VTI-APV-016**: "A node MUST bind a re-authentication factor to a subject
  only on evidence independent of the subject's signing keys …; the binding MUST
  prove possession … and MUST be audited." Hence no passkey registration below
  the rule (§4.4) and independent evidence for a first passkey (§4.5, Q3).
- **VTI-VTC-022**: "A VTC's policy MUST NOT confer authority … its policy MAY
  only refuse what that model permits." Hence the policy only raises the rule
  (§4.7).
- **`auth/signing-key/enroll/0.2`** item 5 (dtgwg-trust-tasks-tf
  `specs/auth/signing-key/enroll/0.2/spec.md:160`): a request for evidence about an
  enrolment whose standing is not yet checked "**MUST** be one the requester
  completes on an authenticator it presents itself — an inline request,
  answered by the producer that sent the enrolment — and **MUST NOT** cause any
  prompt to be delivered to the identity's registered devices, wallet or other
  channels." The hand-off link in §4.5 item 4 is shown only by the requester
  and pushes nothing, but it is answered by the wallet, not the requester, so
  item 5 needs the change in §8.
- **VTI-LNK-126 and VTI-LNK-130** (`spec/07a-links.md:790`, :818): a hand-off
  handle is issued only in the refusal sent to the party that sent the refused
  operation, and the reader "MUST recompute the binding from the returned
  operation and the request's challenge".
- **`auth/oob/grant/0.3`**: "A decline still names the context it declines, and
  needs no user verification." (§5.3)
- **`auth/signing-key/authorize/0.1`** (tf `specs/auth/signing-key/authorize/0.1/spec.md`,
  :71-79): the producer "**MUST** obtain the identity holder's agreement before
  signing, and **SHOULD** show them the key, label, scope, expiry and any key
  being replaced" (item 3) and "**MUST NOT** send the document on its own. It
  is embedded in the enrolment." (item 4); the consumer "**MUST NOT** act on an
  `authorize` document received on its own" (item 1) and compares the payloads
  as RFC 8785 canonical JSON as received (item 4). §4.9 and Q10.

## 3. Alternatives considered

- **A sign-in policy at the member's VTA.** It would make the community's
  requirement an operator choice of the member's agent; the community could not
  enforce it.
- **An `ext` requirement in `auth/oob`.** A receiver may ignore `ext`, and the
  grant cannot attest a second factor, so it does not fail closed.
- **An assurance attestation in `prove/0.4` + `grant/0.4`.** It is the member's
  agent's word: the VTA never sees step 2 (§1.1), the device writes the grant,
  and device classes rest on self-claims (§5.1). Verifying the second factor at
  the community removes the need. Kept for communities that later want a second
  VTA-held factor.
- **An audience member in the `auth/oob` specification.** It needs `_shared`
  0.3 and new versions over the 0.4 set, and `OobPurpose` is closed
  (`login|deviceEnrol`). The VTI extension member already reaches the wallet in
  signed documents (§1.1).
- **`verify_assertion_over_challenge` as the session factor.** It is
  operation-bound and elevates nothing (§1.3).
- **Making the 15-minute window the session's life, or re-prompting when it
  lapses.** The first lets a sign-in gesture satisfy `StepUpAuth` for every
  consequential act; the second turns the second factor into a 15-minute
  session. REST sessions already keep `acr` for their life and read freshness
  from `acr_expires_at` (§1.3), so no new level field is needed.
- **The step-up approver as the console session's second factor.** The rule
  asks for a passkey the community verifies on the browser's own device. An
  approver key lives on a phone, usually the one that made the wallet sign-in,
  so the session would rest on two keys on one device. The approver is used
  instead where it already fits: an operation-bound step-up, here console-key
  enrolment (§4.5 item 4).
- **The wallet signing `auth/signing-key/authorize/0.1` terms shown as a
  standalone QR code.** `enroll/0.2` already accepts the identity's own
  authorization with no step-up, and the extension already signs one in the
  console's own browser. A standalone code binds the terms to nothing the
  person is attending: any page can render terms naming its own key. It also
  has no way back to the console, and the authorization must not be sent to
  the VTC on its own (tf `authorize/0.1` producer item 4). So the
  authorization is carried inside an admin sign-in instead (§4.9). It is
  evidence from the wallet alone, so it serves only while the admin rule is
  `"none"`; under the rule the approver (§4.5 item 4) is the extension-free
  route.
- **A session gate alone for the console.** Console keys sign for up to 30 days
  without consulting the session (§1.5); the rule gates enrolment too.
- **Evaluating the rule per request.** Allowed (VTI-SES-020 sets a floor, not a
  ceiling), but every policy evaluation compiles (§1.6), so the rule is
  resolved at `redeem` and refresh and the stored result is compared per
  request. A stricter per-request read stays open to a later change without
  changing the stored shape.

## 4. Design

A wallet sign-in under a member rule of `"passkey"`, end to end. Read it for
where the wallet's part ends (`respond`) and where the community's second
factor begins (after `redeem`, in the browser); the `auth/oob` messages are
today's, and steps 5 to 8 are the proposal.

```
browser (SPA) ──(1) auth/oob/request, audience member|admin──▶ VTC
wallet ──(2) claim, identify, prove────────────────────────▶ VTC
       ◀──── step 2 (VTC-signed; admin audience in ext) ────
wallet ──(3) sign the grant (UV) ──▶ member's VTA   (VTA never sees step 2)
wallet ──(4) respond {grant}───────────────────────────────▶ VTC checks
                                                               contextDigest
browser ──(5) redeem──────────────────────────────────────▶ VTC mints the
        ◀── session: acr aal1, required_assurance aal2 ──── session (§4.1)
browser ──(6) GET /v1/member/me ──────────────────────────▶ reads the row
        ◀── below its rule; every other route answers
            403 second_factor_required (§4.4)
browser ──(7) second-factor/start ────────────────────────▶ offers this DID's
        ◀── WebAuthn challenge, UV required ───────────────  member_passkeys
            (none: 403 no_second_factor)
          navigator.credentials.get, on the browser's device
browser ──(8) second-factor/finish {assertion} ───────────▶ verifies, row
        ◀── acr aal2, amr + passkey, acr_expires_at ────────  raised (§4.3)
```

For the admin audience, steps 7 and 8 are the existing `purpose: stepUp`
ceremony, which `step_up_finish` completes on `sessions_ks` (§4.5 item 1).

### 4.1 Session assurance

- **New field** on `vti_common::auth::session::Session`:
  `required_assurance: Option<String>`, `#[serde(default)]`: the level the rule
  requires for this session, `"aal1"` or `"aal2"`. Every struct literal gains it
  (`None`, or the resolved value at a VTC mint site). This is a new struct field
  in a published crate, so the PR title carries `!` unless the type becomes
  `#[non_exhaustive]` in the same change.
- **Every VTC mint site sets it** for its audience (§4.8). The gate also
  **fails closed**: a row whose `required_assurance` is `None` is gated against
  the rule resolved from configuration at request time (a configuration read,
  not a policy evaluation).
- **Minting a wallet session.** `mint_session` and `mint_admin_cookie_session`
  take the required level; for `"aal2"` they mint `acr = "aal1"`, otherwise
  `acr = "aal2"` as today. Console passkey login passes the rule's level and
  keeps `acr = "aal2"`: it meets the rule. `amr` stays `AMR`; `acr_expires_at`
  stays `None`.
- **Raising.** The second factor (§4.3 member, §4.5 console) sets
  `acr = "aal2"`, pushes `"passkey"` on `amr`, and sets
  `acr_expires_at = now + STEP_UP_ELEVATION_TTL_SECS`, exactly as
  `step_up_finish` does, because the gesture is fresh.
- **Refresh.** `required_assurance` is copied at `refresh.rs:253`, :319 and in
  `replay_rotation` (:639), and re-resolved at refresh (VTI-SES-020's cadence)
  through a new hook on `AuthBackend` (`handle_refresh<B: AuthBackend>` is shared with the VTA,
  whose implementation returns `None`). A raised `acr` is never lowered
  (VTI-SES-032).
- **Tokens** keep the `acr` they were minted with until the next refresh (access
  lifetime follows `acr`, `mint.rs:101`, `refresh.rs:418`), so the gate reads
  the **session row**. `GET /v1/member/me` reports the row's `acr` and
  `required_assurance`; the `redeem` answer (`tasks.rs:1457`) may carry them
  too.

### 4.2 The rule (configuration)

- `[auth.second_factor]`: `member = "none" | "passkey"`,
  `admin = "none" | "passkey"`, both default `"none"`. A pure function
  `required_assurance(config, audience) -> &'static str` returns `"aal2"` for
  `"passkey"`, else `"aal1"`.
- Resolved at `redeem` and at refresh and stored on the session; the gate
  compares stored values, so no configuration or policy read happens per request
  (apart from the fail-closed fallback).
- A rule raised or lowered mid-session applies at the session's next refresh,
  bounded by the access token's lifetime (VTI-SES-033).

### 4.3 Member second factor (new routes)

- `POST /v1/member/passkeys/second-factor/start` and
  `POST /v1/member/passkeys/second-factor/finish` (names are a proposal, Q1),
  in `routes/member_portal.rs`, registered beside the passkey routes
  (`routes/mod.rs:1151-1162`), behind the same rate-limit governor as member
  passkey login. They are WebAuthn ceremonies like the other passkey routes,
  which the REST-route test exempts by path (`routes/mod.rs:1749`,
  :1800-1812); every other new operation here is a Trust Task, as
  `CONTRIBUTING.md` asks ("Every new remote operation is a Trust Task").
- `start`: `MemberAuth` with `require_proved_did()`; offers only `auth.did`'s
  `member_passkeys` credentials; binds the challenge state to the member session
  id and DID, as `step_up_finish` binds (`routes/auth.rs:1207`, :1222);
  `user_verification: required`. A DID with no portal passkey gets
  `403 {"error":"no_second_factor","fix":"…"}`. That answer goes only to the
  member's own authenticated session, so it is not the unauthenticated
  enrolment oracle VTI-SES-007 closed on the VTA's
  `POST /auth/passkey-login/start` (#3016, `vta-service/src/routes/auth.rs`);
  neither that route nor any VTA passkey login is used here.
- `finish`: verifies the assertion against that state (origin, RP-id hash,
  signature, credential offered), requires `user_verified()`, applies §4.1
  "Raising" to the `member_sessions` row only, and audits a new
  `MemberSecondFactor { did, credential_id }` event (`vtc_audit`). It never
  touches `sessions_ks`, so a portal passkey still never opens or elevates a
  console session.
- Useful alone: before any rule exists, a member may confirm a passkey
  voluntarily.

**A first portal passkey under the rule (the allowance).** Below the rule a
member cannot register a passkey (§4.4), so one who has none needs evidence
independent of the wallet (VTI-APV-016: "the authority of another
administrator" is one such kind):

- **Who issues it.** An administrator, for one member DID, through a new Trust
  Task `vtc/member/passkey-allowance/issue/0.1` (family name a proposal)
  authorized by `admin_signer` and behind the administrator's own step-up bound
  to that document, as the approver invite is (R2,
  `trust_tasks/step_up_approver_tasks.rs:11-17`). An administrator cannot issue
  one for their own DID (`step_up_approver.rs:383` is the model).
- **What it is.** A single-use token, stored hashed in a new keyspace
  `member_passkey_allowances` keyed by the token hash, holding the member DID,
  the issuer DID and `expires_at`. Default lifetime 24 hours, at most 7 days.
  The administrator passes it to the member out of band (a link or a code).
- **How it is used.** `POST /v1/member/passkeys/register/start` on a session
  below its rule accepts an `allowance` member; the token must be live, unused
  and for `auth.did`. `finish` binds the passkey, consumes the token in the same
  write, and the session is then raised as after §4.3 (the member has just
  proved the passkey with user verification).
- **Audit.** `MemberPasskeyAllowanceIssued { did, issuer, expires_at }` and
  `MemberPasskeyAllowanceUsed { did, issuer, credential_id }` in `vtc_audit`,
  naming the evidence as VTI-APV-016 asks.
- **Revocation.** `vtc/member/passkey-allowance/revoke/0.1` before use, and
  `list/0.1`, with the same authority.
  An expired token is refused like an unknown one.

**Portal passkeys registered before the rule.** Every portal passkey registered
today was bound on a session's evidence, usually a wallet sign-in
(`require_proved_did`, `member_portal/extractor.rs:36-47`), which VTI-APV-016
does not count as independent. The VTC does not record which. Proposed: under
the rule they are accepted as the second factor, and the gap is recorded in
Appendix F under VTI-APV-016 (§8). Passkeys bound after this change record how
(`boundBy`: `session` or `allowance`), so a community can later require
`allowance`-bound ones. The alternative, refusing them all so that every member
needs an allowance once, is Q3's second half.

### 4.4 The gate

- **Member.** In `MemberAuth::from_request_parts` (not in
  `authenticate_member_token`): when the row's required level is `"aal2"` and
  its `acr` is not, refuse with a new `AppError` variant answering
  `403 {"error":"second_factor_required","requiredAcr":"aal2"}` (the body shape
  of `StepUpAuth`, `vti-common/src/auth/extractor.rs:636`). The routes a
  below-rule session may use take a second, non-gating extractor
  (`MemberAuthBelowRule`, name a proposal): the two §4.3 routes and
  `GET /v1/member/me`. Sign-out (`routes/mod.rs:1322`), `POST /v1/member/session`
  (`member_portal.rs:241`) and token refresh are already outside `MemberAuth` and
  stay reachable below the rule.
- **Passkey registration keeps the gating extractor.** A session that holds only
  the first factor must not add the credential that satisfies the second
  (VTI-APV-016). The one exception is registration with an allowance (§4.3),
  which is evidence independent of the session.
- **Delegated signing.** The `SessionLiveness` check behind
  `member_portal/delegation.rs` refuses while the row is below its rule and
  passes once it is raised, so a below-rule browser key cannot sign as the
  member.
- **Console** (§4.5): the same check for `AdminAuth`/`AuthClaims` on VTC console
  routes, as a hook on `AuthState` that only the VTC implements
  (`vti_common::auth::extractor::authenticate` also serves the VTA). Allowed
  below the rule: `login/start|finish/0.2` with `purpose: stepUp`, sign-out and
  the console's session read (the exact set is Q7). Admin-audience delegated
  signing is refused below the rule as for members.

### 4.5 Console second factor and console keys

1. Minting under the admin rule per §4.1. `step_up_finish` already performs §4.1
   "Raising" on `sessions_ks`, so the existing `purpose: stepUp` ceremony is
   the console's second factor; no wire change.
2. **The rule gates console-key enrolment**, or it gates almost nothing (§1.5).
   While the admin rule is `"passkey"`, `handle_enroll` refuses the
   `authorization` path (wallet-only evidence) with a new declared code
   `secondFactorRequired`; a console key is enrolled only with a bound step-up
   (`has_mark`), answered by a passkey or, per item 4, by an approver bound on
   independent evidence. Delegations enrolled before the rule was raised stay
   valid until they expire (at most 30 days) or are revoked, and the console's
   signing-keys page says so.
3. **A first console passkey for a wallet administrator** needs evidence
   independent of the wallet (VTI-APV-016). Today only the install claim or
   `vtc admin emergency-bootstrap` provide it. Proposed (Q3): another
   administrator issues a one-time console-passkey enrolment invite, reusing the
   approver invite's shape and checks (R2: signed by another administrator
   behind their own step-up, a self-invite refused,
   `step_up_approver.rs:383`). An administrator with no console passkey
   under the rule is refused after `redeem` with that fix.
4. **A wallet approver for console-key enrolment** (Q8). An administrator who
   holds a step-up approver on their phone can set up console signing in a
   browser with no extension and no passkey. The console half exists since
   #3017 for other operations (§1.3): it reads `details.stepUpHandoff`
   (`acl/bound_step_up.rs:927-939`), shows the code and re-sends. What is
   missing is on the VTC: the enrolment step-up takes a passkey only and
   carries no hand-off (§1.5). Proposed:
   - **The request.** `request_for_enrolment` lists `approverSigned` beside
     `webauthn` in `accepts` and mints a hand-off handle **for every enrolment
     request that carries an authenticated admin session for `identityDid`**,
     whether or not the identity holds an approver (see "Not bound to the
     page's origin" below), and does not list the approvers. `approve-request/0.5` forbids both: "populate
     `payload.approvers` … at least one" and "A relying party **MUST NOT** list
     `approverSigned` for a subject that has no live approver" (tf
     `specs/auth/step-up/approve-request/0.5/spec.md:102`). So this needs a new
     `approve-request` version (after 0.6, which tf already has) in which an
     enrolment step-up may list `approverSigned` with `approvers` absent (§8).
     The pending mark holds the identity's live approvers
     (`PendingMark.approvers`, empty for enrolment today, :759), unlisted.
   - **A passkey or an approver (Q9).** The same request also offers every
     registered step-up passkey beside every console passkey, as it already
     offers every console passkey whoever the identity is, so the offer still
     says nothing about the identity. At `approve` and `approve_with_statement`
     the factor-union rule decides which answer counts, exactly as for any
     other step-up (`factors_of`): the identity's dedicated factors when it
     holds any, otherwise its console passkeys. An administrator who binds an
     approver can then still enrol a console key with that approver or a
     step-up passkey, rather than only through the extension (§1.5). The
     cheaper alternative, accepting a console passkey for enrolment even when
     a dedicated factor exists, reopens what the factor-union rule closes and
     is not proposed. A limit: the request's WebAuthn options would list every
     step-up passkey's credential id to anyone who sends an enrolment, as they
     list every console passkey's today, so a stranger learns the community's
     step-up passkey ids and their count, though not whose they are.
   - **No new oracle.** `requests/show` already returns the request and the
     operation whenever the handle is live, whatever the identity's factors
     (`take_handoff`, :677-703); that stays so. An answer from a key that is not
     a live approver of the subject is refused at `approve-response`
     (`approve_with_statement`, today `noGate` or `approverUnknown`), and only
     the subject, who signed that answer, learns it.
   - **Inline only.** The handle goes only into the refusal sent to the console
     key that sent the enrolment. The console shows it with #3017's
     `StepUpHandoffMessage`; the person scans it with their own phone, and
     nothing is pushed to the identity's devices. One console change is needed:
     #3017 shows the code only when the request accepts no `webauthn` with
     options and names no extension approver (`signed-act.ts:107`), and an
     enrolment request carries WebAuthn options whenever the community has a
     passkey (every console passkey, and with Q9 every step-up passkey), so the
     code would never show there. When a refusal carries a hand-off, the
     confirmation offers both: the code, and "Use a passkey instead". Today a
     community with no WebAuthn relying party or no registered passkey gets no
     request at all (`StepUpRequired`, `acl/bound_step_up.rs:727-741`); under
     this item it gets one with `accepts: [approverSigned]`, no `webauthn` and
     a hand-off, which #3017's console already shows unchanged.
   - **The extension approver.** The console answers with the extension's
     approver only when `approvers` is non-empty
     (`lib/bound-step-up.ts:239-245`). With `approvers` absent, an
     administrator whose approver is in the extension could not answer an
     enrolment in the browser, and under `admin = "passkey"` their extension
     authorization is refused too. So the console also offers the extension's
     approver when `accepts` has `approverSigned` and `approvers` is absent;
     the VTC decides whether it counts. `enroll/0.2` item 5 asks for "an inline request,
     answered by the producer that sent the enrolment", and VTI-LNK-126 and
     VTI-LNK-127 frame a hand-off for a key the person already delegated; here
     the answer comes from the person's wallet and the requester is not yet
     delegated. Both texts change with this (§8); until then this item is a
     divergence and is not built.
   - **The wallet** reads the link as VTI-LNK-128 to VTI-LNK-131 say: it acts
     only for a community in its records, calls `requests/show`, verifies the
     VTC-signed request, recomputes `boundTo` from the returned operation and
     the challenge, shows the service's reason and the operation, and after user
     verification signs the attest statement with its approver key and sends it
     as `approverSigned` in an `approve-response/0.7` proved by the subject. If
     the person declines, it sends nothing (VTI-LNK-131).
   - **The approver key** is never the identity: `check_distinct`
     (`acl/approver.rs:282-315`) refuses the subject's DID, any key in its DID
     document, any console key and any DID with an ACL row. It is an Ed25519
     `did:key`, at most five live per subject (`MAX_PER_SUBJECT`, :57), and a
     revoked one is never bound again (:31-33). A wallet keeps one per
     community, as the extension does, so communities cannot correlate the
     person by it. A lost phone means a new key and a new binding: an invite
     from another administrator or the operator, redeemed with its claim code
     (`redeem/start` and `redeem/finish`, `step_up_approver.rs:647-760`, :766-895:
     ordinary signed tasks, signed by the subject's own DID, which any wallet
     that signs as the identity may send; today only the console page does,
     through the extension). The console shows the invite link and claim code
     as text (`plugins/members/StepUpApprovers.tsx:170-181`), so a phone
     wallet takes the link by paste. The link is built on `public_url`
     (`step_up_approver.rs:475-478`), the base the `vtc-host` template also
     writes the community's `TrustTaskHTTPS`, `SignInPortal` and `VTCRest`
     entries from (`vta-sdk/templates/vtc-host.json:89-105`), and the
     startup self-check compares the published `TrustTaskHTTPS` and
     `SignInPortal` with it (`did_self_check.rs:124-140`). So a wallet ties
     the pasted link to its community by matching the link's origin to
     those entries, sends the redeem tasks to the community's
     `TrustTaskHTTPS` base rather than to the link's host, and refuses an
     invite whose origin matches none. A community that changes
     `public_url` republishes its DID document, as the self-check's warning
     already asks.
   - **Which approvers count.** `approve_with_statement` accepts it for an
     enrolment step-up when the approver binding is current. While the admin
     rule is `"passkey"`, the community counts only an approver whose binding
     came from another administrator or the operator: `enrolledVia` `install`
     (R1), `invite` (R2) or `offline` (R4). A self-service binding (R3) is
     independent evidence under VTI-APV-016 ("a factor the subject already
     holds"), but the factor it rests on may itself be a wallet-held one, so the
     rule, a stricter choice of the community, leaves it out.
   - **Finishing.** As #3017 does for other operations: the person chooses
     "I've approved it — continue" and the console re-sends the identical
     `auth/signing-key/enroll`. A re-send that finds a mark completes the
     enrolment through `has_mark` (`signing_key_tasks.rs:298`) as after a
     passkey. A re-send that finds nothing recorded is refused with a fresh
     request and hand-off, and the console shows the new code (the old handle
     stays answerable until it expires, VTI-LNK-125). Every enrolment re-send
     passes `admit_attempt` first (:272; 5 per key and 10 per identity in 10
     minutes, :92-98), so a person who presses "continue" early five times is
     answered `unavailable`. Proposed: a re-send that matches a live pending
     enrolment request for the same key and terms is answered with that same
     request and challenge and is not counted; it gets a new handle only when
     the old one was spent, so a pending request has at most one live handle.
     Any other re-send counts, so the limit still bounds the WebAuthn
     ceremonies and handles a stranger can park (`signing_key_tasks.rs:91-98`). Copy, as
     #3017's: "Scan this code with your wallet app. It shows you exactly what
     will be done; approve it there, then come back and continue." An
     administrator with neither an approver nor a passkey here keeps today's
     message (`SetupSigning.tsx:89-112`), whose #3017 sentence about a code
     (:106-108) is then true for enrolment too.
   - **Not bound to the page's origin.** A passkey ceremony is bound to the
     community's relying party, so a page on another origin cannot use it. A
     step-up code is not: any page can show one. For other operations only a
     key the person already delegated can obtain a hand-off, but with this item
     anyone can send an enrolment for their own key naming any identity and
     show the resulting code on a page of their own. The wallet's screen is the
     defence: it shows the community, "Let the signing key … act as you in the
     administration console" (the VTC's `reason`), the key's fingerprint and its
     label from the returned operation, never from the link, and asks the
     person to approve only a setup they started on a screen showing the same
     fingerprint. The console shows that fingerprint beside the code, as §4.9
     does. The check catches a mix-up, not a phishing page: that page shows its
     own key's fingerprint, which matches the wallet's. So the VTC mints an
     enrolment hand-off only when the enrolment arrives with an authenticated
     admin session for `identityDid` (the console has one after a wallet
     sign-in); without one the request offers `webauthn` only, as today. A
     stranger then cannot mint enrolment handles, and a phishing page needs the
     person's own session, which reduces this to the relayed sign-in §4.9
     already accepts. The request still answers a stranger exactly as an
     identity with no approver, so it reveals nothing. This is weaker than
     §4.9, whose terms come from a sign-in the person is attending, and is a
     reason §4.9 comes first.
5. With §4.9 (rule `"none"`) or item 4 (either rule), an administrator who
   signed in with a wallet and no extension can enrol a console key, and so
   reach the console's document-signed operations. Under the rule, without an
   approver, they need a console passkey in this browser (and no dedicated
   factor) or, with Q9, a step-up passkey. What
   works today and under this note:

   | The administrator holds | Admin rule | Console passkey here | Extension authorization | Authorization in a sign-in (§4.9) | Approver (item 4) |
   |---|---|---|---|---|---|
   | no dedicated factor | `"none"` | yes (today) | yes (today) | proposed | none held |
   | an approver or step-up passkey | `"none"` | no, today and with Q9 (§1.5); with Q9 a step-up passkey answers instead | yes (today) | proposed | proposed, with Q8 and Q9 |
   | any | `"passkey"` | only with no dedicated factor; with Q9 a step-up passkey answers | refused (item 2) | not offered (§4.9 item 5) | proposed, with Q8 and Q9: `install`, `invite` or `offline` bindings only |

The hand-off in item 4, from a console with no extension to the wallet that
holds the administrator's step-up approver and back. Read it for who sends
what: the console only shows the link, the wallet answers, and the console's
re-sent enrolment spends the mark. Steps 2 to 5 follow the approver step-up
([vtc-approver-step-up.md](vtc-approver-step-up.md) §5a) through the hand-off
link rather than the extension.

```
console ──(1) auth/signing-key/enroll (new console key)────▶ VTC
        ◀─(2) stepUpRequired: approve-request (new version)
              {subject, challenge,
               accepts: [webauthn, approverSigned],
               approvers absent} + hand-off handle ───────── parks a pending
              (with an admin session)                        mark
console shows the hand-off link as a QR code (#3017); the person scans it
wallet ──(3) auth/step-up/requests/show {handle}──────────▶ VTC
       ◀──── the VTC-signed request, the operation as received
          wallet: community in its records? verify the request,
          recompute boundTo, show the reason and the operation,
          user verification, approver signs the attest statement
          (declined: nothing is sent)
wallet ──(4) approve-response 0.7 {evidence: approverSigned},
              proved by the subject DID ──────────────────▶ VTC: a current
       ◀──── recorded                                        approver; under
                                                             the admin rule
                                                             install, invite
                                                             or offline only
console ──(5) the same enroll, re-sent when the person
              chooses "continue" ─────────────────────────▶ has_mark: the
        ◀──── enrolled                                       key is enrolled
```

### 4.6 Pages (admin-ui)

- `admin-ui/src/members/WalletSignIn.tsx` (both audiences; "Continue as …?" at
  :549): after `redeem`, read the session state; when it is below its rule, run
  the second factor straight away: member audience → a new
  `members/second-factor.ts` calling §4.3 with `navigator.credentials.get`;
  admin audience → `lib/step-up.ts` `stepUpSession()` (defined, called nowhere
  today).
- On `no_second_factor`, show the fix. On a cancelled or failed ceremony, offer
  "Try again" and "Sign out"; the session stays below its rule.
- Proposed copy: "Confirm with your passkey" ("Use passkey", "Sign out"); for a
  member with no passkey, "This community asks for a passkey after the wallet.
  You haven't added one here. Ask an administrator for a passkey allowance, then
  use it here."; for an administrator, "This community asks administrators for a
  passkey after the wallet. You have no console passkey. Another administrator
  can invite you to add one, or use `vtc admin emergency-bootstrap` on the
  server."; on failure, "The passkey wasn't confirmed, so you're not fully
  signed in."
- New routes regenerate `openapi.json` and `wire.ts` (`npm run wire:generate`).

### 4.7 The rule as a policy purpose

- `PolicyPurpose::SignInAssurance` (name a proposal), package `vtc.sign_in`.
  Input `{audience: "member"|"admin", actor: {did, role, member, manager}, now}`
  (the groups policy's actor shape, `groups/policy.rs:59-75`). Output
  `{"second_factor": "passkey"}` or `{}`.
- The effective rule is the stricter of the configuration (§4.2) and the policy.
  A policy that answers less is ignored, which is "may only refuse"
  (VTI-VTC-022).
- `decides_authority()` is true for it, so publishing or changing it goes
  through `gate_authority_policy` and `Act::ChangeAuthorityPolicy` consent.
- Evaluated at `redeem` and refresh only, so the missing compile cache costs two
  compiles per session per refresh period. A policy timeout fails closed to the
  configuration.

### 4.8 Session mint sites

| Mint site | Audience | Today | Under a `"passkey"` rule |
|---|---|---|---|
| `oob_tasks.rs` `mint_session` (:468) | member | `aal2` | `aal1`, `required_assurance = "aal2"` |
| `routes/auth.rs` `mint_admin_cookie_session` (:931), from `redeem_admin` | admin | `aal2` | `aal1`, `required_assurance = "aal2"` |
| Console passkey login (through `mint_admin_cookie_session`, :862) | admin | `aal2` | `aal2`; meets the rule |
| Member passkey login (`member_portal.rs:664-751`) | member | `aal2` | `aal2`; meets the rule |
| SIOPv2 member sign-in (`member_portal.rs:94`, deprecated) | member | `aal1` | `aal1`, `required_assurance = "aal2"` |
| Console DID authenticate (`/auth`) | admin | `aal1` | `aal1`, `required_assurance = "aal2"` |

### 4.9 A console-key authorization carried in an admin sign-in

While the admin rule is `"none"`, an administrator whose wallet is on a phone,
in a browser with no extension, can enrol a console key with the identity's
own `auth/signing-key/authorize/0.1`, as the console does today through the
extension in its own browser (`console-keys-api.ts:262-272`,
`lib/wallet.ts:381-399`). Nothing changes in `enroll/0.2` or `authorize/0.1`:
the VTC already accepts the authorization in place of a passkey
(`verify_authorization`, `signing_key_tasks.rs:516-581`). What is missing is a
way for the terms to reach the wallet bound to something the person is
attending, and for the signed authorization to come back to the console that
holds the key. An `auth/oob` admin sign-in already has both: a VTC-signed
step 1 and step 2 that the wallet verifies; a two-digit number the browser
shows and the person types into the wallet, which the VTC checks at
`identify` (`vti-oob-server/src/tasks.rs:779`, `util.rs:22-25`); step 2
naming the browser's key as `sessionKey` and the requesting browser
(`tasks.rs:837-846`); a `respond` payload with an `ext` (tf
`auth/oob/respond/0.3`; the grant inside it is closed, "additionalProperties
false", and is signed by the member's VTA, so it does not change); and a
`redeem` that only the browser holding the start key can call, whose answer
already carries an `ext` (:1459-1463). Proposed:

1. **The request.** The console carries the enrolment's terms, less
   `identityDid` and `authorization`, in
   `ext["org.openvtc.session"].consoleKey` of an admin sign-in's trigger:
   `signingKeyDid`, `scope: "console"`, `expiresAt`, and `deviceLabel` and
   `replaces` when set (member names here and below are proposals). It does
   so in two places. On the console's **first wallet sign-in** in a browser
   with no console key and no extension, it makes its console key first, as
   the setup page does today, so the one sign-in also offers the key (the
   wallet lets the person allow or skip it). From **"Set up signing"** in a
   console already signed in, it records the session's subject and starts a
   fresh admin sign-in. `expiresAt` is required here, although `enroll/0.2`
   lets it default: the person approves a stated expiry. The console proposes
   at most 14 days for a key enrolled this way (it offers renewal in a key's
   last five days, `RENEW_WITHIN_MS`, `console-keys-api.ts:55`), and a wallet
   may decline longer terms. The console shows the key's fingerprint beside
   the code, in the form wallets show it (the last eight characters of the
   `did:key` multibase, in two groups of four). The VTC accepts `consoleKey`
   only for the `admin` audience and only while the admin rule is `"none"`;
   it refuses a request whose `expiresAt` is in the past or beyond
   `MAX_LIFETIME_DAYS` (enrolment would cap it silently, `capped_expiry`,
   `acl/console_key.rs:354-359`, and the person would have approved a
   different expiry); it signs `consoleKey` into step 1's payload `ext`
   beside the audience, so step 2 carries it too (:629-635, :827-829).
2. **The wallet** that verifies step 1 and step 2 shows, with the approval it
   already asks for, the community, "Operator console", and the key's terms as
   `authorize/0.1` producer item 3 asks: a short fingerprint of
   `signingKeyDid`, the label, the scope, the expiry, and the key it replaces.
   If the person allows the key, after user verification it signs the grant as
   today and has the identity sign an `authorize/0.1` whose `issuer` and
   `payload.identityDid` are the identity, `recipient` the VTC, `payload` the
   terms with `identityDid` added, and `expiresAt` no later than five minutes
   after the sign-in's decision deadline (`DECISION_WINDOW_SECS = 120` from
   the claim, `vti-oob-server/src/record.rs:31-32`). It sends the
   authorization in the `respond` payload's
   `ext["org.openvtc.session"].authorization`. If the person skips the key, or
   the wallet does not know the member, it sends the grant alone; the sign-in
   completes as today.
3. **The VTC at `respond`** runs the checks of `verify_authorization` against
   the terms it signed into step 1, with `identityDid` the identified member,
   and refuses an `expiresAt` beyond the bound in item 2; the single-use claim
   stays with the enrolment. A mismatch fails the sign-in. It does not act on
   the authorization (tf `authorize/0.1` consumer item 1); it stores it with
   the sign-in record.
4. **`redeem`** returns it in the answer's
   `ext["org.openvtc.session"].authorization` to the browser that holds the
   start key, once; a redeem by any other key gets nothing, as today. Admin
   `redeem` sets new session cookies (`oob_tasks.rs:409-451`), so from "Set up
   signing" the console compares the redeemed subject with the one it
   recorded: on a mismatch it does not enrol, signs out, and says that another
   identity approved. Otherwise it sends its `enroll/0.2` signed by the
   console key with that `authorization`. The VTC's existing checks apply,
   including single use by `id` (:397-416) and administrator standing
   (:335-349).
5. **Under the admin rule** the VTC never puts `consoleKey` in step 1, so the
   wallet shows no key and signs nothing, and the console offers the approver
   route (§4.5 item 4). An authorization from the extension is refused with
   `secondFactorRequired` (§4.5 item 2).

```
console: no extension; makes the console key K_c
browser ──(1) auth/oob/request, audience admin,
              consoleKey {K_c, scope, expiresAt, label?} ─▶ VTC: admin rule "none"?
                                                             expiry within 30 d?
                                                             signs consoleKey
                                                             into step 1
browser shows the code and the number, K_c's fingerprint beside them
wallet ──(2) claim, identify {typed number}, prove ────────▶ VTC checks the number
       ◀──── step 2 (VTC-signed): audience, consoleKey,
             sessionKey, requester
          wallet: verify; show community, K_c fingerprint,
          scope, expiry, label, replaced key; allow or skip;
          user verification (declined: cancel, nothing signed)
wallet ──(3) respond {grant (unchanged),
              ext: authorize/0.1 by the identity
              over the terms} ─────────────────────────────▶ VTC: checks it
                                                             against step 1,
                                                             holds it
browser ──(4) redeem ──────────────────────────────────────▶ VTC
        ◀──── session + ext: the authorization (once) ─────
          console: same subject as before? (else sign out)
browser ──(5) auth/signing-key/enroll/0.2 signed by K_c
              {terms, authorization} ──────────────────────▶ verify_authorization,
        ◀──── enrolled                                       single use
```

**What could go wrong, and the answer.**

- **A page naming its own key.** Anyone can start an admin sign-in at the
  real VTC naming a key they hold, show its code and number on their own
  page, and lure an administrator into approving it. That is the existing risk
  of a relayed sign-in, which already yields an administrator session; here it
  also yields a console key for up to its expiry. The fingerprint does not
  help against this, since the attacker's page shows the matching one; it
  only catches a page whose terms differ from step 2's. The answer is the
  sign-in's own: the wallet shows the requesting browser, its location and
  whether it is on the same network (step 2's `requester`, VTC-signed). The
  person approves a named key with a stated expiry, at most 14 days, rather
  than a sign-in alone; the enrolment is audited as
  `evidence = "authorization"` (:502); and the key is listed on the
  signing-keys page, where it can be revoked. Communities that want more turn
  the admin rule on, under which this route is not offered.
- **Replay and duplicates.** The sign-in's `redeem` is single use, the
  authorization's `id` is spent at enrolment (consumer item 5), and its
  `expiresAt` ends minutes after the sign-in's decision deadline. A second scan
  of the same code finds a claimed sign-in.
- **A lapsed sign-in.** Prove, respond and redeem share the 120-second
  decision window from the claim; the key's terms are on the same approval,
  so they add one decision, not a step. A lapsed sign-in ends as today and is
  started again.
- **The wrong identity.** From "Set up signing", the console's subject check
  (item 4) stops a key being enrolled for an identity other than the one
  signed in.
- **Old wallets and old VTCs.** A wallet that ignores the member signs in as
  today; the console sees no authorization at `redeem` and shows today's
  setup message. A VTC that does not know the member never puts it in step 1,
  so no wallet signs one.
- **A lost or replaced phone.** Nothing on the phone is needed afterwards: the
  console key lives in the browser. A new phone signs in and authorizes again.
  A lost, unlocked phone can approve new sign-ins, and with them new keys:
  the existing sign-in risk.
- **Rollback.** Stop offering the member; keys already enrolled stay valid
  until they expire or are revoked.

Cost to the person: on a first wallet sign-in, nothing extra but the key's
terms and an allow-or-skip choice on the same approval. From "Set up signing",
a second sign-in: scan, type the number, approve with user verification.

Alternatives for the transport, and why not:

| Option | Binds to an attended ceremony | Way back to the console | VTI change | Steps for the person |
|---|---|---|---|---|
| Inside an admin sign-in (this section) | yes: VTC-signed terms, typed number, start key | `redeem` answer | VTC: carry `consoleKey` and the authorization; `ext` members | none extra on a first sign-in; one sign-in from "Set up signing" |
| A standalone QR of the terms | no: any page can render one | none | a relay endpoint | scan, approve, then a return step |
| The phone shows the signed authorization as a QR for the computer's camera | no | camera | none | scan, approve, show, hold up to camera |
| Paste or share the signed document | no | clipboard | none | scan, approve, copy, paste |
| A console `signingScope` on the admin sign-in | yes | the session | VTC and the console's delegation design | one sign-in |

A console `signingScope` would make the browser key sign console operations
for the session only (`member_portal/delegation.rs`), which the console
deliberately does not offer (`oob_tasks.rs:286-291`, "The console offers
none"); it changes what the console's keys are, not how one is enrolled.

## 5. Hardening the first factor at the VTA (later)

None of these is needed for the second factor, which the community verifies on
its own origin whatever the wallet or VTA does.

### 5.1 Current-factor proof for every UV key kind

`heartbeat_device_checked` (`vta-service/src/operations/device.rs:278-408`)
replaces a UV key at :335-366 and asks for `org.openvtc.uv-key-change` proof
only when the current key is `vtaPin` (:344-357). The gap is documented in
[wallet-sign-in-uv-keys.md](../02-vta/wallet-sign-in-uv-keys.md) ("A known gap
shared by the older kinds"). Proposed: the same proof by the **current** key for
`hardwareKey`, `prfSealedKey`, `webauthn` and `remoteApprover`, and operator or
out-of-band evidence for a first enrolment where none exists (VTI-APV-016 read
as covering UV keys; Q4). Cost: a wallet re-enrolling after losing its UV key
needs the operator path. Until built, an Appendix F entry (§8).

### 5.2 The VTA checks step 2 and names the audience

The wallet passes step 2 in `vault/sign-trust-task`'s `ext` (member name a
proposal: `org.openvtc.oob-step2`). The VTA verifies the VTC's
`assertionMethod` proof, recomputes `contextDigest` and compares it with the
grant's, reads `ext["org.openvtc.session"].audience`, and names it in `RemoteAsk`
(`oob_sign_in.rs:431-441`, which today carries origin, device, persona and
expiry) and in `sign_in_summary` (`trust_tasks/vault.rs:1889-1896`, which today
names origin, device and expiry). This matters for the
remote-approval prompt the extension triggers; a wallet that verifies step 2
itself can already show the audience. A grant without the member is signed as
today, for older wallets.

### 5.3 A decline grant

`GrantFields` has no `decision` (:151-180), and `authorize` always demands an
`Approve` UV decision (:596-614, :847), so a wallet declines with
`auth/oob/cancel/0.1`. The VTC already accepts a decline
(`vti-oob-server/src/tasks.rs:1003-1006`, :1117-1119). Proposed: the VTA signs a
grant with `decision: "decline"` with no UV decision, as `grant/0.3` allows.
Under `grant/0.4` a `login` decline still needs `sessionEndsAt` by its `oneOf`
(Q5).

### 5.4 Device attestation

`register_device` (`operations/device.rs:117-215`) accepts self-asserted
`hardwareBacked`/`biometricGated` and stores `attestation` unverified
(:112-116). A wallet sending App Attest or Android key attestation gains nothing
until the VTA verifies it; `specs/device/_shared/0.2` `DeviceAttestation` has no
Android Key Attestation kind (Q6).

## 6. Device-bound passkeys for administrators (later)

`[auth.second_factor] admin_device_bound = true` makes the console second factor
refuse an assertion whose `AuthenticationResult::backup_eligible()` is true, with
a message naming the fix (a security key or a device-bound passkey). Refusal at
registration needs attested registration
(`start_attested_passkey_registration` with an `AttestationCaList`) and is out of
scope.

## 7. Security considerations

- **Factor two is verified by the community** on its own origin (RP-id binding),
  so an old or hostile wallet or VTA cannot downgrade it.
- **Registration below the rule is refused** (§4.4); a first passkey under the
  rule needs independent evidence (the allowance in §4.3, the invite in §4.5,
  Q3). Portal passkeys bound before the rule are accepted with an Appendix F
  entry (§4.3).
- **A wallet approver for console-key enrolment** (§4.5 item 4) satisfies the
  admin rule only when its binding came from another administrator or the
  operator. Every enrolment request offers it, and one that carries an admin
  session for the identity carries a hand-off, without listing approvers, so the request still reveals nothing about the identity's
  factors. Its code is not origin-bound: anyone can request an enrolment of
  their own key and show the code on any page, so the wallet must show the
  key's fingerprint and label from `requests/show`'s operation and the person
  must compare it with the console's (§4.5 item 4, "Not bound to the page's
  origin"). That check does not stop a page that shows its own key's
  fingerprint, so the hand-off is minted only for an enrolment that carries an
  authenticated admin session for the identity, leaving the relayed-sign-in
  risk §4.9 accepts. The code lives at most 300 s and its handle is spent on the first
  read (`requests/show` consumer item 1), so a photographed code is of use only
  within that window and only once.
- **The phone hand-off for other operations** (#3017, §1.3) needs a key the
  person already delegated to produce a code. A stolen console key can still
  request any act and show its code; the wallet shows the operation the VTC
  returns, not what the page says, and recomputes `boundTo` from it
  (VTI-LNK-130). A person whose only step-up factor is an approver on a lost
  phone can take no bound-step-up act until another administrator or the
  operator invites a new one.
- **An authorization carried in a sign-in** (§4.9) is wallet-only evidence and
  is offered only while the admin rule is `"none"`. Its terms are VTC-signed
  into the sign-in the person approves, so a page cannot get a key authorized
  without the person approving that key, with its expiry, in an admin
  sign-in. A relayed sign-in now also yields a console key of at most 14 days,
  which the signing-keys page lists and revokes; the key's fingerprint does
  not detect a relay.
- **A dedicated factor answering enrolment** (§4.5 item 4, Q9): the request
  offers every console and step-up passkey and `approverSigned` to everyone,
  and the factor-union rule picks the answer that counts, so the request
  still reveals nothing about the identity's factors; it does reveal the
  community's step-up passkey ids and count (§4.5 item 4).
- **Existing console keys** enrolled before the rule was raised stay usable for
  up to 30 days; operators revoke them to enforce at once.
- **Synced passkeys** are recoverable through their cloud account;
  administrators can be held to device-bound ones only with §6.
- **Same device.** The passkey is on the machine showing the page; the wallet is
  a separate device. That is why the passkey is the second factor, not the only
  one.
- **First-factor strength** depends on the VTA's UV gate, which §5 hardens.
- **Privacy.** No new data leaves the wallet; the VTC stores one more session
  field.

## 8. Specification changes

Proposed for dtgwg-vti-spec `spec/06-sessions-auth.md`; identifiers are the
editors' to assign:

- A node that requires more than one factor for an audience records the
  session's required assurance at authentication, re-resolves it at every
  refresh (VTI-SES-020), and refuses every request of a session below it except
  those that raise it, end the session or read its state.
- A factor that raises a session's assurance is bound to the subject on evidence
  independent of the factor that authenticated the session (VTI-APV-016); a
  session below its requirement cannot bind one.
- Raising a session's assurance is preserved across refresh (VTI-SES-032) and
  does not lengthen its credential (VTI-SES-033).

Proposed for dtgwg-trust-tasks-tf: `auth/signing-key/enroll` 0.3, whose item 5
allows a hand-off link shown by the requester to the person as an inline
request; and a new `auth/step-up/approve-request` version in which an
enrolment step-up may list `approverSigned` with `approvers` absent (0.5
requires at least one, `spec.md:102`). For dtgwg-vti-spec `spec/07a-links.md`:
VTI-LNK-126 and VTI-LNK-127 also cover the requester of a console-key
enrolment, which is not yet a delegated key. For §4.9: the
`org.openvtc.session` extension gains `consoleKey` (request, step 1, step 2)
and `authorization` (the `respond` payload's `ext` and the `redeem` answer's;
the grant is unchanged); and, if the editors
read `authorize/0.1` producer item 4 ("**MUST NOT** send the document on its
own") and consumer item 1 as covering a consumer that holds the document
without acting on it until the enrolment, an `authorize` version that names
this carriage (Q10).

Appendix F (format per F.8): an entry under F.6 Key roles and custody for §5.1
(VTI-APV-016, the heartbeat behaviour, resolution §5.1); one under VTI-APV-016
for portal passkeys bound before a rule (§4.3); and an entry for any of
§4.3–§4.5 not built when the text lands. These divergence records go to
dtgwg-vti-spec as their own pull request, separate from the change proposals
above, as `CONTRIBUTING.md` keeps the two apart.

## 9. Compatibility, migration and rollout

- `required_assurance` is `serde(default)`; stored sessions read as before, and a
  row without it is gated against the configuration, which defaults to
  `"none"`. Both rules default to `"none"`: existing communities see no change.
- Wallets: none needs a change for the second factor. A wallet that does not
  show the audience still signs in; the passkey step is the browser's.
- `auth/oob` versions do not change. §4.9 adds `ext` members only: a wallet or
  VTC that does not know them signs in as today, and the console falls back to
  today's setup message.
- Rollback: set the rule to `"none"` (applies at the next refresh), or revert
  the release. Console keys enrolled through §4.9 or §4.5 item 4 stay valid
  until they expire (at most 30 days) or are revoked.

### 9.1 Decisions in this note

| Decision | Options considered | Reason |
|---|---|---|
| The community, not the wallet or VTA, verifies the second factor | VTA sign-in policy; an `ext` requirement; an assurance attestation in `prove`/`grant` | Only a factor the community verifies on its own origin fails closed (§3) |
| Mint `aal1` and store `required_assurance`; gate per request on the row | Per-request policy evaluation; a 15-minute session | Policy evaluation compiles each time; REST sessions already keep `acr` for life (§1.3, §3) |
| No passkey registration below the rule; first passkey by an administrator's allowance or invite | Registration on the wallet session | VTI-APV-016 needs evidence independent of the wallet (§4.3, §4.4) |
| Without an extension, console keys first by an authorization carried in an admin sign-in (§4.9), then by the approver (§4.5 item 4) | Approver first; a standalone QR; camera or paste return; a console `signingScope` | The authorization needs no change to `enroll` or `authorize` and the sign-in already binds it to an attended ceremony; the approver needs spec changes and serves the admin rule |
| The enrolment hand-off reuses the console's phone hand-off (#3017) and its "continue" re-send; the confirmation offers the code beside a passkey when the refusal carries both, and shows the key's fingerprint; the hand-off is minted only for an enrolment carrying an admin session for the identity | A separate enrolment page; polling every 3 s; the code only when no passkey can answer; a hand-off on every enrolment | One hand-off path in the console; an enrolment request carries WebAuthn options whenever the community has a passkey, so "only when nothing else can answer" would never show it; the code is not origin-bound and a phishing page shows its own fingerprint, so the session binding, not the fingerprint, keeps strangers from minting codes (§4.5 item 4) |
| Under the admin rule the authorization is not offered in a sign-in, and is refused at enrolment | Accept it under the rule | It is evidence from the wallet alone (VTI-APV-016) |
| An enrolment request offers dedicated factors to everyone; the factor-union rule picks the answer (Q9) | Accept console passkeys for enrolment despite a dedicated factor | Keeps the factor-union rule and the request's no-oracle property |
| Under the admin rule, only approvers bound by another administrator or the operator count | Any current approver | A self-service binding may rest on a wallet-held factor |

## 10. Tests

Test names cite the requirement they hold (VTI-SES-032, VTI-APV-016,
VTI-VTC-022). The refusal paths are the point of the feature.

- **§4.3** (`vtc-service`): a wallet-minted member session with a portal
  passkey completes start/finish and its row reads `acr = "aal2"`, `amr` with
  `passkey`, a live `acr_expires_at`; no portal passkey → `no_second_factor`;
  another DID's passkey, no UV, or another session's challenge → refused;
  `sessions_ks` untouched; after the window lapses and a refresh, still `aal2`.
- **§4.1, §4.2, §4.4 member**: under `member = "passkey"`, a redeemed session is
  `aal1` with `required_assurance = "aal2"`; every other mint site stores
  `required_assurance`; a row without it is gated against configuration; every
  member route but the allowlist answers `403 second_factor_required`; passkey
  registration is refused below the rule; delegated signing is refused below
  and passes after the raise; `GET /v1/member/me` reports the row; with
  `"none"`, minting and every route behave as today; a rule raised in
  configuration applies at the next refresh; the console is unaffected.
- **§4.5**: under `admin = "passkey"`, `redeem_admin` mints `aal1`; bearer and
  cookie console routes answer `second_factor_required` except the allowlist;
  `purpose: stepUp` raises the session; passkey login meets the rule;
  `auth/signing-key/enroll` with an `authorization` answers
  `secondFactorRequired` and with a bound gesture succeeds; a wallet
  administrator with no passkey is refused with the fix; with `"none"`, as
  today.
- **§4.3 allowance**: issued only behind the issuer's step-up and never for the
  issuer's own DID; a below-rule registration with a live allowance binds and
  raises; a used, expired, revoked or other-DID token is refused; both audit
  events are written; a passkey bound before the rule satisfies it, one bound
  after records `boundBy`.
- **§4.5 item 4** (VTI-LNK-126, VTI-LNK-130, VTI-APV-016): every enrolment
  request offers `approverSigned` and a hand-off, with or without an approver,
  and the two answers are indistinguishable; `requests/show` on the handle
  returns the enrolment operation; an `approverSigned` answer with a correct
  `boundTo` enrols the key; a wrong `boundTo`, another subject, or a revoked
  approver is refused; under `admin = "passkey"` an `invite` or `offline`
  approver enrols and a `selfService` one answers `secondFactorRequired`; no
  prompt reaches the identity's devices; a re-send matching a pending request
  gets the same request and challenge and is not counted by `admit_attempt`,
  and any other re-send is counted; an enrolment without an admin session for
  `identityDid` gets no hand-off; a community with no passkey gets an
  `approverSigned`-only request with a hand-off. Console (vitest, beside
  `signed-act.test.ts`): an enrolment refusal carrying a hand-off and WebAuthn
  options shows the code, the key's fingerprint and "Use a passkey instead";
  "continue" re-sends the identical document. A VTC test that an enrolment
  refusal today carries no `stepUpHandoff` (the case `SetupSigning.tsx`'s
  #3017 sentence assumes otherwise) comes first, as a test of today's
  behaviour.
- **§1.5 and Q9** (first, as a test of today's behaviour): an identity with a
  live approver or step-up passkey whose console passkey answers an enrolment
  step-up is refused `credentialNotAccepted`. With Q9's change: the request
  offers the same kinds to an identity with and without dedicated factors; a
  step-up passkey or an approver of the identity enrols; a console passkey of
  an identity with a dedicated factor is still refused.
- **§4.9**: under `admin = "none"`, an admin sign-in with `consoleKey` puts the
  terms in step 1 and step 2; a `consoleKey` with no `expiresAt`, a past one
  or one beyond `MAX_LIFETIME_DAYS` is refused at the request; a `respond`
  whose `ext` authorization differs from the terms in any member, is signed by
  another DID or by a console key, names another recipient, or has an
  `expiresAt` beyond the bound is refused; `redeem` by the start key returns
  the authorization once, a redeem by another key gets nothing, and the
  enrolment with it succeeds; a second enrolment with it is refused as used;
  a `respond` without it completes the sign-in and `redeem` carries none; a
  `member` request with `consoleKey` is refused and a `member` step 1 never
  carries it; under `admin = "passkey"` step 1 carries no `consoleKey`; the
  grant's bytes are those of a sign-in without `consoleKey`. Admin-ui vitest:
  from "Set up signing", a redeemed subject that differs from the recorded one
  enrols nothing and signs out.
- **§4.6**: admin-ui vitest beside the pages: below the rule the page runs the
  ceremony; `no_second_factor` shows the fix; cancel offers "Try again" and
  "Sign out"; at or above the rule no ceremony.
- **§4.7**: a policy can raise `"none"` to `"passkey"` but not lower
  `"passkey"`; publishing needs consent; evaluation only at `redeem` and
  refresh; a timeout fails closed.
- **§5**: `device.rs` tests (heartbeat replacing a `hardwareKey` without proof is
  refused, with proof passes, `vtaPin` unchanged); `tests/it/vault_sign_in_oob.rs`
  (a mismatched step 2 is refused, the summary names the console, a grant without
  step 2 is signed as today; a decline grant without UV is signed, an approve
  without it is refused).
- **§6**: with `admin_device_bound`, an assertion with BE set is refused.
- End to end: a wallet sign-in against a lab VTC with the rule on and off, with a
  software WebAuthn authenticator in the browser; platform passkeys and
  security keys by hand.

## 11. Open questions

1. **Q1. Member second-factor routes.** Are new
   `/v1/member/passkeys/second-factor/{start,finish}` routes acceptable as
   WebAuthn ceremonies beside the existing passkey routes, or should the
   portal reuse a Trust Task family (e.g. a `login/*/0.2` variant with
   `purpose: stepUp` against `member_passkeys`)?
2. **Q2. The rule.** Is a configuration rule with an `aal1` mint, a stored
   `required_assurance`, a per-request gate and enrolment gating the shape the
   maintainers want, and should the policy purpose follow in the same release?
3. **Q3. A first passkey under the rule.** Is an administrator's one-time
   allowance (portal) or invite (console) the right independent evidence? The
   alternative, only members who registered a passkey before the rule, locks out
   everyone else. And should passkeys bound before the rule count, with an
   Appendix F entry, or should every member re-bind once with an allowance?
4. **Q4. UV-key replacement.** Is VTI-APV-016 meant to cover UV keys, and is
   operator evidence acceptable for a first enrolment (§5.1)?
5. **Q5. Decline grant.** Should the VTA sign a decline without UV, and what
   should a `login` decline carry for `sessionEndsAt` under `grant/0.4`?
6. **Q6. Attestation.** Will the VTA verify device attestation, and will
   `DeviceAttestation` gain an Android Key Attestation kind?
7. **Q7. Console allowlist.** Which console bearer and cookie routes must a
   below-rule administrator session still reach, beyond step-up, sign-out and
   the session read?
8. **Q8. Extension-free console.** Is a wallet approver acceptable evidence for
   console-key enrolment (§4.5 item 4), given that it reverses the
   passkey-only choice in `request_for_enrolment` and needs a new
   `approve-request` version (approvers unlisted), `enroll` 0.3 and a wider
   VTI-LNK-126/127? Is offering it on every request, with a hand-off only when
   the request carries the identity's admin session, and no
   approver list, enough to keep the request from being an oracle?
   Without it, an administrator with only a wallet and no extension cannot
   enrol a console key under the admin rule. #3017 already shows the code for
   other operations, and its setup-page sentence (`SetupSigning.tsx:106-108`)
   reads as if enrolment were covered: was enrolment meant to carry a
   hand-off, and if so, is a code that any page can show acceptable for it
   when it is minted only for a request carrying the identity's admin session
   (§4.5 item 4)?
9. **Q9. A dedicated factor and console-key enrolment.** Today, once an
   administrator binds a step-up approver or a step-up passkey, a console
   passkey is refused for enrolment (`credentialNotAccepted`) and nothing else
   is offered, so only the extension's authorization remains (§1.5). Is that
   intended? If not, is the proposal in §4.5 item 4 (offer every console and
   step-up passkey and `approverSigned` to everyone, and let `factors_of`
   decide) the right fix, and can it land before the rest of item 4?
10. **Q10. An authorization carried in an admin sign-in.** Is carrying
   `authorize/0.1` from the wallet to the VTC in the `respond` payload's `ext`, checked at
   `respond`, held, and handed back at `redeem` (§4.9), consistent with
   `authorize/0.1` producer item 4 and consumer item 1, or does it need a new
   `authorize` version? Are `ext` members on the `respond` payload and the
   `redeem` answer the right carriage (the grant has no `ext`), and should the
   console offer the key on its first wallet sign-in, as §4.9 item 1
   proposes, or only from "Set up signing"?
11. **Q11. The hand-off link's host.** The console's "Open it in your
   wallet" link names `link.trustoverip.org` (§1.3), which had no DNS record
   on 2026-12-03, so no wallet can be associated with it as an app link and a
   tap reaches no wallet. Who serves that host and its association files, or
   should the console offer a link a wallet can claim? Scanning the code works
   meanwhile.

## 12. Order of work

| Phase | Deliverable |
|---|---|
| P0 | First, the §8 session-assurance text proposed to dtgwg-vti-spec. Then §4.3 member routes and the allowance; §4.1, §4.2 and the member half of §4.4 (configuration rule, minting, gate, no registration below the rule); §4.6 for the member audience; the Appendix F entry for passkeys bound before a rule |
| P1 | First, an authorization carried in an admin sign-in (§4.9, Q10), which changes neither `enroll` nor `authorize`. Then the answer to Q9 (a dedicated factor for enrolment) and the wallet approver for console-key enrolment (§4.5 item 4, Q8), their dtgwg-trust-tasks-tf text ahead of the code. Then the console second factor: §4.5 items 1 to 3 and the console half of §4.4; §4.7 policy purpose; Appendix F entries for anything not built |
| P2 | §5.1 to §5.4 at the VTA; §6 device-bound administrator passkeys |
