# Wallet sign-in: the device's user-verification key

A wallet signs a member in to a community with two documents the VTA signs as
the member's persona through `vault/sign-trust-task`: `auth/oob/identify`
("I am this DID"), signed unattended, and `auth/oob/grant` ("let this browser
key act as me at this origin until `sessionEndsAt`"), signed **only** with the
device's user verification. The gate is
`vta-service/src/operations/vault/oob_sign_in.rs`.

Two versions of each are signed: `identify/0.1` and `grant/0.3` for a
community that still answers the attested exchange (`claim/0.2`,
`prove/0.3`, key assurance level 1 only), and `identify/0.2` and `grant/0.4`
for the operational exchange (`claim/0.4`, `prove/0.6`), which a community at
level 2 or 3 answers (VTI-KEY-087). A `grant/0.4` is signed only for
`purpose: login`: one for `deviceEnrol` would ask this VTA to enrol a new
client, which it does not serve, and is refused as `oobDocumentInvalid`.

The user verification comes from the device's **UV key**, enrolled with the
`org.openvtc.uv-key` extension on `device/register` or `device/heartbeat` and
recorded on the device's own ACL row. Every grant approval arrives under
`ext["org.openvtc.uv-consent"]` on the `vault/sign-trust-task` request. The
grant digest `D` is SHA-256 over the RFC 8785 form of the unsigned grant, as a
multibase multihash (`grant_digest`); a decision approves it with
`payloadDigest == challenge == D`.

## The console-key authorization

`auth/signing-key/authorize/0.1` ("let this key sign as me at this community")
enrols a console key of the identity for up to 30 days, so the vault holds it
to the grant's rule: the same UV decision over the digest of exactly that
unsigned document (any of the five kinds), one signature per document `id`,
and a payload that is exactly the schema's, with `identityDid` the persona and
an Ed25519 `did:key` other than the persona to enrol. A `remoteApprover` phone
is shown the key's fingerprint, the community and the end of the enrolment.
Its refusals use the sign-in codes (`oobUvRequired`, `oobUvPending`,
`oobGrantReplayed`, …), so a wallet handles both the same way.

## No other door

`keys/sign-document` signs any document whose `issuer` is the signer's DID, so
it refuses these three documents in every version and registry spelling
(`permissionDenied`), as does `keys/derive-and-sign-document`. A persona signs
them through `vault/sign-trust-task` only.

## The five kinds

| Kind | Who holds it | Approval (`org.openvtc.uv-consent`) | What makes it user verification |
|---|---|---|---|
| `hardwareKey` | phone (Secure Enclave / StrongBox) | `{ decision }`, signed by the UV key | the OS uses the key only after a biometric |
| `prfSealedKey` | browser plugin, PRF passkey | `{ decision }`, signed by the UV key | the key is unsealed only by a PRF output the authenticator yields after UV |
| `webauthn` | a WebAuthn client | `{ decision }`, signed by the transport key, with a WebAuthn assertion as `evidence` | the assertion's UV flag |
| `vtaPin` | browser plugin, no PRF passkey | `{ decision, pinProof }`, decision signed by the transport key, no evidence | the PIN, checked by the VTA against a guess limit |
| `remoteApprover` | browser plugin, approving on the phone | `{ "remote": true }` | the phone's own biometric-gated approval |

Each kind is recorded as itself — in the binding, in the summary `device/list`
shows and in the audit row of every grant (`uvDecision.kind`) — so policy and
an auditor can tell a PIN from a passkey from a phone.

## `vtaPin` — a PIN the VTA checks

For browsers with no usable PRF authenticator (Linux Chromium without a
security key, password managers that offer passkeys without PRF).

**Enrolment.**

```json
{
  "kind": "vtaPin",
  "salt": "<base64url, 16..64 bytes>",
  "iterations": 600000,
  "verifier": "<base64url, exactly 32 bytes>",
  "hardwareBacked": false,
  "biometricGated": false
}
```

The browser derives `K = PBKDF2-HMAC-SHA256(utf8(NFC(pin)), salt, iterations,
32)`, then the Ed25519 seed `HKDF-SHA256(ikm = K, salt = empty, info =
"org.openvtc.uv-pin/v2/ed25519", 32)`, and sends `verifier` = that seed's
public key. The VTA refuses `iterations` outside 600 000..10 000 000, a salt
outside 16..64 bytes, a verifier that is not 32 bytes, and either claim set to
`true`. The VTA performs no PBKDF2 itself and holds **no secret**: it keeps the
public key and verifies signatures with it.

Why a signature (v2) and not v1's `HMAC-SHA256(K, …)` with `verifier = K`:
checking an HMAC needs its key, so v1 stored `K`, and anyone who could read
that row — a backup, a replica, a log that slipped — could make a valid proof
for any grant without the PIN and without meeting the guess limit. A public
key cannot sign. What a copied verifier still allows is offline guessing
against the PBKDF2 cost, which no verifier can prevent; it stays redacted for
that reason. A v1 proof is not accepted. A PIN enrolled as v1 is converted when
the VTA starts, or has to be set again: see
[PINs set with browser plugin 0.2.0](#pins-set-with-browser-plugin-020).

**Approval.** `pinProof = base64url(Ed25519-Sign(seed, utf8("org.openvtc.uv-pin/v2|" + D)))`
(64 bytes), beside a decision approving `D` signed by the device's transport
key with no `evidence`. Verified strictly (`verify_strict`) against the
enrolled verifier. `vta_service::operations::uv_pin::pin_signing_key` derives
the seed from `K` exactly as the browser does.

**The guess limit** (`vta-service/src/operations/uv_pin.rs`):

- five consecutive wrong proofs lock the PIN for 15 minutes;
- each wrong proof after a lock has expired locks it again for twice as long
  as the last — 15 min, 30 min, 1 h, … capped at 24 h;
- while locked, a proof is refused **without being checked**;
- a correct proof resets the count and the doubling.

The state lives in the ACL keyspace beside the device's row (`uv-pin:<did>`,
outside the `acl:` prefix), keyed to the PIN's enrolment instant, and every
update is a conditional write against the row as read, so two guesses racing
each other both count and the count survives a restart. A malformed proof (not
64 bytes of base64url) is refused as `oobUvInvalid` and not counted: it says
nothing about the PIN.

| Refusal (`details.code`) | `details` |
|---|---|
| `oobUvPinWrong` | `attemptsRemaining` (before the next lock); `lockedUntil` too when this proof imposed a lock |
| `oobUvLocked` | `lockedUntil` (unix seconds) |

**The summary** (`ext["org.openvtc"].uvKey` on `device/list` and the register
response, and `ext["org.openvtc.uv-key"]` on every heartbeat response) carries
`kind`, `salt`, `iterations`, `failedAttempts` and `lockedUntil` (unix seconds,
or `null` when not locked), so a browser whose local state was cleared can
derive `K` again from the PIN. **The verifier is never returned, audited or
logged**: it is a newtype whose `Debug` prints `<redacted>`, and nothing that
serialises a summary or an audit row reads it.

**Changing or removing a PIN.** A heartbeat that replaces a `vtaPin` key with
any new key must carry

```json
"org.openvtc.uv-key-change": { "pinProof": "<Ed25519-Sign(seed_old, utf8('org.openvtc.uv-pin/v2|change|' + sha256hex(JCS(new enrolment))))>" }
```

where the new enrolment is the `org.openvtc.uv-key` value exactly as sent. It
counts against the same limit. Refusals ride `details`:
`device:uvKeyChangeProofRequired` (no proof), `device:uvPinWrong`
(`attemptsRemaining`), `device:uvKeyLocked` (`lockedUntil`),
`device:uvKeyChangeProofInvalid` (malformed, not counted). Enrolling a PIN
where there is no UV key needs nothing extra; replacing a key of another kind
with a PIN needs that key's approval ([Replacing a UV key](#replacing-a-uv-key)).

**A forgotten PIN** is not recoverable by design: a manager disables or wipes
the device (`device/disable`, `device/wipe`) and the browser registers again
as a new device.

### PINs set with browser plugin 0.2.0

Plugin 0.2.0, the one of release VTI Fig, enrolled `K` itself as `verifier`
(v1). At every start, before anything is served,
`operations::uv_pin::convert_old_pins` replaces such a verifier with the public
key derived from it. The same PIN then works with a current plugin, and the
person notices nothing. Update the plugin before or after the VTA. The guess
count and any lock stay.

A record doesn't say which form it has, so only the verifier itself can tell:

| Salt | Stored verifier | What it is | What happens |
|---|---|---|---|
| 16 bytes | not the canonical encoding of a point of Ed25519's prime-order subgroup | `K`: every public key is such a point | converted; audit `device.uv-pin.converted` |
| 16 bytes | such a point | `K` in about 1 of 16 old records, or the key of a PIN set with a plugin built between 0.2.0 and the 32-byte salt | left as it is; audit `device.uv-pin.undecided` and a log warning, once |
| any other length | anything | not a PIN of 0.2.0, which used 16 bytes only | left as it is |

The VTA doesn't try both readings of the second kind. Taking a public key for
`K` would lock its owner out, and accepting either would let anyone with a copy
of a public verifier make a proof.

If a PIN of the second kind was set with 0.2.0, the VTA refuses it as wrong,
and the refusal's message says what to do:

1. In the plugin, choose "+ Add VTA" with the same VTA, run the command it
   prints, and connect.
2. Set a PIN.
3. Disable the old device: `pnm device disable <id>`.

To avoid this, update the plugin first and sign in once with the PIN before you
update the VTA: at a VTA of release VTI Fig, the plugin then sets the same PIN
again in the new form.

A copy of the store made before the conversion still contains `K`: a backup, a
disk copy or a snapshot. Whoever has `K` and also the browser's own key can
approve without the PIN. A backup is encrypted with its password. A disk copy or
snapshot of a VTA that keeps its seed in plaintext can be read without a key.
A new salt makes that `K` useless at the VTA. Change the PIN if somebody may
have read such a copy, and delete the copies you don't need. The conversion runs
at every start, so a VTA restored from an old backup converts its PINs too.

Don't go back to a VTA of release VTI Fig after the conversion: it can't check
a converted PIN that was set with 0.2.0.

### Threat model

- **A copied browser profile** carries the device's transport key, so it can
  sign decisions as the device. What it lacks is the PIN, and it cannot guess
  offline: `K` is never on the device after enrolment, and every guess must be
  a signature the VTA checks and counts. Five guesses, then a lock that doubles. A
  six-digit PIN is therefore safe against this attacker in a way it would not
  be if the browser held anything derived from it.
- **Malware in the running browser** can capture the PIN as it is typed and
  then approve as the member. A PIN is something the person knows, entered
  into the very software it protects against; it is weaker than a key a secure
  element or an authenticator holds. That is why it is a kind of its own.
- **The VTA holds no `K`** once a PIN is in the v2 form, only a public key. The
  VTA already holds the member's keys; a VTA compromise is total either way.

## `remoteApprover` — approve on the phone

The browser names the member's phone (the iOS app, which already answers
`task-consent/request/0.1` with Face ID), and each grant is approved there.

**Enrolment.**

```json
{ "kind": "remoteApprover", "approver": "<DID of the phone>", "hardwareBacked": false, "biometricGated": false }
```

**Who may be named** (`operations::device::uv_approver_eligible`). A browser
must not be able to name a DID it controls — the approval would then be its
own. A browser device is often a context admin, and a context admin can create
ACL entries in its contexts and register them as devices, so neither "has an
ACL entry" nor "is a registered phone" is something it cannot forge. What it
cannot write is the operator's designation of an approver, so the approver
must:

1. not be the browser itself, and hold a live ACL entry (the phone app is
   enrolled with `pnm acl create --did <did:key> …`);
2. be **designated by the operator**: this browser's own `stepUpApprover`
   (set on the browser's entry by an administrator — an entry may not modify
   itself), or a member of an approver set (`pnm approvals approvers add`,
   super-admin only);
3. not have been created by the browser;
4. if it carries a device binding, be an active mobile or desktop companion —
   never another browser or a service. (The phone app registers no binding.)

The rule is re-checked on every approval: an approver the operator stops
designating stops approving.

**Listing the candidates.** A heartbeat carrying
`ext["org.openvtc.uv-approvers"] = {}` is answered with
`ext["org.openvtc.uv-approvers"] = { "approvers": [{ "did", "displayName"?, "formFactor"? }] }`
— the DIDs this device may name, for a picker. (`device/*` has no task for
this; a new Trust Task URI needs a published specification first.)

**Approval.**

1. The browser sends the grant with `ext["org.openvtc.uv-consent"] = { "remote": true }`.
2. The VTA raises a task-consent request **bound to the enrolled approver**
   for this grant digest (`PendingTaskConsent::bound_approver`), signs a
   `task-consent/request/0.1` — `taskType` the grant's type, `requester` the
   browser's DID, `origin` the grant's origin, `subject` the persona, and one
   effect, `signIn`: *"Sign in to `<origin>` from your browser `"<name>"`. That
   browser can then act as you on `<origin>` until `<time>`."* — and pushes it
   to the phone over the same path as every consent request. It refuses
   `oobUvPending` with `details.matchCode` (the code the phone's sheet shows,
   `vta_sdk::task_consent::match_code` of the request's salted digest) and
   `details.expiresAt` (unix seconds).
3. The browser polls by sending the same request again. A poll re-reads the
   same request; it never raises another or rings the phone again.
4. The phone answers with its ordinary `task-consent/decision/0.2`. The
   decision handler accepts it only from the bound approver, and only for the
   request whose challenge and salted digest it echoes; approval mints the
   usual single-use grant for the browser.
5. The next poll consumes that grant — after every other check has passed, so
   a refusal never burns it — and signs. The audit row records
   `uvDecision.kind = "remoteApprover"` and the phone's DID as signer.

| Refusal (`details.code`) | When |
|---|---|
| `oobUvPending` | asked, not yet answered (`matchCode`, `expiresAt`) |
| `oobUvDeclined` | the phone declined; stays declined for this grant |
| `oobUvExpired` | the request lapsed: 120 s, never past the grant's `notAfter` |

A decline and a lapse are remembered (`BoundRequestMark`, swept ten minutes
after the request's expiry), so a late poll reads "declined" or "expired"
rather than asking the phone again. A grant id that has been signed is never
put to the phone.

### Threat model

The approval is made on a separate device behind its own biometric, so a
compromised browser cannot approve on its own. What it can do is ask: the
phone shows the origin, the browser's name and the match code, and the person
compares the code with the one the browser shows.

## Replacing a UV key

The UV key is the second factor for signing a grant; the transport key that
authenticates `device/heartbeat` is the first. A factor the first factor could
rewrite would not be a second factor, so a heartbeat that **replaces** a UV key
of any kind — with a key of any kind — must carry the **current** key's
approval under `ext["org.openvtc.uv-key-change"]` (enrolling where there is no
UV key needs nothing extra):

| Current kind | `org.openvtc.uv-key-change` |
|---|---|
| `vtaPin` | `{ pinProof }` — see [Changing or removing a PIN](#vtapin--a-pin-the-vta-checks) |
| `hardwareKey`, `prfSealedKey` | `{ decision }`, signed by the current UV key, no evidence |
| `webauthn` | `{ decision }`, signed by the transport key, with a user-verified assertion from the enrolled passkey as `evidence` |
| `remoteApprover` | `{ decision }`, signed by the enrolled approver's `did:key` (the phone), no evidence — or `{ "remote": true }` to have the VTA ask the phone ([below](#replacing-a-remoteapprover-key-asking-the-phone)) |

`decision` is a `task-consent/decision/0.2` addressed to the VTA, with
`issuedAt` within five minutes, `decision: approve`, and

```text
payloadDigest == challenge == multibase(sha2-256 multihash(
    utf8("org.openvtc.uv-key-change/v2|") ‖ utf8(device DID) ‖ utf8("|")
    ‖ JCS(new enrolment)))
```

where the device DID is the heartbeat sender's (the device whose key
changes) and the new enrolment is the `org.openvtc.uv-key` value exactly as
sent (`vta_service::operations::device::uv_key_change_digest`;
`vta_sdk::protocols::device_management::UV_KEY_CHANGE_DOMAIN`,
`uv_key_change_digest_input` and `uv_key_change_ext`). The domain prefix means
no grant decision can ever authorise a key change. The device DID binds the
decision to one device: two devices enrolled with the same hardware UV key
cannot have one decision replace both. (`v1` hashed the enrolment alone, so a
decision used on one such device also replaced the other's key; a `v1`
decision no longer verifies.) Refusals ride `details.code`:
`device:uvKeyChangeProofRequired` (no approval) and
`device:uvKeyChangeProofInvalid` (the approval does not verify, is stale, is
for another key, or is by the wrong signer).

Every replacement — and every refused one — writes a `device.uv-key.replace`
audit row (`success` / `denied`) and logs at `warn` with
`security_alert = true`, so an operator's log pipeline can alert on it.

**A lost UV key** (a lost phone, a deleted passkey) cannot approve its own
replacement: a manager disables or wipes the device (`device/disable`,
`device/wipe`) and it registers again as a new device, as for a forgotten
PIN.

### Replacing a `remoteApprover` key: asking the phone

A browser cannot sign as its phone, so for a current `remoteApprover` it may
instead send `ext["org.openvtc.uv-key-change"] = { "remote": true }` beside
the new enrolment (`vta_service::operations::uv_key_change`):

1. The VTA re-checks that the enrolled approver is still one the browser may
   name, then raises a task-consent request **bound to that approver** whose
   `challenge` and `payloadDigest` are both the key-change digest above —
   **not salted**: the phone recomputes it from the request's `requester`
   (the device DID) and the effect's `after`, and signs exactly that. The
   VTA-signed `task-consent/request/0.1` carries `taskType`
   `device/heartbeat/0.3`, `requester` and `subject` the browser's DID,
   `approverSet` `org.openvtc.uv-key-change`, and exactly one effect:
   `{ "kind": "uvKeyChange", "path": "org.openvtc.uv-key", "before": <current
   enrolment>, "after": <new enrolment exactly as sent>, "summary": … }`.
   The heartbeat is refused `device:uvKeyChangePending` with
   `details.matchCode` (`vta_sdk::task_consent::match_code` of the digest,
   what the phone shows) and `details.expiresAt` (unix seconds; 180 s).
2. The browser polls by sending the same heartbeat. A poll never raises the
   request again or rings the phone again.
3. The phone answers with its ordinary `task-consent/decision/0.2`, signed by
   its `did:key`, addressed to the VTA. The decision handler accepts it only
   from the bound approver and only with `challenge == payloadDigest ==` the
   request's digest, and keeps the **whole signed decision** for that device
   and that new key (for 120 s). A denial marks the request declined.
4. The next poll with the **same** enrolment takes the decision (single use),
   checks it exactly as an inline `decision` is checked — signer, digest,
   this VTA as `recipient`, `issuedAt` within five minutes — and applies the
   change (`device.uv-key.replace`, `security_alert`). A different enrolment
   is a different request.

A change decision's `id` is spent when it authorises a change, whichever way
it arrived (inline or left by the phone), so one decision never authorises a
second change.

| Refusal (`details.code`) | When |
|---|---|
| `device:uvKeyChangePending` | asked, not yet answered (`matchCode`, `expiresAt`) |
| `device:uvKeyChangeDeclined` | the phone declined this change |
| `device:uvKeyChangeExpired` | the request lapsed, or the decision was not collected in time; after a further 60 s the same change may be asked for again |
| `device:uvKeyChangeTooMany` | two requests from this device are already awaiting the phone |
| `device:uvKeyChangeBusy` | a concurrent poll raised the request and it has since been answered or lapsed; retry shortly |
| `device:uvKeyChangeProofInvalid` | the approver is no longer designated, or the phone's decision did not verify or was already used |

The browser's display name is one it sets itself (`device/register`,
`device/heartbeat`), so the phone is never shown it as a fact: the effect's
summary quotes it after "Name the browser gave itself, not checked by your
VTA:", stripped of quotes and control characters. A phone app that shows a
name of its own should label it the same way.

The request shows the new enrolment to the phone in full; for a new `vtaPin`
that includes the PIN's public verifier, which otherwise never leaves the VTA.
It travels only to the member's own approver, inside the signed request.

**Client work.** The wallet must build the decision with the current key,
over the `v2` digest (its own device DID included), before sending the new
enrolment; for a `remoteApprover` it sends
`{ "remote": true }` and polls as above, showing the match code. The phone
app (iOS) answers key-change requests from a dedicated, always
owner-authenticated screen.

## See also

- [Task consent (DTTE)](./task-consent.md) — the ceremony `remoteApprover` reuses.
- [Approvals](./approvals.md) — approver sets.
