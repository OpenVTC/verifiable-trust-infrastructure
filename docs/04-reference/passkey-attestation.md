# Passkey attestation

When an authenticator registers a passkey it may send an **attestation
statement**: a signature by a key its manufacturer certified, saying what
make and model of authenticator made the credential. The VTA and the VTC
check that statement, verify its certificate chain against trusted roots,
and **record** what was established beside the passkey. By default nothing is
decided from it. An operator can **require** attestation per role — "the
community's administrators must use a FIDO-certified security key" — see
[Requiring attestation](#requiring-attestation).

This page is for operators: what is recorded, how to configure it, how to
require it without locking yourself out, and what it costs. The verification rules are in `vti-webauthn`'s README and its `rp`
module documentation.

## What is recorded

Each passkey registered from this release on carries an attestation record:

| Field | Meaning |
|---|---|
| `trust` | `none` (no attestation sent), `selfAttested` (signed by the credential's own key), `verified` (the chain reaches a trusted root), `unverified` (valid, but provenance not established), `untrusted` (FIDO metadata reports the authenticator revoked or compromised) |
| `reason` | why `unverified` / `untrusted`: `noTrustAnchor`, `chainNotTrusted`, `metadataUnavailable`, `nonConformingCertificate`, `unsupportedAlgorithm`, `unsupportedFormat`, `deprecatedFormat`, `statusCompromised`, `trustNotConfigured` |
| `format`, `type` | the statement format (`packed`, `tpm`, …) and attestation type (`basicOrAttCa`, `anonCa`, `self`, `none`) |
| `aaguid` | the authenticator model's AAGUID, when it sent one |
| `description` | the model's name, from FIDO metadata (or the configured root) — only when verified |
| `certificationStatus`, `latestStatus` | the FIDO certification status (`FIDO_CERTIFIED_L2`, …) and the latest status report, from FIDO metadata |
| `trustSource`, `mdsSerial` | which root verified it (`fidoMds` / `configured`) and the metadata BLOB's serial number |
| `certificateSha256`, `evaluatedAt` | the attestation certificate's fingerprint, and when this was evaluated |

Where it shows:

- **VTC** — `auth/passkey/list` (an administrator's own passkeys) and
  `auth/passkey/admin-list` (a member's step-up passkeys) carry it in
  `ext["org.openvtc.webauthn"].attestation`, keyed by credential id; the
  member portal's `GET /v1/member/passkeys` carries it as `attestation` on
  each passkey.
- **VTA** — `vta/passkey-vms/list` (and `GET
  /did/verification-methods/passkey`) carry it in
  `ext["org.openvtc.webauthn"].attestation`, keyed by verification-method
  id. It is **never** put in the DID document.

Passkeys registered before this release show no record.

## What is refused

With no [requirement](#requiring-attestation) configured, a statement that is **cryptographically invalid or inconsistent** with the
registration — a bad signature, a certificate for another key, a certificate
AAGUID that contradicts the authenticator data, a TPM `certInfo` or Android
key description that does not match, a wrong Apple nonce — fails the
registration, whatever is configured. A genuine authenticator never sends
one; a tampered or broken response does. ECDAA statements are refused too.

Everything else registers:

- no attestation, an unknown root, no metadata;
- an attestation certificate that departs from its format's profile — a
  missing or extra subject attribute, a version 1 certificate, a CA leaf, a
  critical AAGUID extension, a TPM AIK without its TCG names — recorded
  `unverified` (`nonConformingCertificate`), so an off-spec security key
  can still enrol (the first administrator's at install included). It is
  judged only after the signature verifies;
- a statement algorithm not verified here (`unsupportedAlgorithm`): TPM
  SHA-1, or an `alg` not recognised at all, whose signature is then **not
  checked** — the record says so, and the passkey is never `verified`;
- a revoked or compromised model (recorded `untrusted` and logged with
  `security_alert = true`), whichever root its chain reached — a configured
  root does not make a model FIDO metadata reports revoked trustworthy;
- the deprecated `android-safetynet` format (`deprecatedFormat`) and any
  format not known here, such as `compound` (`unsupportedFormat`): nothing
  in them is checked.

## Configuration

Both services read a `[webauthn.attestation]` section. Every key is optional.

```toml
[webauthn.attestation]
# VTC only — what each ceremony asks the authenticator for:
# "none", "indirect" or "direct". Unset, the default shown; a role with a
# requirement (below) always asks for "direct".
admin = "direct"     # console passkeys, and the first administrator's at install
step_up = "direct"   # step-up (approval) passkeys
member = "none"      # member-portal passkeys

# VTC only — what each role's passkeys must establish (see "Requiring
# attestation"). All "any" by default.
[webauthn.attestation.require]
admin = "any"
step_up = "any"
member = "any"
certification_level = "L1"   # the floor for "certified"

[webauthn.attestation.mds]
enabled = true                              # use the FIDO Metadata Service
url = "https://mds3.fidoalliance.org/"      # the BLOB's URL (https, public host)
signer_name = "mds.fidoalliance.org"        # the name its signing certificate must carry
discard_cache = false                       # true for one start: ignore the cached BLOB
refresh_hours = 24
timeout_secs = 120
max_bytes = 33554432                        # 32 MiB, the most accepted

# Further roots, for private or enterprise authenticators. Repeatable.
[[webauthn.attestation.trust_roots]]
pem_file = "/etc/vtc/attestation/acme-root.pem"   # or pem = """-----BEGIN CERTIFICATE-----…"""
description = "ACME corporate security key"
aaguids = ["0b4f3699-4016-4fa5-8e32-9948e0dce59c"] # optional: only these models
```

`aaguids` limits which models a root vouches for, by the AAGUID the
registration claims. For `android-key` and `tpm` that AAGUID is chosen by
software on the device, not by the certified key, so any device under the
same vendor root can claim a sibling model's AAGUID: treat the restriction
as a statement about the vendor root, not proof of the exact model. The same
holds for FIDO metadata matched by AAGUID for those two formats.

A configured root that cannot be read fails startup.

### Conveyance and what users see

`"direct"` asks the authenticator for its attestation as made. For a
**security key** (a roaming authenticator) the browser then asks the user
for consent — Chrome: *"… wants to see the make and model of your security
key"* — and anonymises the statement if they decline. **Platform passkeys**
(iCloud Keychain, Google Password Manager, Windows Hello synced passkeys)
almost always return no attestation whatever is asked, so they record
`none`. `"none"` asks for nothing and shows no prompt; set any ceremony back
to it to remove the prompt.

On the **VTA**, passkey verification methods are enrolled by the wallet,
which builds the creation options itself (`vta/passkey-vms/enroll-challenge`
carries no conveyance), so the wallet's own choice applies; there is no VTA
conveyance setting. The VTA verifies and records whatever statement the
wallet's authenticator sends.

### FIDO metadata

With `mds.enabled` (the default) the service fetches the FIDO Metadata
Service BLOB in the background — at startup and every `refresh_hours` — and
verifies its signature chain to the FIDO-published root built into the
binary (GlobalSign Root CA - R3, SHA-256
`cbb522d7b7f127ad6a0113865bdf1cd4102e7d0759af635a7cf4720dc963c53b`, valid to
2029-03-18). That root is a public WebPKI root, so the BLOB must also be
signed by a certificate named `signer_name` (`mds.fidoalliance.org`, the
name on the official BLOB's signing certificate; exact match, no
wildcards). A BLOB is refused if its signature does not verify, its signer
is another name, it is past its `nextUpdate`, its `nextUpdate` is more than
90 days ahead, or — while the BLOB held is still current — its serial number
is lower than the one held. Once the held BLOB is past its `nextUpdate`, any
valid current BLOB replaces it whatever its serial, so a bad BLOB holds its
place for at most 90 days.

The serial floor lives in memory, set by the BLOB held; across a restart it
survives only through the cached BLOB. A host with no cache (none
configured) starts each run with no floor, and accepts the first valid
current BLOB it fetches.

**Resetting the cache.** To drop a cached BLOB you no longer trust (or to
switch to a mirror whose serials are lower), set `discard_cache = true` and
restart: the cached BLOB is not loaded, and the next successful fetch
replaces it. Then unset the key.

- **One outbound HTTPS fetch** per refresh (about 11 MB today), through the
  workspace's hardened client: public addresses only, at most three
  redirects (the official URL redirects once), the timeout and size cap
  above. A failure is retried with a jittered backoff from one minute,
  doubling to at most six hours.
- **Cached** in the store (VTC: the `passkey` keyspace; VTA: `passkey_vms`;
  both excluded from backups), so a restart without network keeps verifying
  until the cached BLOB's `nextUpdate`.
- **Fails open.** If the BLOB cannot be fetched, registrations go on; once
  the held BLOB passes its `nextUpdate`, attestation is recorded
  `unverified` (`metadataUnavailable`) until a fetch succeeds. Failures are
  logged at `warn`.

Set `enabled = false` where the host has **no egress** — a VTA in a Nitro
Enclave, an air-gapped community — or to trust only `trust_roots`. Nothing
is fetched then, and only configured roots verify.

Certificate revocation lists are not checked, for the metadata chain or the
attestation chains: revocation of an authenticator model reaches the service
through the metadata's status reports.

## Requiring attestation

### Levels

From weakest to strongest:

| Level | A passkey qualifies when its attestation was … |
|---|---|
| `any` | anything, or nothing at all. The default: today's behaviour. |
| `attested` | `verified`: its certificate chain reaches a FIDO metadata root or a configured `trust_roots` root. |
| `configured` | `verified` to a root **you configured** (`trust_roots`) — corporate-issued keys from your own CA. FIDO metadata alone does not qualify. |
| `certified` | `verified` through FIDO metadata **and** FIDO-certified at `certification_level` or above (`L1`, `L1plus`, `L2`, `L2plus`, `L3`, `L3plus`; default `L1`). |

Above `any`, a passkey never qualifies if it is recorded `untrusted`
(revoked or compromised), `unverified`, `selfAttested` or `none`, or has no
record at all — every passkey registered before attestation was recorded.
`configured` and `certified` are alternatives: a key verified by your own
root carries no FIDO certification, and a FIDO-certified key does not chain
to your root.

**Phone and platform passkeys usually cannot meet `attested`.** iCloud
Keychain, Google Password Manager, Windows Hello synced passkeys and password
managers (1Password, Bitwarden, …) almost always send no attestation, or a
self or anonymised one, whatever is asked. Setting a requirement above `any`
for a role in practice means **security keys** (YubiKey, Feitian, Token2,
Google Titan, …) or a corporate authenticator under your own root for it.
Tell the people holding that role before you turn it on.

### VTC: `[webauthn.attestation.require]`

| Key | Governs | Enforced at |
|---|---|---|
| `admin` | administrator console passkeys | registering one (console, and the **install claim** — the first administrator's passkey is held to it too); console sign-in; console step-up; a console passkey answering an operation-bound step-up or a decision's `webauthn` evidence |
| `step_up` | step-up (approval) passkeys | redeeming a step-up passkey invite; every assertion with one (an operation-bound step-up, a decision's `webauthn` evidence) |
| `member` | member-portal passkeys | registering one; portal sign-in |

- **Unknown values fail startup** — a level, a key, a `certification_level`.
- **Conveyance follows the requirement.** A role with a requirement asks for
  `"direct"` attestation automatically (and an `"indirect"` setting is asked
  as `"direct"`); without it no authenticator could meet the requirement.
  Setting that role's conveyance to `"none"` beside a requirement **fails
  startup** with an error naming both settings.
- **One refusal.** A passkey that does not qualify is refused with one
  message naming the role and the level — *"this passkey does not meet the
  attestation requirement for administrator passkeys (certified)"* — and
  never which check failed. The reason (`notRecorded`, `notVerified`,
  `compromised`, `wrongTrustSource`, `notCertified`) is logged at `warn` with
  the DID and credential id; `compromised` is logged with
  `security_alert = true`. At registration nothing is bound; at sign-in or
  step-up nothing is minted or elevated.
- **What does not check it:** revoking a passkey, and the gesture an
  existing passkey gives to add another (console enrolment's `uvCredential`,
  a further step-up passkey's gesture). Both stay possible with a passkey that
  no longer qualifies, so a holder can always move to a qualifying key and
  retire the old one.
- **Listings say whether each passkey qualifies.** `auth/passkey/list` and
  `auth/passkey/admin-list` add, when the role has a requirement,
  `ext["org.openvtc.webauthn"].requirement`: `{"role": "admin", "level":
  "certified", "met": {"<credentialIdHex>": true|false}}`. The member
  portal's `GET /v1/member/passkeys` adds `meetsRequirement` to each passkey.
- Wallet sign-in (a VTA identity) and DI-signed `cnm` / API sign-in are not
  passkeys and are not affected.

### VTA: `[webauthn.require]`

```toml
[webauthn.require]           # by the signer's ACL role; all "any" by default
admin = "certified"
initiator = "any"
application = "any"
reader = "any"
monitor = "any"
certification_level = "L1"
```

Enforced where a passkey verification method authenticates: passkey login
(`/auth/passkey-login/finish`) and the `webauthn` gate of
`auth/step-up/approve-response` (by the approver's role). The method's
record from its enrolment here is checked; a method with no record — enrolled
before records were kept, restored from a backup (records are not backed
up), or not enrolled at this VTA — does not qualify. It is a separate table
from `[webauthn.attestation]`, which is the trust configuration the VTA shares
with the VTC.

Not enforced at enrolment: the wallet builds the creation options and chooses
the conveyance (`vta/passkey-vms/enroll-challenge` carries none), so the VTA
cannot ask for `"direct"`; a method that does not qualify enrols, is listed
with its record, and cannot sign in for a role that requires more. A VTA has
no passkey lockout to guard: every ACL subject can still authenticate with
its DID key.

### Re-checked at every sign-in

A record says what was true at registration. Each sign-in and step-up also
asks the FIDO metadata **held now** about the record's AAGUID:

- a compromise status published since (`REVOKED`,
  `ATTESTATION_KEY_COMPROMISE` of that attestation certificate,
  `USER_VERIFICATION_BYPASS`, `USER_KEY_REMOTE_COMPROMISE`,
  `USER_KEY_PHYSICAL_COMPROMISE`) fails every level above `any`, whichever
  root the chain reached — the model stops signing in the day the metadata
  that reports it is fetched;
- for `certified`, the current certification status replaces the recorded
  one, so a withdrawn certification stops qualifying.

**A metadata outage never locks anyone out.** When the metadata cannot answer
— disabled, not yet fetched, past its `nextUpdate`, no entry for the AAGUID,
or no AAGUID (`fido-u2f` keys) — the stored record decides: a passkey
recorded `verified` still qualifies. "No current revocation information" is
not evidence of a revocation, and failing closed on it would let an
unreachable `mds3.fidoalliance.org` lock out every administrator at once.
Everything else fails closed: anything not positively established, or an
error reading a record, means not met.

Known limit: the record keeps the fingerprint of the attestation (leaf)
certificate only, so an `ATTESTATION_KEY_COMPROMISE` naming an
**intermediate** of the chain is applied at registration but not at the
re-check. A model-wide status (`REVOKED`, the `USER_*` statuses) always is.

### Lockout and recovery (VTC)

At startup the VTC counts its live administrators and those holding a
console passkey that meets `require.admin` (from the stored records: FIDO
metadata is not loaded yet, and an outage must not decide a lockout).

- Every administrator without one is named in **one warning** (the count and
  their DIDs): they cannot sign in with a passkey until they register one
  that qualifies.
- If administrators exist and **none** holds a qualifying passkey, the VTC
  **refuses to start**, naming the setting and the fix. Applying the
  requirement would leave nobody able to sign in with a passkey, and so
  nobody able to register a qualifying one.
- A community not yet installed (no administrator) starts: the install claim
  registers the first administrator's passkey under the same requirement. If
  it is `certified`, the FIDO metadata must have been fetched before the claim
  (it is fetched at startup; retry the claim if it was refused for want of
  it). With metadata disabled (an enclave, no egress), use `configured` with
  your own root.

The requirement is read from the configuration file only (it is not a
`config/patch` key), so it changes only at a restart, and the guard runs on
every one.

**Turning it on without stranding anyone:** leave it at `"any"`, have each
administrator register a qualifying security key (the console's passkey
enrolment asks for `"direct"` attestation by default) and check the
listing's attestation record, then set the requirement and restart. Read
the startup warning for anyone still without one.

**Recovery**, from least to most drastic:

1. **Lower the requirement.** Set `[webauthn.attestation.require] admin =
   "any"` (or remove it) and restart. Every registered passkey signs in again;
   register qualifying keys, then raise it again.
2. **Sign in another way.** Wallet sign-in (a VTA identity) and DI-signed
   `cnm` sign-in are not passkeys and are not affected by the requirement.
3. **Create a new administrator offline** with `vtc create-did-key --admin`
   ([bootstrap runbook](../03-vtc/bootstrap-runbook.md)), then sign in with
   that `did:key` through `cnm`.
4. **Emergency bootstrap** — `vtc admin emergency-bootstrap`, on a stopped
   daemon, authorised by your PNM admin credential at the VTA. Destructive: it
   clears every administrator entry and console passkey
   ([administrator access](../03-vtc/admin-access.md), §3.5).

A model revoked in FIDO metadata after it registered stops signing in at the
next metadata refresh, not at a restart; if that takes out every
administrator's key, use 1 (temporarily) or 2 while you replace the keys.
