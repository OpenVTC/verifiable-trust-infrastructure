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

The VTC's screens show it on each passkey: the console's *My passkeys* page
and a member's *Step-up passkeys* card, and the member portal's *Passkeys*
card. Each names the device (the `description`, or "Unknown device"), gives
the trust in words — *Verified* with its FIDO certification level, *Unverified*
with its reason, *Untrusted* as a warning, *No attestation* neutrally (the usual
case for phone and password-manager passkeys) — and puts the format, AAGUID and
the rest under *Attestation details*. A passkey with no record shows *Not
recorded*. Where the role has a requirement, each row also says whether the
passkey meets it now. The OpenAPI document describes the record as
`PasskeyAttestation`, the listing's `ext` as `PasskeyListingExt` (with its
`PasskeyRequirementStatus`), and a portal passkey as `MemberPortalPasskey`.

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
# What each ceremony asks the authenticator for: "none", "indirect" or
# "direct". The VTC's three ceremonies; the VTA's is `passkey_vm` (below).
# Unset, the default shown; a VTC role with a requirement (below) always
# asks for "direct".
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
# enabled = true                            # fetch the FIDO Metadata Service online
                                            # (default: off — on only with blob_file)
url = "https://mds3.fidoalliance.org/"      # the BLOB's URL (https, public host)
# blob_file = "/var/lib/vta/fido-mds.jwt"   # read the BLOB from a file instead (no fetching)
# crl_files = ["/var/lib/vta/mds-crls.pem"] # with blob_file: the signing chain's CRLs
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
which builds the creation options from the VTA's challenge. The VTA states
its preference there: `vta/passkey-vms/enroll-challenge/0.2` (and the REST
challenge route) carry `attestation`, set by `passkey_vm` — `"direct"` by
default — for the wallet to pass to `navigator.credentials.create`. A wallet
still on `enroll-challenge/0.1` gets no conveyance (that version's response
has no member for it) and chooses its own. Either way the VTA verifies and
records whatever statement the wallet's authenticator sends, and enrols a
passkey whose statement is weaker than asked, or `none`: the setting is a
request, never a requirement.

```toml
[webauthn.attestation]
passkey_vm = "direct"   # VTA only: passkey verification methods; "none" to ask for nothing
```

### FIDO metadata

> **Upgrade note — metadata is off by default.** No VTA or VTC fetches
> anything from the network for attestation unless the operator asks.
> FIDO metadata is used only with `blob_file` (a BLOB you supply, read
> from disk) or `enabled = true` (fetched online, with its CRLs). A host
> that relied on the earlier default of fetching online must now set
> `enabled = true`, or attestation of new passkeys is recorded
> `unverified` (`trustNotConfigured`) and the BLOB cached in the store is
> not used. Passkeys already registered keep their records. A
> `[webauthn.require]` / `[webauthn.attestation.require]` level that
> nothing could meet without metadata — `certified`, or `attested` with no
> `trust_roots` — is named in a startup log line saying which setting to
> add.
>
> **Upgrade note — CRL egress.** With `enabled = true`, fetching the BLOB also
> means fetching the CRLs of its signing chain, over **plain `http`** (port
> 80) from **`crl.globalsign.com`**, as GlobalSign publishes them. A host
> whose egress allows only HTTPS to `mds3.fidoalliance.org` must also allow
> that, or FIDO metadata goes dark: no new BLOB is accepted, and once the
> BLOB held passes its `nextUpdate` (at most about a month), attestation is
> recorded `unverified` (`metadataUnavailable`). Registrations still work.
> The log says so at `warn` (`revocation status … could not be
> determined`), and the metadata status shows the error. A host that
> cannot allow it can use `blob_file` with `crl_files` instead (below).
>
> **Upgrade note — attested config digest (enclave VTA).** `mds.enabled`
> is now omitted from the effective configuration when it is not set, so a
> configuration with a `[webauthn]` section and no explicit `enabled`
> serialises differently and its attested config digest changes once, on
> upgrade.

With `enabled = true` (and no `blob_file`) the service fetches the FIDO Metadata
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

At startup the service logs one `info` line saying whether metadata is on and
where the BLOB comes from (the URL, or `file <path>`), and, each time a BLOB
with a new serial is loaded, one line with its serial and `nextUpdate`.

Metadata is **off by default**: with neither `enabled = true` nor
`blob_file`, nothing is fetched or read, and only `trust_roots` verify. An
explicit `enabled = false` keeps it off even with a `blob_file`.

#### Revocation of the signing chain

FIDO MDS3 requires the BLOB's signing chain to be checked for revocation.
Before a BLOB is used — fetched, read from `blob_file`, or loaded from the
cache at startup — and only **after** it has fully verified (signature,
signer name, `nextUpdate`, serial floor), the service fetches the CRL of each certificate in its chain (the signing leaf
and each intermediate; the root is a trust anchor and is not checked) from
the certificate's own CRL distribution points. They are plain `http` URLs,
as GlobalSign publishes them (`crl.globalsign.com`, a few KB each); a CRL is
trusted because it verifies under the issuing certificate's key, not because
of its transport. The fetch uses the same hardened client as the BLOB: public
addresses only, redirects re-checked, a 30-second timeout (or `timeout_secs`
if shorter), a 4 MiB cap, and the same backoff on failure. A CRL is used only
if its issuer is the certificate's issuer, its signature verifies (by the
same algorithm allowlist as certificates), its `thisUpdate` has come, is
before its `nextUpdate`, and that has not passed, and it carries no critical
extension other than an issuing distribution point that covers the
certificate (delta, indirect and reason-partitioned CRLs are not used). Of
several usable CRLs for a certificate, the one with the latest `thisUpdate`
decides. CRLs are kept in memory until their `nextUpdate`, a newer one
replacing an older one.

- **A revoked certificate** in the chain: the BLOB is refused. The BLOB held
  is dropped only if its **own** signing chain, checked again, is revoked
  (it usually is: the same signer). A revoked certificate on a new BLOB does
  not drop a BLOB held under another signer, and bytes that do not verify
  are never judged at all — a chain reaching GlobalSign's root says nothing
  by itself, as anyone can obtain a certificate under it. Once the held BLOB
  is dropped, attestation is recorded `unverified` (`metadataUnavailable`)
  until a BLOB whose chain is not revoked is accepted. The serial floor
  stays: an older BLOB than the one dropped is still refused while the
  dropped one would have been current.
- **Status undetermined** (a CRL unreachable, invalid, expired, or missing):
  the BLOB is refused, as an unreachable metadata service is; the BLOB held
  stays until its `nextUpdate`. Registrations and startup never wait on it.

The CRLs are not cached in the store. A restart without network therefore
holds the cached BLOB back until its CRLs can be fetched, and attestation is
recorded `unverified` meanwhile.

Attestation chains (the authenticator's own certificates) are not checked
against CRLs: revocation of an authenticator model reaches the service
through the metadata's status reports.

#### Hosts without egress: `blob_file`

A host that cannot reach the metadata service — an air-gapped community, or
a VTA in an enclave — can be given the BLOB as a file. Download it elsewhere
(`curl -L -o fido-mds.jwt https://mds3.fidoalliance.org/`), copy it to the
host, and set:

```toml
[webauthn.attestation.mds]
blob_file = "/var/lib/vta/fido-mds.jwt"
crl_files = ["/var/lib/vta/mds-crls.pem"]   # see below
refresh_hours = 24
```

- The file is verified **exactly as a fetched BLOB**: signature, root,
  `signer_name`, `nextUpdate` (at most 90 days ahead) and the serial floor,
  and it is read only up to `max_bytes`.
- It is **re-read every `refresh_hours`**, so replacing the file is how the
  BLOB is updated. The BLOB is published about monthly and is refused once
  past its `nextUpdate`: refresh the file before then.
- `blob_file` and fetching are **exclusive**: with `blob_file` set, `url` must
  be left at its default and nothing is fetched — neither the BLOB nor CRLs —
  and the store's BLOB cache is neither read nor written. `crl_files` without
  `blob_file` is a configuration error.
- A file that is **missing, unreadable, too large or does not verify** does
  not fail startup or any registration: it is logged at `warn`, recorded in
  the metadata status, and attestation is recorded `unverified`
  (`metadataUnavailable`), as with an unreachable metadata service.

**`crl_files`** lists the signing chain's CRLs, DER or PEM (`X509 CRL`
blocks, several per file allowed), downloaded from the URLs the chain's
certificates name (today `http://crl.globalsign.com/gsgccr46evtlsca2025.crl`,
`…/rootr46.crl` and `…/root-r3.crl`; the warning logged when `crl_files`
is not set lists them). They are re-read with the BLOB and verified as
fetched CRLs are, so they need refreshing too: the leaf's CRL is reissued
weekly. Every certificate in the chain must be covered by a current CRL, or
the BLOB is not used.

**Without `crl_files`**, revocation is not checked in file mode: a warning is
logged once and the BLOB is used. This is a trade-off. The operator who copies
the BLOB vouches for where it came from, and the BLOB is still signed and
named; what is lost is the protection against a BLOB signed with a stolen
key whose certificate has been revoked since. Supply the CRLs where that
matters.

#### Enclave builds

An enclave VTA (`vta-enclave`) has no general egress, and with metadata off
by default it fetches nothing. Give it the BLOB with `blob_file` (in the
image or the enclave's store path), or set `enabled = true` if the enclave
does have a route out (including plain `http` to `crl.globalsign.com`).
Every build has the same default; there is no enclave-specific one.

#### When the root expires

The embedded root, GlobalSign Root CA - R3, expires on 2029-03-18. A test in
`vti-webauthn` (`tests/mds_root_expiry.rs`) starts failing 365 days before
that, saying what to do: embed the root the FIDO Alliance then names for
MDS3, update its fingerprint and this page, and check a live BLOB verifies.
A binary built with the old root stops accepting BLOBs when it expires, and
attestation is then recorded `unverified` (`metadataUnavailable`).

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

**A configured root counts only while it is configured.** A record verified
through one of your `trust_roots` keeps that root's SHA-256 fingerprint, and
meets `attested` or `configured` only while a root with that fingerprint is
still configured. Removing a root from `trust_roots` (and restarting)
withdraws every key it vouched for: they stop signing in for any role that
requires more than `any`. A configured-root record made before the
fingerprint was kept does not name its root, and does not qualify either;
re-register the key (or lower the requirement) after upgrading.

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
| `step_up` | step-up (approval) passkeys | redeeming a step-up passkey invite; every assertion with one (an operation-bound step-up, a decision's `webauthn` evidence). **For a holder who is an administrator, `admin` applies as well** (the stricter of the two: both must be met), so `admin` cannot be bypassed through a step-up passkey. Promoting a member to administrator tightens their step-up passkeys from that moment. |
| `member` | member-portal passkeys | registering one; portal sign-in (checked after membership, so a non-member is told only that they are not a member, never the configured level) |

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
  `compromised`, `wrongTrustSource`, `notCertified`, `rootNotConfigured`) is
  logged at `warn` with
  the DID and credential id; `compromised` is logged with
  `security_alert = true`. At registration nothing is bound; at sign-in or
  step-up nothing is minted or elevated.
- **What does not check it:** revoking a passkey, and the gesture an
  existing passkey gives to add another (console enrolment's `uvCredential`,
  a further step-up passkey's gesture). Both stay possible with a passkey that
  no longer qualifies, so a holder can always move to a qualifying key and
  retire the old one. (Revocation has its own guard: see "Lockout and
  recovery".)
- **Sessions run to their expiry.** The requirement is checked when a
  passkey signs in or answers a step-up. A session it minted records no
  credential, so a refresh does not re-check it: a session minted before the
  requirement was raised, or before the passkey's model was revoked, lasts
  until its refresh token expires (`[auth] refresh_token_expiry`). Sign the
  holder out (or revoke their sessions) to end it sooner.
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
`auth/step-up/approve-response`. At the gate the approver's passkey must meet
**both** the approver's role requirement and the subject's (the stricter):
in a delegated step-up a lower-role approver cannot answer an
administrator's step-up with a passkey the administrator could not use. The method's
record from its enrolment here is checked; a method with no record — enrolled
before records were kept, restored from a backup (records are not backed
up), or not enrolled at this VTA — does not qualify. It is a separate table
from `[webauthn.attestation]`, which is the trust configuration the VTA shares
with the VTC.

Not enforced at enrolment. The VTA asks for the conveyance set in
`[webauthn.attestation] passkey_vm` (`"direct"` unless changed) through
`vta/passkey-vms/enroll-challenge/0.2`, but the wallet builds the creation
options and an authenticator may send less (an `0.1` wallet is told nothing);
a method that does not qualify enrols, is listed with its record, and cannot
sign in for a role that requires more. A VTA has
no passkey lockout: every ACL subject can still authenticate with its DID
key, and step-up never strands one either. Once a subject has a passkey
method, step-up normally offers only the `webauthn` gate (passkey-only
step-up); a subject none of whose passkey methods meets its requirement is
offered the gates of a subject with none — `didSigned` beside `webauthn` —
and a warning is logged saying so.

**Backup and restore.** Attestation records are not part of a VTA backup.
After a restore every passkey method has no record, so none meets a
requirement above `any`: passkey login is refused for those roles, and
step-up falls back to `didSigned` as above. Re-enrol the passkeys (or lower
the requirement) after restoring.

### Re-checked at every sign-in

A record says what was true at registration. Each sign-in and step-up also
asks the FIDO metadata **held now** about the record's authenticator — by its
AAGUID, or for a `fido-u2f` key (which has none) by the attestation
certificate's key identifier (hex SHA-1 of its public key, as metadata's
`attestationCertificateKeyIdentifiers` lists it), which the record keeps:

- a compromise status published since (`REVOKED`,
  `ATTESTATION_KEY_COMPROMISE` of that attestation certificate,
  `USER_VERIFICATION_BYPASS`, `USER_KEY_REMOTE_COMPROMISE`,
  `USER_KEY_PHYSICAL_COMPROMISE`) fails every level above `any`, whichever
  root the chain reached — the model stops signing in the day the metadata
  that reports it is fetched;
- for `certified`, the current certification status replaces the recorded
  one, so a withdrawn certification stops qualifying.

**A metadata outage never locks anyone out.** When the metadata cannot answer
— disabled, not yet fetched, past its `nextUpdate`, no entry, or a record
that kept neither an AAGUID nor a key identifier (`fido-u2f` keys recorded
before key identifiers were kept) — the stored record decides: a passkey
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

The VTC never refuses to start because of the requirement: administrators
can always sign in with a wallet or DI-signed `cnm`, which are not passkeys,
so a community whose administrators sign in that way (or have yet to
register a qualifying key) is not locked out. Instead:

- **At startup** it counts its live administrators and those holding a
  console passkey that meets `require.admin` (from the stored records: FIDO
  metadata is not loaded yet, and an outage must not decide this). Every
  administrator without one is named at **error** level (the count and their
  DIDs); when **none** qualifies, a separate error line says so and names
  the fix.
- **At runtime** it refuses to **revoke** a console passkey when that is the
  last passkey meeting `require.admin` held by any administrator, while
  `require.admin` is above `any` (`auth/passkey/revoke/start` and `finish`,
  `lastCredential`, with a message saying why). Register another qualifying
  key first, or lower the requirement.
- A community not yet installed (no administrator) starts: the install claim
  registers the first administrator's passkey under the same requirement. If
  it is `certified`, the FIDO metadata must have been fetched before the claim
  (it is fetched at startup; retry the claim if it was refused for want of
  it). Metadata is off by default: set `blob_file` or
  `enabled = true` first, or use `configured` with your own root.

The requirement is read from the configuration file only (it is not a
`config/patch` key), so it changes only at a restart, and the report runs on
every one.

**Turning it on without stranding anyone:** leave it at `"any"`, have each
administrator register a qualifying security key (the console's passkey
enrolment asks for `"direct"` attestation by default) and check the
listing's attestation record, then set the requirement and restart. Read
the startup error lines for anyone still without one.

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
