# Passkey attestation

When an authenticator registers a passkey it may send an **attestation
statement**: a signature by a key its manufacturer certified, saying what
make and model of authenticator made the credential. The VTA and the VTC
check that statement, verify its certificate chain against trusted roots,
and **record** what was established beside the passkey. Nothing is decided
from it: attestation is recorded, never required.

This page is for operators: what is recorded, how to configure it, and what
it costs. The verification rules are in `vti-webauthn`'s README and its `rp`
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

A statement that is **cryptographically invalid or inconsistent** with the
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
# "none", "indirect" or "direct".
admin = "direct"     # console passkeys, and the first administrator's at install
step_up = "direct"   # step-up (approval) passkeys
member = "none"      # member-portal passkeys

[webauthn.attestation.mds]
enabled = true                              # use the FIDO Metadata Service (default: on;
                                            # off in an enclave VTA build)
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
which builds the creation options itself (`vta/passkey-vms/enroll-challenge`
carries no conveyance), so the wallet's own choice applies; there is no VTA
conveyance setting. The VTA verifies and records whatever statement the
wallet's authenticator sends.

### FIDO metadata

With `mds.enabled` (the default, except in an enclave VTA build: see
below) the service fetches the FIDO Metadata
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

Set `enabled = false` to trust only `trust_roots`. Nothing is fetched then,
and only configured roots verify.

#### Revocation of the signing chain

FIDO MDS3 requires the BLOB's signing chain to be checked for revocation.
Before a BLOB is used — fetched, or loaded from the cache at startup — the
service fetches the CRL of each certificate in its chain (the signing leaf
and each intermediate; the root is a trust anchor and is not checked) from
the certificate's own CRL distribution points. They are plain `http` URLs,
as GlobalSign publishes them (`crl.globalsign.com`, a few KB each); a CRL is
trusted because it verifies under the issuing certificate's key, not because
of its transport. The fetch uses the same hardened client as the BLOB: public
addresses only, redirects re-checked, a 30-second timeout (or `timeout_secs`
if shorter), a 4 MiB cap, and the same backoff on failure. A CRL is used only
if its issuer is the certificate's issuer, its signature verifies (by the
same algorithm allowlist as certificates), its `thisUpdate` has come and its
`nextUpdate` has not passed, and it carries no critical extension other than
an issuing distribution point that covers the certificate (delta, indirect
and reason-partitioned CRLs are not used). CRLs are kept in memory until
their `nextUpdate`.

- **A revoked certificate** in the chain: the BLOB is refused, and the BLOB
  held is dropped too (it may be signed by the same certificate).
  Attestation is recorded `unverified` (`metadataUnavailable`) until a BLOB
  whose chain is not revoked is accepted.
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
enabled = true                              # needed in an enclave build (off by default there)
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

In an enclave VTA build (`vta-enclave`, the `tee` feature), `mds.enabled`
defaults to `false`: an enclave has no general egress, so the default VTA
behaviour would only log fetch failures. Set `enabled = true` with
`blob_file` to use metadata there (the file must be in the image or the
enclave's store path), or `enabled = true` alone if the enclave does have a
route out. An explicit `enabled` always wins, in either direction, and
every other build keeps the default `true`.

#### When the root expires

The embedded root, GlobalSign Root CA - R3, expires on 2029-03-18. A test in
`vti-webauthn` (`tests/mds_root_expiry.rs`) starts failing 365 days before
that, saying what to do: embed the root the FIDO Alliance then names for
MDS3, update its fingerprint and this page, and check a live BLOB verifies.
A binary built with the old root stops accepting BLOBs when it expires, and
attestation is then recorded `unverified` (`metadataUnavailable`).

## Using it later

The record is data a policy can read; nothing reads it today. A later rule
such as "administrators must use a FIDO-certified L2 key" is a check of
`trust == verified` and `certificationStatus` at enrolment.
