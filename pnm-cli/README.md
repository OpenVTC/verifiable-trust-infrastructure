# Personal Network Manager (PNM) CLI

The PNM CLI is a single-VTA client for managing a personal
[Verifiable Trust Agent (VTA)](../README.md). Unlike the
[CNM CLI](../cnm-cli/README.md) which supports multiple communities and a
personal VTA, PNM focuses on managing one VTA instance with a simpler
non-interactive setup flow.

## Table of Contents

- [Feature Flags](#feature-flags)
- [Installation](#installation)
- [Quick Start](#quick-start)
- [Authentication](#authentication)
- [CLI Reference](#cli-reference)
- [Additional Resources](#additional-resources)

## Feature Flags

| Feature          | Description                                                                                                                                                                                                          | Default |
| ---------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------- |
| `keyring`        | Store sessions in the OS keyring (macOS Keychain, Linux secret-service, Windows Credential Manager).                                                                                                                  | Yes     |
| `tsp`            | Round-trip TSP probe in `pnm health` -- opens a TSP websocket to the mediator and sends a Trust Task to the VTA. Without it `pnm health` still reports an advertised `TSPTransport` service but never exercises it.    | Yes     |
| `config-session` | Store sessions in `~/.config/pnm/sessions.json`. Useful for containers and CI where no keyring is available. **Warning:** sessions are stored on disk unprotected -- do not use in production.                        | No      |
| `azure-secrets`  | Store sessions in Azure Key Vault, vault URL read from `AZURE_KEYVAULT_URL`. Only takes effect when `keyring` is disabled.                                                                                            | No      |
| `vendored-dbus`  | Compile libdbus from source and link it in, for fully static Linux builds (`*-unknown-linux-musl`). Without it the Linux keyring links the system libdbus. No effect off Linux. | No      |

The session backend is chosen at compile time in the order **`keyring` ->
`azure-secrets` -> `config-session` -> plaintext fallback**; the first enabled
feature wins. Nothing enforces that one of them is enabled -- a build with none
still stores sessions in plaintext at `~/.config/pnm/sessions.json`, and prints
`WARNING: No secure session store — using plaintext file storage` on every
access. Pick one deliberately.

### Build examples

`--no-default-features` drops `tsp` along with `keyring`, so re-add it unless
you mean to give up the `pnm health` TSP probe.

```sh
# Default build (keyring + tsp)
cargo build --package pnm-cli --release

# Keyring-free build for containers / CI, keeping the TSP probe
cargo build --package pnm-cli --release \
  --no-default-features --features config-session,tsp

# Azure Key Vault sessions (requires keyring off; set AZURE_KEYVAULT_URL)
cargo build --package pnm-cli --release \
  --no-default-features --features azure-secrets,tsp

# Fully static Linux binary, no libdbus needed at runtime (needs musl-tools;
# on aarch64 also CFLAGS_aarch64_unknown_linux_musl=-mno-outline-atomics)
cargo build --package pnm-cli --release \
  --features vendored-dbus --target x86_64-unknown-linux-musl
```

## Installation

### From source

Requires **Rust 1.95.0+**.

```sh
cargo build --package pnm-cli --release
```

The binary is at `target/release/pnm`.

### During development

All examples below use `pnm` directly. When developing from the workspace,
substitute `cargo run --package pnm-cli --` for `pnm`.

## Quick Start

### 1. Set up the VTA connection

`pnm setup` mints an ephemeral `did:key` locally and parks it as a
"pending VTA binding" entry in your OS keyring. You then provide the VTA's
URL, the operator running the VTA grants your DID admin in their ACL, and
`pnm` finalises the binding.

```sh
# Phase 1: mint local did:key, name the VTA you'll connect to
pnm setup --name "my-vta"

# Phase 2 (after the VTA operator adds your did:key to their ACL):
#   bind the VTA's DID to the local entry, then connect
pnm setup continue my-vta --vta-did did:webvh:abc:vta.example.com:primary
```

Cold-start operators (running `vta` themselves) pair this with
`vta import-did --did <pnm-did> --role admin` on the VTA host before
phase 2. See `docs/02-vta/cold-start.md` for the full script.

For a TEE-attested first-boot against a fresh Nitro Enclave VTA, first mint
the claim DID **before** the VTA is created, and supply the printed DID at VTA
creation — the enclave accepts a first-boot claim only from its holder:

```sh
pnm bootstrap claim-did create
```

The private key stays in the OS keyring (never on disk; a build or
`VTI_SECURE_STORE=file` that would store it elsewhere is refused). Once the VTA
is up, claim it with that DID:

```sh
pnm bootstrap connect \
  --vta-did "$VTA_DID" \
  --claim-did "$CLAIM_DID" \
  --expect-pcr0 "$EXPECTED_PCR0" \
  --expect-key-arn "$TENANT_KMS_KEY_ARN"
```

`--expect-key-arn` (or `PNM_EXPECT_KEY_ARN`) is **required for a fleet image**
(built with `BAKE_CONFIG=false`). There, one PCR0 serves every tenant and the
parent host supplies `tee.kms.key_arn` at boot. The enclave seals its first-boot
seed under that key, so a hostile parent can name a key it controls. With the
flag, `connect` first fetches a fresh `vta/attestation/config-report` and
verifies it against the AWS Nitro root, your nonce, the pinned PCR0 and the
key ARN. It refuses on any mismatch, before the claim is sent, so the one-shot
first boot is not spent and the claim DID is not enrolled. On a baked image the
key ARN is part of the configuration PCR0 measures, so the flag is redundant
there but harmless. Without the flag, `connect` prints a warning, because it
cannot tell a fleet image from a baked one. The flag needs `--expect-pcr0`.

The claim key is removed once a genuine enclave has minted for it. Use
`claim-did discard --claim-did <did>` if its VTA is never created. The VTA is
registered under the tail of its DID; pass `--slug <name>` to choose another.
Older command lines still work: `claim-did create --slug <slug>` stores the key
under the slug, and `connect` without `--claim-did` uses the key stored under
`--slug` (default: the VTA DID's tail), as earlier pnm versions did.

This drives `POST /bootstrap/request`, opens the sealed admin bundle, and
imports the resulting credential into the keyring. Set `VTA_DID` to the
deployed VTA's DID and `EXPECTED_PCR0` to the 96-character hex image
measurement from your trusted EIF build. Wait until the VTA's DID log is
published and resolvable. The DID is resolved locally (including SCID and
log verification for `did:webvh`); bootstrap uses the advertised REST
endpoint, including its port and path, and rejects a credential for a
different VTA DID.

Resolution here is **local only**: unlike every other PNM command, bootstrap
ignores `PNM_RESOLVER_URL` / `[resolver_url]`. The resolved document chooses
the endpoint that mints a super-admin credential, against a carve-out that
can only be spent once, so that choice is not delegated to a remote resolver.
A reachable resolver sidecar therefore does not make `--vta-did` work in a
restricted-egress deployment — use `--vta-url` there.

If the DID is not yet resolvable, explicitly replace `--vta-did "$VTA_DID"`
with `--vta-url https://enclave.example.com`. Exactly one target is required;
the URL fallback does not pin the VTA identity. Resolution failure never
silently falls back to a URL guessed from the DID. If the DID *does* resolve
but advertises an endpoint the client refuses to call (a private or
link-local address, cloud metadata, a non-HTTP scheme), that is an endpoint
guard rejection, not a resolution failure — the remedy is
`--allow-private-endpoints` / `VTA_ALLOW_PRIVATE_ENDPOINTS` where the address
is legitimately private, not `--vta-url`, which skips the guard entirely.

Both `--expect-pcr0` and `--expect-pcr8` are checked for well-formedness
before anything is sent, because the VTA closes its first-boot carve-out
before it hands back the bundle: a typo caught after the request would leave
that VTA with no remaining bootstrap.

PCR0 anchors online connect without a digest flag or TOFU warning, since
the digest is generated during that call. `--expect-digest` remains an
optional additional check; `--no-verify-digest` remains an explicit opt-out
that warns, and cannot be combined with `--expect-digest`. A DID alone or
`--expect-pcr8` alone does not replace the required anchor. Offline
`bootstrap open` still requires `--expect-digest` or `--no-verify-digest`.

### 2. Verify connectivity

```sh
pnm health
```

### 3. Start using the CLI

```sh
# List application contexts
pnm contexts list

# Create a signing key
pnm keys create --key-type ed25519 --context-id myapp --label "Signing Key"

# List keys
pnm keys list
```

## Authentication

PNM uses **DID-based challenge-response authentication** with short-lived JWT
tokens:

1. **Import a credential** -- a base64-encoded bundle containing your client
   DID, private key, and the VTA DID.
2. **Challenge-response** -- the CLI requests a nonce from the VTA, signs a
   DIDComm v2 message, and receives a JWT.
3. **Token caching** -- tokens are cached in the OS keyring and refreshed
   automatically when they expire.

```sh
# pnm authenticates as the identity `pnm setup` (or `pnm bootstrap connect`)
# put in the keyring; it has no credential-import command.

# Check auth status
pnm auth status

# Clear credentials
pnm auth logout
```

After initial login, all subsequent commands authenticate transparently.

### Credential storage

With the default `keyring` feature, sessions are stored in the platform's
credential manager:

| Platform | Backend                             |
| -------- | ----------------------------------- |
| macOS    | Keychain                            |
| Linux    | secret-service (e.g. GNOME Keyring) |
| Windows  | Credential Manager                  |

Built without `keyring`, sessions go to Azure Key Vault instead
(`--features azure-secrets`, vault URL from `AZURE_KEYVAULT_URL`), or to
plaintext `~/.config/pnm/sessions.json` (`--features config-session`). See
[Feature Flags](#feature-flags) for details.

## Configuration

### Config file

`~/.config/pnm/config.toml`

```toml
url = "http://localhost:8100"
```

### Environment variables

| Variable   | Description                          |
| ---------- | ------------------------------------ |
| `VTA_URL`  | Override the VTA base URL            |
| `RUST_LOG` | Set log level (e.g. `debug`, `info`) |

## CLI Reference

### Global flags

| Flag            | Description                              |
| --------------- | ---------------------------------------- |
| `--url <URL>`   | Override VTA base URL (or set `VTA_URL`) |
| `-v, --verbose` | Enable debug logging                     |

### Setup

| Command                                                  | Description                                                                                              |
| -------------------------------------------------------- | -------------------------------------------------------------------------------------------------------- |
| `setup --name <slug> [--overwrite]`                      | Phase 1: mint an ephemeral `did:key`, park it in the keyring as a pending VTA binding under `<slug>`. |
| `setup continue <slug> --vta-did <did>`                  | Phase 2: bind the VTA's DID to the entry from phase 1 and mark it ready to authenticate.                  |
| `bootstrap claim-did create`                             | Mint the ephemeral DID (key kept in the OS keyring) that authorizes a TEE VTA's first-boot claim; supply it at VTA creation. `discard --claim-did <did>` removes it. |
| `bootstrap connect --vta-did <did> --claim-did <did> --expect-pcr0 <hex> [--expect-key-arn <arn>]` | DID-first TEE-attested first-boot, signed with the claim DID; explicit `--vta-url` fallback. Drives `POST /bootstrap/request`. `--expect-key-arn` (required for fleet images) verifies the attested KMS key first. |
| `auth login --credential-bundle <file>`                  | Apply a sealed admin credential bundle delivered out-of-band (e.g. a backup-restore handoff or a sealed transfer from another operator). |

### Authentication

| Command                                 | Description                              |
| --------------------------------------- | ---------------------------------------- |
| `auth login --credential-bundle <file>` | Apply a sealed admin credential bundle   |
| `auth logout`                           | Clear stored credentials and tokens      |
| `auth status`                           | Show current authentication status       |

### Health

| Command  | Description                                            |
| -------- | ------------------------------------------------------ |
| `health` | Check VTA service health and version                   |

### Configuration

| Command                   | Description                                       |
| ------------------------- | ------------------------------------------------- |
| `config get`              | Show current VTA configuration                    |
| `config update [options]` | Update VTA metadata (DID, name, description, URL) |

### Keys

| Command                                                                    | Description     |
| -------------------------------------------------------------------------- | --------------- |
| `keys list [--status active\|revoked] [--limit N] [--offset N]`            | List keys       |
| `keys create --key-type ed25519\|x25519\|p256 [--context-id ID] [--label LABEL]` | Create a key (BIP-32 derived) |
| `keys import --key-type TYPE --private-key KEY [--label L] [--context-id ID]` | Import an external private key |
| `keys get <key_id>`                                                        | Get a key by ID |
| `keys revoke <key_id>`                                                     | Revoke a key               |
| `keys rename <key_id> <new_key_id>`                                        | Rename a key               |
| `keys secrets [key_ids...] [--context ID]`                                 | Export secret key material |
| `keys seeds`                                                               | List seed generations      |
| `keys rotate-seed [--mnemonic-file FILE] [--yes]`                           | Rotate to a new seed       |

The `keys import` command accepts `--private-key <multibase>` or `--private-key-file <path>` and supports key types `ed25519`, `x25519`, and `p256`. The private key is wrapped with ECDH-ES+AES-256-GCM before transmission over REST.

### Contexts

| Command                                                             | Description                             |
| ------------------------------------------------------------------- | --------------------------------------- |
| `contexts list`                                                     | List application contexts               |
| `contexts get <id>`                                                 | Get a context by ID                     |
| `contexts create --id ID --name NAME [--description DESC] [--admin-did DID [--admin-expires DUR] [--admin-claim-by DUR]]` | Create a context (and, optionally, its first admin) |
| `contexts update <id> [--name ...] [--did ...] [--description ...]` | Update a context                        |
| `contexts delete <id>`                                              | Delete a context                        |
| `contexts bootstrap --id ID --name NAME [--admin-label LABEL]`      | Create context + first admin credential |

### ACL

| Command                                                                   | Description             |
| ------------------------------------------------------------------------- | ----------------------- |
| `acl list [--context ID]`                                                 | List ACL entries        |
| `acl get <did>`                                                           | Get an ACL entry by DID |
| `acl create --did DID --role ROLE [--label LABEL] [--contexts ctx1,ctx2] [--expires N[s\|m\|h\|d\|w]] [--claim-by N[s\|m\|h\|d\|w]]` | Create an ACL entry     |
| `acl update <did> [--role ROLE] [--label LABEL] [--contexts ctx1,ctx2]`   | Update an ACL entry     |
| `acl delete <did>`                                                        | Delete an ACL entry     |

Roles: `admin`, `initiator`, `application`. An admin with no contexts listed
has unrestricted access across all contexts.

`--claim-by` (and `contexts create --admin-claim-by`) grants a **bootstrap
entry** (VTI-CLT-014): until its subject rotates it with `acl/swap-key` onto a
key its client minted, it may not write entries for anyone else
(VTI-ACL-053) and it lapses at the deadline. The rotation clears the deadline
and keeps everything else, expiry included — so for a standing admin set up
by a short-lived setup key, use `--claim-by 1h` with **no** `--expires`. The
old `--handoff` / `--admin-handoff` are deprecated aliases for it.

### Auth Credentials

| Command                                                                     | Description                                  |
| --------------------------------------------------------------------------- | -------------------------------------------- |
| `auth-credential create --role ROLE [--label LABEL] [--contexts ctx1,ctx2]` | Generate a did:key credential with ACL entry |

### Backup & Restore

| Command                                                     | Description                                    |
| ----------------------------------------------------------- | ---------------------------------------------- |
| `backup export [--include-audit] [--output FILE] [--force] [--password-file FILE]` | Export encrypted backup of all VTA state (password: `--password-file`, `-` for stdin, or `PNM_BACKUP_PASSWORD`) |
| `backup import <file> [--preview] [--password-file FILE] [--yes]` | Import backup (preview or apply + restart VTA) |

Backups are encrypted with Argon2id + AES-256-GCM using a user-provided password (minimum 15 characters). The `.vtabak` file contains the seed, keys, ACL, contexts, WebVH records, and config. It is created readable by its owner only (`0600` on Unix, an owner-only ACL on Windows), and an existing file is not overwritten unless you pass `--force`.

### VTA Management

| Command       | Description                                           |
| ------------- | ----------------------------------------------------- |
| `vta list`    | List configured VTAs                                  |
| `vta use`     | Set the default VTA                                   |
| `vta delete`  | Delete a local VTA connection and its stored credential (the VTA's ACL entry stays — `acl delete` revokes it) |
| `vta info`    | Show current VTA details                              |
| `vta qr`      | Show the VTA's DID as a QR code for a phone (Keyring) to scan. Offline; `--did <DID>` draws another DID, `--out <file.svg>` also writes an SVG |
| `vta restart` | Trigger a soft restart (reloads config, reconnects)   |
| `vta tasks [--check <type>]…` | List the Trust Tasks the VTA serves, grouped by family, with the versions of each; or check for specific ones (exit 3 if any is not served) |

The QR code holds the bare DID and nothing else, so it is safe to show on a
shared screen. It is always drawn dark on white, whatever the terminal's
theme, because many phone cameras refuse an inverted code.

#### What the VTA serves

`pnm vta tasks` asks the VTA itself (`trust-task-discovery`), which answers
from its own dispatch table, so the list is what is actually routed. It needs
the authenticated connection every other command uses: the VTA answers
discovery for any caller its ACL knows. (A VTA running its HCP provider tells a
DID it does not know only the tasks that DID may invoke.)

```sh
pnm vta tasks                                     # everything, by family
pnm vta tasks --check rooms/owner/retire/0.1      # served or missing
pnm vta tasks --check vta/dids/attest             # which versions are served
pnm vta tasks --check https://trusttasks.org/spec/acl/list/0.4 --json
```

```text
✓ rooms/owner/retire/0.1  served
✓ vta/dids/attest  served at 0.1
✗ trust-task-discovery/0.1  not served (this VTA serves 0.3, 0.4)
```

A check is the short form (`rooms/owner/retire/0.1`) or the full Type URI. With
a version it is served or missing; a bare slug lists the versions served and is
missing only when none is. Any missing check exits `3`, so the command can gate
a script before it relies on a task. A check that is not a Trust Task type (another URI scheme or
host, a host without its scheme, a bare version) exits `4` before the VTA is
reached. `--json` (or a non-terminal stdout) prints
`{"node": "VTA", "frameworkVersion", "tasks": [{slug, family, versions}], "other": []}`
for the list — `other` holds any served URI that is not a versioned Trust Task
type, and is always present — and
`{"node": "VTA", "frameworkVersion", "checks": [{query, typeUri, version, served, servedVersions}]}`
for checks. `frameworkVersion` is always present: the discovery framework
version the VTA states, or `null` when it states none (the field is optional in
discovery, so an older or foreign node may omit it).

Discovery says whether the VTA knows a task at a version, not that a payload
will decode: two ends serving the same version can still disagree about a
field. When the VTA refuses a task as unsupported, `pnm` points at this
command.

### HCP Management Client

For a VTA built with the `hcp` feature: the admin DID that the person's
`hcp/grants/request`s are put to ([hcp.md §4.4](../docs/05-design-notes/hcp.md#44-the-management-client)).

| Command | Description |
| ------- | ----------- |
| `hcp management-client get` | Show the Management Client keys (up to 8, one primary), the keys that left and any compromise mark, where the choice comes from (`config`, `store`, `soleAdmin`, `none`), when the primary was last seen on each transport, and whether a grant request could reach it now. Any admin |
| `hcp management-client set <did> [--replace]` | Name the Management Client as the one key `<did>`: an admin unrestricted in scope. Replacing a list in effect needs `--replace`, sent by a listed key. Needs an admin unrestricted in scope |
| `hcp management-client add <did>` | Add a key (another device) to the list, not as primary. Sent by a listed key |
| `hcp management-client remove <did> [--compromised [--since <rfc3339>]]` | Remove a key. A key removing itself leaves at once; removing another key is pending for the VTA's removal delay (24 hours by default, `[hcp] management_client_removal_delay_secs`), and the command prints when it takes effect. The list is never left empty, counting pending removals. `--compromised` also marks its writes from `--since` (default: since it was added) as no longer the person's until confirmed, and works on a key already removed; the mark waits with the removal. Sent by a listed key |
| `hcp management-client cancel-removal <did>` | Cancel a pending removal (and its mark). Sent by any listed key, the target included |
| `hcp management-client primary <did>` | Make a listed key the primary, the one grant requests are put to. Sent by a listed key |

With several admins unrestricted in scope and none named, a 0.3 grant request
is refused (`managementClientNotConfigured`) until one is set, and no admin can
revoke or govern grants, so run `hcp management-client set <did>` when adding a
second one. `acl create` and `acl change-role` warn about this; the check needs
TSP or DIDComm, so a session on REST gets no warning (run
`hcp management-client get`). If the VTA's configuration names one
(`[hcp] management_client`), `set` changes nothing and says to remove that
key.

Every `hcp` command takes `--json` (automatic when stdout is not a terminal):
it prints the task's answer as the VTA gave it, e.g.
`pnm hcp management-client get --json | jq .readiness`.

### HCP governance

The person's governance of their HCP context, sent as the Management Client
(a key on the list, no access token). Every command takes `--json`, which
prints the VTA's response as sent.

| Command | Description |
| ------- | ----------- |
| `hcp grants list [--status active\|revoked\|expired] [--limit N] [--cursor C]` | List the person's grants (`hcp/grants/list`) |
| `hcp grants revoke <grant-id>` | Revoke a grant and notify its client (`hcp/grants/revoke`); a repeat succeeds |
| `hcp audit [--category C] [--client ID] [--event-type T] [--from T] [--to T] [--limit N] [--cursor C]` | Read the HCP audit log (`hcp/audit/read`) |
| `hcp disclosures [--category C] [--client ID] [--from T] [--to T] [--limit N] [--cursor C]` | What each client was disclosed, and notice delivery (`hcp/disclosures/summary/0.2`) |
| `hcp directives list` / `hcp directives remove <id>` | The directives given to clients (`hcp/directives/{list,remove}`) |
| `hcp rules set [--operator O]... [--category C]... [--requires URI]...` | Set a standing rule (`hcp/rules/set`); no `--operator` needs `--requires` |
| `hcp rules list` / `hcp rules remove <id>` | List or remove standing rules |
| `hcp entries hard-delete <id>` | Erase an entry and every version (`hcp/entries/hard-delete`); not reversible |
| `hcp entries confirm <id> --version N [--reject]` | Confirm or reject the current version (`hcp/entries/confirm`) |
| `hcp entries set-categories <id> --version N --category C...` | Replace the categories whole (`hcp/entries/set-categories`) |
| `hcp entries restrict-purposes <id> --version N [--purpose URI]...` | Set the permitted purposes; none lifts the limit (`hcp/entries/restrict-purposes`) |
| `hcp export --out FILE [--include-versions] [--include-audit] [--exclude-deleted] [--chunked]` | Export the whole context to FILE, owner-only (`hcp/export`). Falls back to the chunked transfer (`hcp/export/initiate`, `hcp/transfer/*`) when the VTA answers `tooLarge` |
| `hcp import --file FILE [--dry-run] [--chunked]` | Import an export document (`hcp/import/0.2`); above 512 KiB it goes in chunks (`hcp/import/{initiate,finalize}`) |
| `hcp context-sources get` | The context that is the person's HCP context, its prefix map and the VTA's own exclusions |
| `hcp context-sources set --context ID --default-category C [--map PREFIX=CATEGORY]... [--exclude PREFIX]...` / `--clear` | Replace the setting whole (`hcp/context-sources/set`); nothing is deleted when a context leaves it |

### Messaging

| Command | Description |
| ------- | ----------- |
| `messaging console [--context ID] [--did DID] [--mediator DID]` | Open the mediator console as a DID of a context |
| `messaging console --as-session` | Open it as this pnm session's own `did:key` |
| `messaging grant DID --role admin\|standard [--context ID] [--did DID] [--mediator DID]` | Give another DID an account role at a mediator |

`pnm messaging grant` is how a browser wallet's console comes to see a whole
relay: its Mediator Lens prints the exact command, naming the wallet's holder
`did:key` for that agent. Run it as the mediator's administrator (its
`admin_did`); it acts as a DID exactly as `console` does, and prints the role
the mediator *recorded*, failing if that is not the one asked for. `rootAdmin`
is not offered — it reads other accounts' message bodies and changes a running
mediator, which is not a standing to give a key held in a browser.

`pnm messaging console` opens a full-screen console for an Affinidi messaging
mediator, acting as a DID this VTA manages — no profile file or secrets to keep:

- an **administrator** DID sees the whole mediator: statistics, every account's
  queues with green-to-red quota bars, any account's messages (inspect, delete,
  preview-then-confirm purges), the audit log, and a live traffic monitor;
- **any other** DID manages its own queues and messages and watches its own
  traffic.

**Which DID.** Any DID whose keys are in a context you can see is offered,
with each context's own DID listed first. When there's more than one, pnm
asks you to pick. `--context` narrows the list to one context and `--did`
picks the DID directly; with a context that holds several DIDs and no `--did`,
you pick from that context's DIDs.

The mediator decides which view you get, from its own record of the DID. The mediator comes
from `--mediator`, else the DID document's `DIDCommMessaging` service, else this
pnm's configured mediator. Screens and keys are documented with the console
itself: [`affinidi-messaging-mediator-tui`](https://github.com/affinidi/affinidi-tdk-rs/tree/main/crates/messaging/affinidi-messaging-mediator-tui).

**Names instead of hashes.** The mediator knows accounts only as SHA-256
hashes of their DIDs. pnm fills the console's address book with every DID
this VTA can name:
- the DIDs of your contexts, named after the context;
- webvh DIDs it hosts, as `context · mnemonic`;
- anyone with access to the VTA, by their ACL label (listing ACLs needs an
  admin; otherwise this source is skipped);
- the VTA itself and this pnm session.

pnm closes its own connection to the VTA once the console has its identity and
these names, so a console can stay open for hours while you use other `pnm`
commands. The exception is `--as-session` (or picking "this pnm session"): the
console then holds pnm's own DID, and the mediator keeps one live session per
DID, so other `pnm` commands and the console interrupt each other.

Those names aren't saved. Names you add in the console with `n` are saved to
the same address book the standalone `mediator-console` uses
(`~/.config/mediator-console/address-book.json`), and a name you saved wins.

**What it needs from the VTA.** The console signs requests and decrypts the
mediator's replies, and the VTA cannot do key agreement on its behalf, so the
DID's keys are exported for the session — one at a time with `keys/export-secret`,
which needs the **`KeyExport`** capability and is audited on every export
(VTI-VTA-003). Only the DID's own verification-method keys are exported; a key
marked non-exportable is refused; the keys are held in memory and gone when the
console closes. `--as-session` exports nothing — pnm's own key is already here.

## Additional Resources

- [VTA Service & Architecture](../README.md)
- [CNM CLI (multi-community)](../cnm-cli/README.md)
- [First Person Network White Paper](https://www.firstperson.network/white-paper)
- [Documentation index](../docs/README.md)
- [Architecture](../docs/01-concepts/architecture.md)
- [BIP-32 Path Specification](../docs/04-reference/bip32-paths.md)
