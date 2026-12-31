# Non-interactive VTC setup

`vtc setup` provisions a VTC against an already-running VTA. For CI, an
immutable image, or a Kubernetes deployment there's no TTY to answer
prompts, so setup runs **headless in two phases** — the same shape the
mediator (`mediator-setup --setup-key-out`) and did-hosting
(`did-hosting-daemon setup --setup-key-out`) services use.

For the guided walkthrough, see [`getting-started.md`](getting-started.md).
Both paths produce identical on-disk state.

## Why two phases

A VTC is not its own key authority — the VTA mints its DID and keys (via
the `vtc-host` DID template). To ask the VTA to do that, the VTC first
authenticates with an **ephemeral `did:key`**, and that DID must already
be **ACL-authorised at the VTA**. The interactive wizard generates the key
and pauses for you to grant it. A headless run can't pause, so the grant
happens out of band, between two commands:

| Phase | Command | What it does |
|---|---|---|
| 1 | `vtc setup --setup-key-out <path> [--context <id>]` | Mints an ephemeral `did:key`, persists it to `<path>` (0600), and prints the exact `pnm contexts create … --admin-did` command. Touches nothing else. |
| — | *(operator / CI step holding VTA admin)* | Runs that `pnm` command to enrol the setup DID at the VTA. |
| 2 | `vtc setup --from <toml>` | Loads the now-authorised key (via `setup_key_file`) and provisions end-to-end: the VTA mints the VTC DID + keys, swaps in the long-term admin DID, and setup writes `config.toml`, the `did.jsonl`, the key bundle, and a one-shot install URL. |

> **Note.** The between-phases grant needs VTA admin. This flow is
> deliberately *not* a self-grant — the VTC never holds a VTA admin
> credential, matching the mediator and did-hosting services. Whatever
> automation runs step 1½ (a human, a CI job, a K8s init step) is what
> holds VTA admin.

## Phase 1 — mint the setup key

```bash
vtc setup --setup-key-out /srv/vtc/setup-key.json --context default
```

`--context` only shapes the printed grant command; it must match
`context` in the phase-2 TOML (default `default`). Output (to stderr):

```
  Setup DID (ephemeral):
    did:key:z6Mk…

  Key stored at /srv/vtc/setup-key.json (0600)

  Using your Personal Network Manager (PNM) connected to this VTA,
  create the vtc context and grant admin access to the setup DID:

    pnm contexts create --id default --name "VTC" \
      --admin-did did:key:z6Mk… --admin-expires 1h --admin-handoff

  Then finalise with:
    vtc setup --from <your-setup.toml>   (with setup_key_file = "/srv/vtc/setup-key.json")
```

## Phase 1½ — grant at the VTA

Run the printed command on a host with `pnm` authenticated to the VTA (or
`pnm acl create --did <setup-did> --role admin --contexts <ctx> --expires 1h --handoff`
if the context already exists). The `--admin-expires 1h` grant is a one-time
hand-off (VTI-ACL-054): in phase 2 the setup DID rolls over, once, to a
long-term admin DID the VTA mints, bounded by your own authority. Without
`--admin-handoff` the VTA refuses that rollover, and phase 2 fails with
`provision-integration call failed: forbidden: … carries no one-time hand-off`.
The marker can only be set when the entry is created, so the error prints the
re-grant — `pnm acl delete <setup-did>`, then the `pnm acl create … --handoff`
above — after which you rerun phase 2 unchanged. See
[the hand-off](../02-vta/provision-integration.md#who-writes-the-long-term-row-the-one-time-hand-off).

## Phase 2 — provision

Point `setup_key_file` at the phase-1 output and run:

```bash
vtc setup --from /srv/vtc/vtc-setup.toml
```

The full TOML schema is
[`examples/vtc-setup.example.toml`](examples/vtc-setup.example.toml). A
minimal Vault-backed file:

```toml
config_path    = "/srv/vtc/config.toml"
base_url       = "https://vtc.example.com"
vta_did        = "did:webvh:vta.example.com:abc"
context        = "default"
setup_key_file = "/srv/vtc/setup-key.json"

[secrets]
backend           = "vault"
vault_addr        = "https://vault.internal:8200"
vault_secret_path = "vtc/key-bundle"
vault_auth_method = "kubernetes"   # pod ServiceAccount token — nothing to mount
vault_k8s_role    = "vtc"
```

`context` is the context at the VTA the VTC's own DID is minted in. Setup writes
it to `config.toml` as `vta_context`, so the community rooms' fix commands can
name it ([`community-rooms.md`](community-rooms.md#troubleshooting-permission-errors));
a VTC set up before that has no `vta_context` and may add it by hand.

Phase 2 prints a terse, scrape-friendly block (`vtc_did=…`, `admin_did=…`,
`install_url=…`, `claim_code=…`, `single_admin_mode=…`, `admin_key_file=…`).
It never prints the admin private key: setup writes it to
`<data_dir>/keys/admin-key.json` (owner-only, `0600`; an existing file is never
overwritten — a re-run writes `admin-key.<timestamp>.json` beside it) and
`admin_key_file` names that file. Move it to wherever the client that acts as
the admin DID keeps its keys, then delete this copy.

### A did:webs community

`identity_method = "webs"` makes the community's own DID a level-1 `did:webs`
(alpha; VTI-KEY-001) instead of a `did:webvh`. The VTA publishes it at a
did-hosting server, so `[webvh] server_id` is required — there is no
serverless did:webs — and `path` may not be `.well-known`;
`scid_also_known_as` does not apply. `did_method` still decides how the DIDs
the community mints later are presented.

```toml
identity_method = "webs"

[webvh]
server_id = "host-1"        # a server built with did:webs hosting (method-webs)
path      = "communities"   # → did:webs:<domain>:communities:<AID>
```

The VTA must allow did:webs service DIDs (`[dids] webs_enabled` and
`webs_service_dids`). The DID is minted from `vtc-host-classical`, so it has
one signing key and no post-quantum key, and no `did.jsonl` is written: see
[A VTC as a did:webs](../02-vta/did-webs.md#a-vtc-as-a-didwebs).

### A second administrator at install

`co_admin_did = "<did>"` in the setup TOML names a second administrator: the
install claim writes a `community-admin` entry for that DID beside the first
admin's, so the community starts with someone to approve the other's
authority-conferring changes ([`admin-access.md`](admin-access.md) §3.2).
That administrator steps up with an approver device enrolled through an
invite after the bootstrap, or a passkey (`admin-access.md` §4, step 5).

### A community with one administrator

`single_admin_mode = true` in the setup TOML — or `vtc setup --from <toml>
--single-admin` — installs the community in **single-administrator mode**
(VTI-APV-022): an operation that ordinarily needs another administrator's
approval is authorized by the requester's step-up bound to that operation (a
passkey gesture, or their approver device) instead, audited at `Critical` —
whether or not other administrators' entries exist, since the mode states they
are all one person. Removing or narrowing another
administrator keeps its cooling-off in the mode by default (the subject is
suspended meanwhile), and the mode adds **remove now** — a typed confirmation
and a gesture bound to the immediate removal
([`admin-access.md`](admin-access.md) §2.1a).
Setup writes `[acl] single_admin_mode = true` to the generated `config.toml`,
and only then; the key is host configuration, changed afterwards only by
editing `config.toml` and restarting — `config/patch` and `vtc/config/import`
refuse it. Given together with `co_admin_did` it is accepted with a warning:
keep it only if that DID is another of your own identifiers. See
[`admin-access.md`](admin-access.md) §2.1a.

### Choosing the provisioning transport

`provision_transport = "tsp" | "didcomm" | "rest"` forces the transport setup
provisions over; the interactive wizard asks the same when the VTA advertises
more than one. Omitted, the runner picks TSP > DIDComm > REST and moves on only
when a transport fails to *connect*. Once the VTA has acted on the request a lost
reply is final: the setup DID's one-time hand-off is spent, and the VTA holds an
admin entry whose key was only in that reply. Re-grant the setup DID, delete that
entry (`pnm acl list --context <context>` shows it), and force a transport the
mediator delivers. The SDK reconnects once on a reply timeout to collect a reply
the mediator stored but did not push, so this is the fallback, not the first
line.

**The VTC's ACL is still empty at this point.** `admin_did` cannot
authenticate until the install URL is claimed or an ACL entry is added
offline, and a headless deploy usually needs its own automation key as well.
The [bootstrap runbook](bootstrap-runbook.md) gives both paths, and the order
that admits the community's first vetter.

## Choosing a secret-store backend

Set `[secrets] backend` to select the store **explicitly** — recommended
for declarative deploys. When set it wins outright and setup validates that
the backend's required fields are present (rather than silently picking a
different backend whose field happens to also be set). Omit it to keep the
legacy "whichever field is set wins" resolution.

| `backend` | Feature | Required field(s) | Notes |
|---|---|---|---|
| `keyring` | `keyring` (default) | — | `keyring_service` to run several VTCs on one host. |
| `vault` | `vault-secrets` | `vault_addr` | KV v2; k8s / token / approle auth. |
| `k8s` | `k8s-secrets` | `k8s_secret_name` | Reads a Kubernetes `Secret`. |
| `aws` | `aws-secrets` | `aws_secret_name` | |
| `gcp` | `gcp-secrets` | `gcp_secret_name` (+ `gcp_project`) | |
| `azure` | `azure-secrets` | `azure_vault_url` | |
| `config` | `config-secret` | `secret` (written by setup) | Hex bundle inline in config.toml; read-only at runtime. Cleartext: dev/test only, never offered by the interactive wizard. |
| `encrypted-file` | always (`tpm` for a TPM key) | `[secrets.encrypted_file]` with a `kek` source | AES-256-GCM file, default `<data_dir>/secret.enc`. The secure local option for a host with no OS keyring, and the interactive wizard's default on Linux. Never selected implicitly. |
| `plaintext` | always | — | NOT secure; dev/test only. This explicit selector is the only way to it: the interactive wizard never offers it. |

A backend selected on a binary built without its feature is a hard config
error — never a silent fall-through to keyring/plaintext. (TEE-KMS is
intentionally not a VTC backend; only the VTA runs in a TEE.)

`[secrets]` is flat here (e.g. `vault_addr`, `k8s_secret_name`), matching
the runtime `config.toml` — the same table setup writes and the daemon
reads back at boot. The one sub-table is `[secrets.encrypted_file]`:

```toml
[secrets]
backend = "encrypted-file"

[secrets.encrypted_file]
path = "/var/lib/vtc/secret.enc"   # optional; default <data_dir>/secret.enc
kek  = { source = "systemd_creds", credential = "vtc-secret-kek" }
# or { source = "passphrase", file = "/etc/vtc/secret-passphrase" }
# or { source = "passphrase", credential = "vtc-secret-passphrase" }
# or { source = "tpm", pcrs = [7] }   # Linux build with the `tpm` feature
```

A passphrase is never taken from the config or an environment variable.
The KEK must be readable while setup runs, since setup writes the key bundle.
The KEK sources, the file format and the threat model (it protects a copied
disk, image or backup; it does not protect against root on the running host)
are described in [secret backends](../02-vta/secret-backends.md#encrypted-file-encrypted_file).

## Secrets from the environment

Two secrets can come from an environment variable instead of the file. A
variable overrides the file at every start, and its value is never written to
`config.toml`: a backup import that saves the file leaves the file's own line
as it was.

| Variable | Setting |
|---|---|
| `VTC_AUTH_JWT_SIGNING_KEY` | `[auth] jwt_signing_key` |
| `VTC_SECRETS_SECRET` | `[secrets] secret` (backend `config`) |

`VTC_SECRETS_SECRET` counts only where `secret` would: with the backend
`config`, or where no backend is named and none is implied by a setting of its
own. There `vtc setup` and `vtc keys refresh` refuse to run while it is set,
because the service would not use the new keys.

### A key bundle that is not read

At every start the VTC also warns when the file holds a `[secrets] secret` and
another backend is in use. Earlier versions could write keys there in a
restore, in `vtc keys refresh` or in setup. The line may then hold the keys
that the backend lacks. If the VTC does not start, or signs with a key that its
DID document no longer lists, repeat the restore or the refresh first. Once it
works with the right keys, delete the line. If anyone else could read the file
or a copy of it, replace the keys as described for the key bundle below.

### A value held in both places

At every start the VTC warns when a variable is set and the file holds a value
for the same setting, without printing either. The value can be the one setup
generated, or a copy an earlier version saved there. The copy stays when the
variable changes, and comes back into use if the variable is removed. To clean
up:

1. Stop the VTC and delete the line the warning names. Setup writes
   `config.toml` readable by its owner only; check that yours still is
   (`chmod 600 config.toml`).
2. If the file held the value the variable had, now or before, and anyone else
   could read the file or a backup of it, replace the key too:
   - **JWT signing key:** session tokens can be forged with it. Set the
     variable to a new value (32 random bytes, base64url without padding) and
     start the VTC. Tokens signed with the old key stop working.
   - **Key bundle:** it holds the VTC's DID keys, and the key that encrypts the
     store is derived from it. Rotate the DID's keys at the VTA. For a
     `did:webs` VTC, then [take them over](../02-vta/did-webs.md) with
     `vtc keys refresh`, once the bundle is in a backend it can write to. A
     VTC with another kind of DID cannot take over rotated keys yet. Rotating
     does not change the storage key, so whoever has the old bundle can still
     read any copy of the store, later ones included.
3. Delete old copies and backups of the file.

## Kubernetes

The two phases map cleanly onto a cluster bring-up:

1. **Phase 1** in a short Job (or locally) mints the key and surfaces the
   setup DID. A step holding VTA admin runs the printed `pnm` grant. In a
   GitOps flow this is a one-time bootstrap task.
2. **Phase 2** runs as an init container (or a Job) before the VTC
   Deployment. Mount the phase-1 key file and the setup TOML, then run
   `vtc setup --from …`.

For the store itself, the two K8s-native choices are:

- **`backend = "vault"` with `vault_auth_method = "kubernetes"`** — the VTC
  pod authenticates to Vault with its ServiceAccount token; no static
  secret to mount.
- **`backend = "k8s"`** — the VTC reads its key bundle directly from a
  Kubernetes `Secret` (`k8s_secret_name` in `k8s_namespace`).

Once phase 2 has run, the VTC Deployment starts normally with the written
`config.toml`; `create_secret_store` honours the same `backend` at boot.

### Fjall memory settings

The VTC's on-disk store is fjall, same as the VTA's, and takes the same
three optional settings to keep its block cache, buffered writes and
startup journal replay within the pod's memory `limit` — a `[fjall]`
table in `config.toml`, or the `STORAGE_FJALL_BLOCK_CACHE` /
`STORAGE_FJALL_WRITE_BUFFER` / `STORAGE_FJALL_MAX_JOURNAL` env vars
(identical names for both services — this is a pod-level setting, not a
per-service one; an env var overrides the file). All three are optional
and default to fjall's own behaviour when unset. See
[the VTA doc](../02-vta/non-interactive-setup.md#fjall-memory-settings)
for the full table, accepted byte-size formats, and sizing guidance
against a pod's memory limit and what a restart costs — it applies
unchanged here. Since fjall 3.1.13 a restart replays only the writes not yet
flushed, which the store's flusher keeps near `write_buffer`, so the old
256 MiB minimum (set for a journal-replay floor of ~64 MiB) no longer applies;
the VTA doc gives the measurements and a 128 MiB minimum with small settings
(#1777). A VTC writes more than a VTA, so check its resident memory under
load before going lower than that.
