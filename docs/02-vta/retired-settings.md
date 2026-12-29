# Retired configuration settings

An upgraded VTA keeps the `config.toml` it was set up with. When a setting
in that file no longer exists in the new version, the VTA either **ignores**
it or **refuses** to start. It does not quietly behave differently from what
the file says.

## What happens at start

| Disposition | When | What the VTA does |
|---|---|---|
| **Ignore** | The value no longer has any effect, or dropping it behaves the same or more safely | Logs one `WARN` per setting, starts, and comments the line out of `config.toml` if it can write the file |
| **Refuse** | Dropping it would weaken a security control or silently change behaviour or data | Does not start. The error says what to change |

A commented-out line looks like this (the reason line first, then the
original line):

```toml
[hardened]
# 2026-12-10 retired (vta 0.80.0): a VTA's store is always encrypted; `false` no longer turns encryption off
# enabled = false
storage_key_salt = "…"
```

Everything else in the file stays byte for byte: comments, key order and the
other keys. The file is replaced atomically: the new version is written beside
it, synced and renamed over it. It keeps the file's mode and owner, and a
symlink stays a symlink. The original is kept once as
`config.toml.bak-<date>`, and a backup from earlier the same day is never
overwritten. The VTA keeps no backup if a removed value was a secret.

Some lines are left for you to edit. In those cases the VTA logs a warning and
leaves the file as it is:

- the value spans several lines (a multi-line array or string);
- the key is set inside an inline table (`hardened = { enabled = false }`);
- the edited file would not parse to exactly the original minus that key. This
  check runs on every edit.

**A read-only config** (for example a Kubernetes ConfigMap or a read-only
mount) is not an error. The VTA starts with the setting ignored, and for each
line logs a `WARN` naming the file, the line number, the setting and the
reason. Remove the line from the **source** the file is built from, or run
`vta config migrate` on that source.

Logs never include a retired line's value unless it is a boolean, because a
config line can hold a secret.

## `vta config migrate`

```sh
vta config migrate --config deploy/vta/config.toml --dry-run   # print the diff
vta config migrate --config deploy/vta/config.toml             # apply it
```

This makes the same edit the VTA makes at start, offline, and prints it as a
diff. Use it on a template or a ConfigMap source. It reads the file as plain
TOML, so a file with a refused setting can still be migrated: the command
lists the refused settings with the fix, and edits the rest.

It exits with status 1 while any setting still needs a manual edit (a refused
setting, or one it could not edit safely), so a pipeline notices. It does not
open the store, so it is safe to run while the VTA is running.

## The settings

| Setting | Since | Disposition | Instead |
|---|---|---|---|
| `[hardened] enabled = false` | 2026-12-06 (#3084, D8) | Ignore | Nothing to do: the store is always encrypted. See below |
| `[collection] collect_by_default` (any value) | 2026-11-05 (#2467) | Ignore | Each trust context has its own setting (`pnm collection disable --context <id>`). Use `[collection] suspend = true` to stop collection on the whole VTA |
| `[server] trust_xff = false` | 2026-09-19 (#1562) | Ignore | `false` was the default and still is. List any reverse proxies in `trust_xff_cidrs` |
| `[server] trust_xff = true` | 2026-09-19 (#1562) | Refuse | `trust_xff_cidrs = ["<proxy cidr>", …]` ([Rate limiting](rate-limiting.md)) |
| `[[policy.require_consent]]` | 2026-08-10 (#914) | Refuse | `[policy.approvals]` / `pnm approvals require` ([Approvals](approvals.md)) |
| `[auth.step_up]` | 2026-08-10 (#914) | Refuse | `pnm approvals require <task-uri> --reauth` |
| `[tee] embed_in_did` (TEE builds) | 2026-09-27 (#1776) | Refuse | The `vta/attestation/*` Trust Tasks |

### `[hardened] enabled = false`

A VTA's store is always encrypted, so `false` no longer has any effect. On
start:

- **The store is already encrypted.** The line is out of date and does
  nothing. The VTA logs that and comments the line out.
- **The store is still plaintext** (a VTA set up with `enabled = false`).
  Before anything reads the store, this start converts it to the encrypted
  form, the same conversion every hardened start runs. Each row is rewritten
  and its old form deleted in one write batch, so a crash leaves every row in
  exactly one form. The next start finishes an interrupted run. The format
  marker is written last, after every row has moved and been synced. The
  conversion is **one way**: a VTA older than this one cannot read the
  result.

The VTA does **not** copy the store first. A plaintext copy on the same disk
would defeat encryption at rest. Take a volume snapshot before upgrading. If
the old VTA is still running, you can also run `pnm backup export` against it
first. Until the first start has converted the store, offline `vta` commands
refuse to run and tell you to start the VTA once.

Changing the file is not what keeps encryption on. The VTA treats `false` as
`true` when it loads the file, and the setup inputs file still rejects
`false`.

## Adding an entry (maintainers)

The registry is `RETIRED_SETTINGS` in `vta-config/src/retired.rs`, and its
module docs are the checklist. In short:

1. Add a `RetiredSetting` with:
   - the dotted `path`;
   - the values it covers (`Applies::AnyValue`, or `Applies::Bool(b)` when
     only one value is safe to drop);
   - `retired_in`;
   - a one-line `reason`, which is written into operators' files, so no
     secrets;
   - the `guidance`;
   - the `disposition`.

   Entries with the same path are tried in order, and the first match wins.
2. Choose the disposition by this rule: **never `Ignore` a setting whose
   removal weakens security or silently changes data**. An operator whose
   file says a control is on believes it is on. Retiring a setting must never
   itself turn a control off. What the VTA uses instead must be the same or
   stricter.
3. Keep the key parsing. In a `deny_unknown_fields` section, keep the field
   as `#[serde(default, skip_serializing)]`. Elsewhere an unknown key already
   parses, and the registry keeps it out of the unknown-key warnings.
4. Set `normalize` if the in-memory config must change when the key is
   present, and `value_is_secret` if the value can hold a secret.
5. Add a row to the table above.
