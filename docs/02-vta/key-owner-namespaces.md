# Key owner namespaces

A VTA holds two kinds of key, and names them differently
(`keys/_shared/0.2` CONVENTIONS §6, VTI-B084):

- A **DID-bound key**, a verification method in a DID document, is named by
  its DID URL (`did:…#key-0`). A DID URL is unique on its own, and has no
  owner.
- Every other key is **free-standing**. Its name is unique only within its
  **owner's namespace**. Two owners may each hold a key called `signing`, and
  neither learns that the other does.

Before this change one namespace spanned the whole VTA. Any caller able to
create a key could take a name that every other caller then could not use,
and the refusal of a taken name showed which names other callers held.

## Who owns a key

- A key created with `keys/create` or imported with `keys/import` belongs to
  the **authenticated caller**. No payload member can name another owner.
- A key the VTA mints on its own account belongs to the **VTA's own DID**:
  setup, templates, provisioning, pre-rotation, and every operation that
  creates a key other than those two tasks.
- When an owner's DID changes, through `acl/swap-key` (including a claim rotation),
  the owner's namespace moves to the new DID. The old DID no longer names it.

## Naming a key in a request

| Request | Resolves to |
|---|---|
| `keyId` is a DID URL | That key. Adding `keyOwner` is refused as `keys:invalidArgument`. |
| `keyId` with no `keyOwner` | The caller's own namespace, and nowhere else. There is no fallback, except at the 0.1 versions (below). |
| `keyId` with `keyOwner` (0.2) | That owner's namespace. Whether the caller may act on the key is decided as for any other key: `keyOwner` grants nothing. |

A key the caller may not act on is answered exactly as one that does not
exist. On every 0.2 door that answer is `keys:notFound`; on `keys/show` it is
`{ "key": null }`. `keys:alreadyExists` is answered only for a name in the
caller's own namespace.

The VTA serves the 0.1 versions beside the new ones. A 0.1 request cannot
carry `keyOwner`, so a bare name there also means the caller's own key. Only
when the caller has no key of that name, it means the key that was stored under
that name before owner namespaces, whoever owns it. The caller's access to that
key is checked as for any other.

The client in `vta-sdk` asks a version from before owners last, and only of a
VTA that serves no newer one, such as VTI-Fig. That VTA has no owners: a name
belongs to one key in the whole VTA, and the caller's access to the key's
context decides. A request that names an owner is not sent to it; the call fails
and says that the VTA is older than the client.

From the command line, `--owner <DID>` names the owner (`pnm keys get`,
`revoke`, `rename`, `set-exportability`, `bundle-key`, `sign-csr`, and the
`cnm` equivalents). On `keys list`, `--owner` filters by owner.

## Storage

The operations work on **storage ids**:

- A free-standing key created under owner namespaces is stored at
  `key:<handle>/<name>`, where the handle is a random token minted the first
  time an owner creates a key.
- `owner_did:<did>` maps an owner's DID to its handle, and
  `owner_handle:<handle>` maps back.
- The VTA's own handle is the fixed `vta`, resolved through its configured
  DID.

A DID rotation moves one index entry, and no key record moves. Names are
translated at the Trust Task boundary (`vta-service`
`trust_tasks::key_names`). A response never carries a handle.

## Keys created before this change

Records written before owner namespaces keep their bare storage ids, so every
store that refers to a key by id keeps working. At boot, before anything is
served, a one-time migration gives each such free-standing record an owner
(`operations::keys::owners`):

- the DID the audit log records as having created, imported or renamed the
  key;
- otherwise, the VTA. This covers a row pruned by retention, an actor that was
  erased, and a key that a restore brought in.

The migration is idempotent and sets a marker once it is done. A restore of a
backup taken before this change has no marker, so its records are attributed
at the first boot after the restore.
