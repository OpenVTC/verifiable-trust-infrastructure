# Step-up Policy & Delegated AAL2 — superseded

**This page described a model that no longer exists. See
[Approvals](./approvals.md).**

The `[auth.step_up]` policy floors are retired. A VTA answered "does this
operation need an additional human decision?" three ways — these floors, the
`[[policy.require_consent]]` config block, and the policy rules — resolved
independently of one another. That is how an operator could be told
`auth:step_up_required` for an operation nothing they could read explained.
There is now one model and one place it is enforced.

## What the floors were, and what replaces each part

| Retired | Replacement |
|---|---|
| `[auth.step_up]` in `config.toml` | `[policy.approvals]` (seeded once), then `pnm approvals` at runtime |
| `[[policy.require_consent]]` in `config.toml` | the same `[policy.approvals]` / `pnm approvals` surface |
| A floor keyed on one of 11 op-class slugs (`acl/grant`, `context/delete`, …) | a rule keyed on the **task type URI** itself — finer, and never out of step with what the VTA actually dispatches |
| `mode = "self"` | `pnm approvals require <task-uri> --reauth` |
| `mode = "delegated"` / `"delegated-any"` | `pnm approvals require <task-uri> --consent --set <approver-set>` |
| Per-entry `stepUp.require` override | as an override of a floor, nothing — a rule may be scoped with `--context`. The field is now the entry's **own** requirement, enforced on its own: an ACL write may set `self`, and refuses `delegated` / `delegated-any`; see [An entry's own step-up requirement](#an-entrys-own-step-up-requirement) |
| `allowAal1IfNonEscalating` carve-out | nothing needed — a rule names the exact task, so there is no blunt class to carve an exception out of |
| `auth/step-up/policy/0.2` Trust Task, `GET`/`PUT /step-up/policy`, `pnm step-up policy …`, offline `vta step-up …` | `policy/{list,get,upsert,delete}` Trust Tasks, `pnm approvals`, `pnm policy` |

Delegated step-up — where a *third party* ratified another session's
elevation — has no direct replacement, deliberately. Consent is the stronger
mechanism for the same intent: it carries a threshold, re-checks at consume
time that the approvers are **still** authorized, and puts a VTA-signed
statement of the task's effects in front of the human. A delegated floor did
none of those.

## Migrating

A VTA whose `config.toml` still carries either retired section **will not
start**, and the error names the command that replaces it. That is deliberate:
parsing the section and ignoring it would leave the file asserting that
operations are gated, the operator believing it, and nothing enforcing it.

1. Delete `[auth.step_up]` and any `[[policy.require_consent]]` blocks.
2. Re-declare what they expressed under `[policy.approvals]`, or apply it at
   runtime with `pnm approvals require …`.
3. Start the VTA. On that first boot it also drops the `config:require-consent`
   policy row a previous release synthesized, so nothing survives that the new
   surface cannot show you.
4. `pnm approvals list` — every gated operation, in one place. The old floors
   had no equivalent.

## An entry's own step-up requirement

An entry may carry `stepUp.require` (VTI-ACL-002): a requirement on the
*subject*, where an approval rule is a requirement on an *operation*. From #914
until #3504 it was stored, shown by `pnm acl get`, and enforced by nothing, and
every write that set it was refused. It is enforced again (VTI-ACL-002,
VTI-CTX-036), independently of the approval rules and of
`[policy] enforcement`:

| `stepUp.require` | What the subject meets |
|---|---|
| absent, `none` | nothing |
| `self` | every Trust Task it sends, on every transport, and the passkey-VM REST routes, is refused with `auth:step_up_required` and a VTA-signed `auth/step-up/approve-request` until its session carries a **live** step-up elevation (the 15-minute window an approve-response or a passkey step-up opens). An `aal2` token from a passkey sign-in is not enough on its own. A scheduled request made on its authority (a key-role auto-retire) is withheld |
| `delegated`, `delegated-any` | every request is **refused**. These elevated the subject's session on someone else's approval, which VTI-APV-005 forbids; this VTA does not do it |

Not gated: the step-up and consent answers themselves, signing out
(`auth/revoke-session`), `auth/whoami`, the public tasks, and the person's
unconditioned HCP revocation.

### Setting and clearing it

Every ACL write — `acl/grant/0.3` and `acl/update/0.3` on any transport,
`pnm acl create` / `pnm acl update --step-up-require`, and the offline
`vta acl create` / `vta acl update --step-up-require` — accepts:

| Written | Result |
|---|---|
| `self` | stored; the subject is gated as above from its next request |
| `none`, an empty value, or `null` (`acl/update/0.3`) | no requirement; on an update, clears one the entry carries |
| `delegated`, `delegated-any` | **refused** (`stepUp.require ('delegated') is not accepted on a new write …`), naming the consent rule that replaces it. A stored one would refuse every request the subject sends |
| anything else | refused: not a step-up mode |

```sh
pnm acl update <did> --step-up-require self   # require re-authentication
pnm acl update <did> --step-up-require ''     # clear it (or: none)
```

Absent on an update leaves the stored value unchanged.

To find and fix an entry this now refuses: `pnm acl get <did>` shows its
`stepUp`. Replace a `delegated` requirement with a consent rule —
`pnm approvals require <task-uri> --consent --set <approver-set>` — and clear the
field with `pnm acl update <did> --step-up-require ''`.

## What did *not* change

The step-up **ceremony** is untouched: `auth/step-up/approve-request` (now `0.5`) and
`auth/step-up/approve-response` (now `0.6`), the did-signed and WebAuthn gates,
the pending-step-up store, the bounded elevation window, and the push to an
approver's device all work exactly as before. What changed is only what decides
that a ceremony is needed — which is now the rules, and an entry's own
requirement above.
