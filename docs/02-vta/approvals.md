# Approvals — which tasks need an additional human decision

Some operations should not run on a single credential alone. A VTA expresses
that with **approval rules**: a list keyed on Trust Task type URI, saying that a
task requires either **re-authentication** by the caller or **consent** from
named approvers.

Rules live in the VTA's policy keyspace and are edited at runtime with
`pnm approvals`. No config edit, no restart, and — because the surface rides
Trust Tasks rather than a REST-only endpoint — no requirement that the VTA
advertise REST at all.

> **Approvals are opt-in, and off by default.** Rules are only enforced when
> `policy.enforcement = true` is set in `config.toml` — a one-time config edit
> and restart. Until then a rule is stored, listed and explained, and gates
> nothing. See [Enforcement](#enforcement).

## The two kinds of requirement

| | `reauth` | `consent` |
|---|---|---|
| Who decides | the caller, re-proving with a second factor | named approvers, someone other than the caller if you say so |
| Bound to | the caller's **session** (an AAL2 elevation, ~15 min) | the **exact payload**, by digest |
| Good for | "prove it's still you at the keyboard" | "a second person must agree to *this* change" |
| Threshold | n/a | N-of-M, optionally excluding the requester |

Reach for `consent` whenever the point is that a *different party* agrees.
`reauth` has no third party — it raises the assurance of the caller's own
session and nothing more.

> Earlier releases had a third shape: a step-up floor in `delegated` mode, where
> another party ratified and the *caller's session* was then elevated for a
> window. That is consent with weaker binding — approving one act handed the
> caller a period in which every gated act passed — so it is gone. Use `consent`.

## Requiring approval

```bash
# Re-authentication before any ACL grant.
pnm approvals require https://trusttasks.org/spec/acl/grant/0.3 --reauth

# Two people must agree before this VTA's DID document changes,
# and the requester cannot be one of them.
pnm approvals approvers add webvh-approvers did:key:z6MkngmDcnXAck7HQj4ESYhkveodvH6dw1dcx1EzHsL8Ufke
pnm approvals approvers add webvh-approvers did:key:z6MkSecondApproverDeviceKey
pnm approvals require https://trusttasks.org/spec/vta/webvh/dids/update/1.0 \
    --consent --set webvh-approvers --min 2 --exclude-requester
```

### A rule holds every version of its task

A rule names one version, and holds them all: the rule above holds
`update/1.0`, `1.1` and every other, served today, withdrawn, or added by a later
release. It is the same operation whichever version a caller names.

The exceptions are `policy/upsert` and `policy/delete`: a rule for one of them
holds the version it names and no other, so that nothing written for another
version can come between you and the policies.

Where several rules hold one task, the strictest applies: consent over
re-authentication, and of two consent rules the one whose approvals would meet
the other as well. That is the one asking for at least as many approvals from the
same set or from a set inside the other's; the requester is excluded if either
rule says so. Two rules neither of which covers the other (two sets that merely
overlap, or the smaller set asking for fewer approvals) cannot both be met by one
approval, so **the task is refused**. The refusal names both. `pnm approvals`
refuses a change that would bring such a pair about, and the VTA logs a `WARN`
naming each one when it starts. Remove one of the two, or give both the same set.
The same holds for a task that reaches several contexts with a rule in each.

Where one rule asks for re-authentication and another for consent, an approval by
somebody else stands in for the re-authentication. The caller's own approval does
not: it is not counted, or, where too few others are in the set, the caller has to
approve **and** re-authenticate.

You cannot write approval rules that differ by version. To treat versions
differently, use a [hand-authored policy](#hand-authored-policy).

Rules can be scoped to contexts with `--context a,b`. An unscoped rule applies
everywhere; a scoped rule wins over an unscoped one for the same task in the
contexts it names.

### A rule holds the same act under another name

Some tasks do what another task is named for. A rule for one of the names holds
the act under the others too:

| Tasks | When |
|---|---|
| `acl/grant` is also asked as `acl/update` | the entry exists already |
| `acl/update` is also asked as `acl/grant` | the change adds rights |
| `acl/change-role` is also asked as `acl/grant` and `acl/update` | the new role has more rights |
| `vault/delete` is also asked as `vault/purge` | `force` is set |
| `vault/purge` is also asked as `vault/delete` | always |
| `vault/credentials/delete` and `vault/credentials/purge` | as for the vault |
| `vta/contexts/update` is also asked as `vta/contexts/update-did` | it states a `did` |
| `vta/contexts/update-did` is also asked as `vta/contexts/update` | always |
| `vta/app-state/put` and `vta/app-state/put-many` | always |
| `vta/dids/update` and `vta/webvh/dids/update` | always |

A change adds rights when the entry may do anything afterwards that it may not do
now: more contexts, keys, capabilities, purposes, rooms or approve authority, a
later expiry, a longer presentation lifetime, or less step-up. An update that
states everything the entry may do and changes none of it counts too, because it
vouches for the entry. If the entry changes between the decision and the write,
so that the update would now add rights, it is refused; send it again.

An `allow` for one of the names loosens nothing under the other. No rule for
another task holds `policy/upsert` or `policy/delete`, so whoever may change the
rules can always take one back.

The strictest of the rules applies, as for versions, and the approval stays bound
to the request that was sent. `explain` lists the rules that hold a task only in
some cases, with the case.

A task that does another one's work **on the way to its own** is not held by the
rule for that other task: `device/wipe` also disables the device, enrolling a
passkey changes a DID document, and `acl/suspended/re-establish` and the import
of a backup (`vta/backup/finalize-import`) give access entries their rights back
without `acl/grant`. The VTA logs a `WARN` at start, and `explain` says so. Write
a rule for that task too if you need it.

### REST routes

A few routes stay REST because a browser drives them: enrolling, listing and
removing the passkeys of a DID (`/did/verification-methods/passkey…`). Each does
what a task does (`vta/passkey-vms/*`), and the rules for that task hold it, with
the same refusal: `403` with `auth:step_up_required` or `auth:consent_required`
and the same details. Once approved, repeat the same request. An approval is for
exactly what was sent, so a rule on `enroll-submit` needs the same answer of the
authenticator sent again while its ceremony is open; a rule on
`enroll-challenge` asks before the ceremony starts and is easier to live with.

A calendar feed (`GET /calendar/feeds/{token}`) is not held: its address is the
credential. A rule for `vta/calendar/export` does not stop a feed that already
exists; revoke the feed (`vta/calendar/feeds/revoke`) for that.

## Reading it back

```bash
pnm approvals list
pnm approvals explain https://trusttasks.org/spec/acl/grant/0.3
```

`explain` is the one to reach for when a command failed and you want to know
why. It names the rule that applies, who can satisfy it, and — importantly — it
tells you when a rule **cannot** be satisfied, rather than letting you find out
at the next request:

```
https://trusttasks.org/spec/vta/webvh/dids/update/1.0
  context: default
  requires: consent — 2 approval(s) from set `webvh-approvers`, requester excluded
  approvers: 1 member(s) — fewer than the 2 required, so this task can never run
```

When a rule for another version, or for another name of the same act, is what
holds the task, `explain` lists that rule too. It also names each hand-authored
policy that names the task in this version: where such a policy decides a request,
it is taken at its word, and nothing below it is asked. A VTA from before this behaviour may hold only the version a rule names;
`pnm approvals` cannot tell which one it is talking to.

On a VTA that has never had an approval rule there is no `approvals` policy row,
and both commands print an empty model — that is the shipping default, not an
error. `pnm policy list` shows the same thing from the other side: only the
`default` baseline row, no `approvals`.

> **If instead you see `trust task failed [taskFailed]: … policy \`approvals\`
> not found`,** the VTA predates the fix that lets the CLI recognise an absent
> row. The framework defines no `notFound` code, so the outcome rides out as
> `taskFailed`; the VTA now marks it with `details.reason: "not_found"` and the
> SDK maps that back to a typed error. Against an older VTA, use `pnm policy
> list` to check for the row, or the offline `vta approvals list`.

## Refusals happen when you write, not when you're blocked

A rule that could never be satisfied is refused at the point you create it:

- an approver set that isn't defined, or is empty
- a threshold larger than the set it draws on
- `--set` / `--min` / `--exclude-requester` on a `--reauth` rule (there is no
  third party to configure)
- two rules for the same task type whose context scopes overlap
- a task type naming a version this VTA is known to have withdrawn — the rule
  would hold the task all the same, but `pnm approvals list` would name a version
  there no longer is; the refusal names the one that replaced it
- a rule, or a change to an approver set, that leaves two rules for one task
  which no one approval can satisfy

A rule written before an upgrade withdrew its version goes on holding the task.
Where the VTA knows the successor it moves the rule there at boot and logs it, so
rules for `policy/upsert/0.2`, for instance, become rules for
`policy/upsert/0.3`. If both versions already had rules it leaves them as they
are, and both apply (for `policy/upsert`, only the one for the version served).

This is deliberate. The failure that motivated this design was a step-up floor
in `delegated` mode with no approver registered anywhere — perfectly acceptable
to write, and discovered only when it blocked an operator with an error they
could not act on.

## Seeding a new VTA

`config.toml` can carry the same shape, applied **once**, the first time the VTA
boots without any rules:

```toml
[[policy.approvals]]
task_type = "https://trusttasks.org/spec/acl/grant/0.3"
requires  = "reauth"

[[policy.approvals]]
task_type = "https://trusttasks.org/spec/vta/webvh/dids/update/1.0"
requires  = "consent"
approver_set = "webvh-approvers"
min_approvals = 2
exclude_requester = true

[policy.approver_sets]
webvh-approvers = ["did:key:z6Mkngm…", "did:key:z6MkSecond…"]
```

This is a **seed, not a source of truth**. Once rules exist, the stored rules
win and this block is inert — a restart will not reapply it. That is on purpose:
if config were re-read every boot, a rule you changed at runtime would silently
revert the next time the daemon restarted for an unrelated reason, possibly
weeks later. To re-seed deliberately, delete the rules (`pnm policy delete
approvals`) and restart.

An unsatisfiable seed stops the VTA at boot rather than starting an agent whose
declared protections do not work.

## Enforcement

Enforcement is **opt-in** and **off by default**. Rules are evaluated by the
Policy Decision Point, which is on only when `policy.enforcement = true`. With
it off, rules are inert — they are stored and listed, and nothing consults
them. Check it before concluding that a rule is protecting you.

Turn it on in `config.toml` and restart the VTA (it is not a runtime
`config/patch` key):

```toml
[policy]
enforcement = true
```

The default stays off deliberately: turning it on for every existing
deployment would make every policy written but not meant to be in force a gate
at the next upgrade. The boot-installed baseline allows current flows, so
enabling enforcement changes nothing until a rule or hand-authored policy
exists.

So that an inert rule is not mistaken for a working one, a VTA that boots with
enforcement off while approval rules or enabled hand-authored policies are
stored logs a `WARN` naming them and this setting:

```
WARN policy.enforcement is off, so 1 approval rule (`pnm approvals list`) is stored but NOT enforced — every task runs on the caller's own authority. Enforcement is opt-in: set `enforcement = true` under `[policy]` in config.toml and restart the VTA to apply it. …
```

## Hand-authored policy

The rules above compile to Rego. For posture they cannot express — decisions
that turn on side-effect class, exposure, device state, or time — write the Rego
directly:

```bash
pnm policy list
pnm policy upsert --id after-hours --name "After-hours writes" --module ./after-hours.rego
```

Both surfaces write to the same policy keyspace and are evaluated together in
priority order. They do not overlap: `pnm approvals` owns one reserved row
(`approvals`) and refuses to put hand-written Rego in it, and `pnm policy`
refuses to create a second row claiming to carry approval rules. That way the
rules `pnm approvals list` shows are always the rules that actually decide.

### Hand-authored policies and versions

A policy that compares `input.request.typeUri` with one version holds the others
too, in one direction only: what it says of a version it names can make another
version stricter, never laxer.

- A **refusal** or a requirement for `acl/grant/0.3` also holds `acl/grant/0.4`,
  also when the same policy allows everything it does not name. To block one
  version and leave another open, name both:

  ```rego
  decision := {"decision": "deny"} if {
  	input.request.typeUri == "https://trusttasks.org/spec/acl/grant/0.3"
  }

  decision := {"decision": "allow"} if {
  	input.request.typeUri == "https://trusttasks.org/spec/acl/grant/0.4"
  }
  ```

  A policy that decides the requested version *by name* is taken at its word, over
  the policies below it as well, and over the approval rules if its priority is above
  200. A policy names a version for this purpose wherever it compares with it, also
  in a branch for another context or payload; in a sentence, such as an
  explanation, it does not. The refusal a caller sees, and a `WARN` when the
  VTA starts, name the policy, the version it was written for and the versions it
  now holds.
- An approval rule for one version does not hide what a policy with a lower
  priority asks of another: both apply, unless that policy names the requested
  version too.
- An **`allow`** for one version covers that version alone.
- All of this goes for [another name of the same act](#a-rule-holds-the-same-act-under-another-name)
  as it does for another version: a refusal of `vault/purge` also holds a forced
  `vault/delete`, unless the policy decides `vault/delete` by name.
- A policy that **cannot be evaluated** for a version it names, for example
  because two of its rules contradict each other, leaves open what that version
  requires. Every version of that one task is then refused, and the refusal says
  which policy to correct. Other tasks are not affected.

A version counts as named when it is written out in a string of the policy
together with its task: as a whole Type URI, or as the end of one from a whole
segment on (`endswith(…, "/acl/grant/0.3")`, `"/acl/grant/0\\.3$"`). Not seen, so
that the policy speaks for that version alone:

- a version without a task before it: `endswith(…, "/0.3")`, `acl/*/0.3`. Such a
  policy applies to every task at that version and to no other version;
- a version a pattern describes (`0\\.[34]`), one put together during evaluation
  (`sprintf`, `concat`), a comparison of numbers, and anything in a comment.

## If you lock yourself out

Approval rules apply to policy management too, which is a feature: a `consent`
rule on `https://trusttasks.org/spec/policy/upsert/0.3` gives you two-person
control over changes to the gate itself. It also means a set of approvers whose
keys are all lost can wedge you — as can a hand-authored module that denies the
`policy/delete` which would remove it, or `enforcement = true` with no policy
that decides anything.

Every one of those is unrecoverable over the wire *by construction*. The way out
is the offline break-glass: stop the daemon and work on the store directly, with
no auth ceremony, the same shape as `vta services …`. It requires possession of
the machine, which is the point.

```bash
# What does this VTA actually require? (also names any hand-authored modules —
# an empty rule list does not mean nothing is gating you)
vta approvals list

# Drop the one rule that wedged you, keeping every other control. A rule for
# another version holds the task too: the command says so if there is one.
vta approvals remove https://trusttasks.org/spec/policy/upsert/0.3

# Or, when no single rule is identifiable: delete the whole row.
# Every task goes back to running on the caller's own authority.
# (Formerly `vta approvals disable`, which still works.)
vta approvals delete-all

# The hand-authored half — Rego installed with `pnm policy upsert`.
vta policy list --show-module
vta policy delete <id>
```

There is deliberately **no** offline command that *adds* a rule. Adding a gate is
never an emergency, and a break-glass path that can install one is a way to plant
a control that never passed through the authenticated surface. Once the VTA is
reachable again, re-declare what you still want with `pnm approvals require …`.

Two constraints, shared with every other `vta …` offline surface: the daemon must
be **stopped** (fjall takes a per-data-dir lock, so it will refuse to open
otherwise), and it is **not available in TEE** — inside an enclave the store lives
behind a vsock proxy that the host-side binary cannot reach.

## Recipe: approve a device recovery instead of running it as an operator

Recovering a lost client normally needs someone holding `pnm` to run the
reprovision:

```bash
new install   pnm bootstrap request --out req.json
operator      pnm contexts reprovision --id <ctx> --recipient req.json
new install   pnm bootstrap open --bundle <f> --expect-digest <hex>
```

The out-of-band step is a real security boundary — anything that lets an
unauthenticated caller re-issue an admin credential means anyone who knows your
context id can become you. But where the holder can already prove a second
enrolled device, the operator in the middle is friction rather than security.

Provisioning is a Trust Task (`provision/integration/0.2`), so it takes an
approval rule like anything else:

```bash
pnm approvals approvers add recovery did:key:z6MkTheUsersPhoneDeviceKey
pnm approvals require https://trusttasks.org/spec/provision/integration/0.2 \
    --consent --set recovery
```

Now the reprovision is refused with `auth:consent_required` and a
challenge-salted digest, the nominated device is sent a VTA-signed
`task-consent/request`, and re-submitting the same payload after an approval
executes it. Three properties make this a good fit rather than merely a
convenient one:

- **Approver-set membership alone authorizes the decision.** The phone approving
  your laptop's recovery does not need an ACL entry of its own.
- **Consent binds to the payload digest, not to a session.** The approver
  approves *this* reprovision — this context, this recipient key — rather than
  elevating anything.
- The approver only ever sees the challenge-salted digest, never the bundle.

It also leaves better evidence than an audit row: `task-consent/decision/0.2` is
signed by the approver, so an approved recovery produces a second independently
verifiable artifact beside the sealed bundle's own producer assertion.

### What this does not remove

**The requester still needs a credential.** Consent is the *policy* gate, and it
sits behind the bearer/authcrypt gate that authenticates the caller — so a
brand-new install holding nothing cannot dispatch the task at all, approval rule
or not. What the rule buys is recovery **without an operator**, not recovery
from nothing: an already-enrolled device relays the request for the new one,
which is exactly the relayer-is-not-the-holder split provisioning was built
around. Nominate the approver set while you still have two devices; one
established at recovery time is not a recovery mechanism.

Two further caveats:

- Rules are inert unless `policy.enforcement` is on (see **Enforcement** above),
  so this is opt-in per deployment.
- The `pnm approvals` surface is Trust-Task transport only. A REST-only VTA
  cannot configure this today — the SDK's REST arm is unimplemented and there is
  no `/policies` route, so a REST client gets a 404.

The flow is exercised end to end by
`a_reprovision_is_refused_pending_consent_and_executes_once_approved` in
`vta-service/tests/it/delegated_consent_e2e.rs`.

## See also

- `docs/05-design-notes/approvals-convergence.md` — why there is one model rather
  than three, and what was retired.
- `docs/05-design-notes/acl-scope-semantics.md` — the *act* vs *confer* axis on
  an ACL entry, which decides whether an approver's agreement can carry a
  context the requester lacks.
