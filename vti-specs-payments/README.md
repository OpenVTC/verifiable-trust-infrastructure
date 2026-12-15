# vti-specs-payments

Generated Trust Task wire types for the `payments/*` family (agent payments),
at the versions `trust-tasks.lock` pins. `vta-payments` serves them behind
`vta-service`'s `payments` feature. Design:
[`docs/05-design-notes/payments.md`](../docs/05-design-notes/payments.md).

## This family is a draft written here

The other `vti-specs-*` crates pin specifications from the official Trust
Tasks registry. `payments/*` is specific to agent payments and is not there.
Its specifications are in this crate:

- `specs/payments/<task>/0.1/`: `spec.md`, `payload.schema.json` and
  `payload.invalid-examples.json` for each task;
- `specs/payments/_shared/0.1/`: the shared definitions and
  [`CONVENTIONS.md`](specs/payments/_shared/0.1/CONVENTIONS.md), which states
  the rules every task keeps, the family's error codes and the capabilities.

They are published under an authority of their own
(`https://trust-tasks.affinidi.com`, provisional) through a registry built
from `specs/`, which the lock pins as the source `affinidi`.

## Changing a specification

Edit under `specs/`, then:

```sh
scripts/build-payments-specs.sh
git add vti-specs-payments/specs vti-specs-payments/trust-tasks.toml \
        vti-specs-payments/trust-tasks.lock vti-specs-payments/trust-tasks
```

The script rebuilds the registry (`registry/`, not committed), re-pins every
task and runs `trust-tasks check`. The next build regenerates the types.

## Moving the family to its own repository

Move `specs/` there, publish its registry, and change the source in
`trust-tasks.toml` from `path = "registry"` to `url = "https://…"`. If the
authority changes, the Type URIs change with it: rebuild, re-pin, and the
generated constants follow.
