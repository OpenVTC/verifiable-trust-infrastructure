//! Generated Trust Task wire types: `payments/*` (agent payments).
//!
//! `build.rs` generates one module per version `trust-tasks.lock` pins, plus
//! `schema_index` over exactly those versions. `vta-payments` serves them
//! (`vta-service` feature `payments`); design:
//! `docs/05-design-notes/payments.md`.
//!
//! Unlike its siblings, this family is not in the official Trust Tasks
//! registry. It is a **draft** written in this crate, under `specs/`, and
//! published under an authority of its own: the lock pins it from the source
//! `affinidi`, a registry built from `specs/` by
//! `scripts/build-payments-specs.sh`. When the family moves to its own
//! repository, the source's `path` becomes a `url` and nothing else changes.
//! `trust-tasks -C vti-specs-payments check` says whether the vendored
//! bundles still match the lock.

// The generated file carries its own lint allowances (typify's output).
include!(concat!(env!("OUT_DIR"), "/trust_tasks_generated.rs"));
