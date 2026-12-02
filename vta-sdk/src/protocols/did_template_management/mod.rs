//! Wire-format protocol bodies for DID-template management.
//!
//! Each operation lives in its own submodule (`list`, `create`,
//! `get`, `update`, `delete`, `render`) and defines one body type
//! per operation. Scope is selected by the body's **optional
//! `context_id`** field (serialized as `contextId` on the wire,
//! lowerCamelCase per the Trust Task framework): absent = the
//! global scope (super-admin gated for writes), present = that
//! context's scope (context-admin gated for writes, context access
//! for reads).
//!
//! This is the 2.0 shape of the family
//! (`spec/vta/did-templates/*/2.0`, trust-tasks registry issue
//! OpenVTC/verifiable-trust-infrastructure#851), which merged the
//! former global (`spec/vta/did-templates/*/1.0`) and context
//! (`spec/vta/contexts/did-templates/*/1.0`) URI hierarchies — the
//! per-scope ACL moved from the slug structure into the `contextId`
//! field plus party gating. The twelve 1.0 URIs are retired and no
//! longer accepted.
//!
//! Trust-task URIs are declared in
//! [`crate::trust_tasks`] under the `TASK_DID_TEMPLATES_*` prefix.
//!
//! Template management over DIDComm ships as a **Trust Task**: the
//! `VtaClient` dispatches the
//! `trusttasks.org/spec/vta/(contexts/)did-templates/*` tasks through
//! the binding envelope, and the VTA serves them via its trust-task
//! dispatcher.

pub mod create;
pub mod delete;
pub mod get;
pub mod list;
pub mod render;
pub mod update;
