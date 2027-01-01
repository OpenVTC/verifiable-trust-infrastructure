pub mod acl;
pub mod agent_names;
/// Declarative approval requirements — which tasks need re-authentication or
/// consent, and who may approve.
pub mod approvals;
pub mod audit;
pub mod boards;
/// The member's calendar (`vta/calendar/*`).
pub mod calendar;
pub mod calendar_connect;
pub mod calendar_connector_help;
pub mod calendar_connectors;
pub mod collection;
pub mod config;
pub mod contexts;
pub mod cred_vault;
pub mod credentials;
pub mod device;
mod did_applied;
pub mod did_key_changes;
mod did_key_role_edit;
pub mod did_raise;
pub mod did_role_keys;
pub mod did_templates;
pub mod dids;
pub mod elections;
mod elections_0_5;
pub mod elections_confirm;
pub mod elections_trustee;
pub mod external;
/// Finding a time with contacts (`vta/findtime/*`).
pub mod findtime;
/// The person's HCP Management Client (`hcp/management-client/*`).
pub mod hcp;
/// The person's governance of their HCP context (`hcp/*` grants, audit,
/// directives, rules, entries, export/import, context sources).
pub mod hcp_governance;
pub mod keys;
pub mod memory;
pub mod memory_history;
pub mod notifications;
/// Raw Rego policy management over the canonical `policy/*` family.
pub mod persona;
pub mod policy;
pub mod rooms;
/// The room's credentials (`rooms owner …`) and the joiner's key holder (`rooms keys …`).
pub mod rooms_custody;
pub mod services;
/// Which Trust Tasks a VTA or a VTC serves (`trust-task-discovery`).
pub mod tasks;
pub mod vault;
pub mod webs;
pub mod webvh;
pub mod webvh_edit;
// #2588: every read handler answers in JSON.
#[cfg(test)]
mod json_census;
// A value from another party stays on the line it is shown on.
#[cfg(test)]
mod single_values;
