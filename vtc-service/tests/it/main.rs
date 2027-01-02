//! Single integration-test binary for vtc-service.
//!
//! Every file that used to be its own `tests/*.rs` binary is a `mod` here
//! instead. Each one used to compile and link the whole crate into its own
//! test binary — 82 binaries doing the vast majority of their work (linking
//! `libvtc_service`) over and over. One binary, one link.
//!
//! A file's own `#![cfg(feature = "...")]` keeps working unchanged: an inner
//! attribute at the top of a file included via `mod foo;` applies to the
//! `foo` module itself, exactly as if it had been written
//! `#[cfg(feature = "...")] mod foo;` here.
//!
//! Run a single module's tests with `cargo test -p vtc-service --test it --
//! <module>::`; see `.github/workflows/ci.yml` for the mediator-backed
//! examples.

mod common;

mod acl_boot_migration;
mod acl_canonical;
mod acl_cli;
mod acl_self_edit;
mod acl_trust_tasks;
mod acl_vtc_client;
mod action_list_a2;
mod action_list_queues;
mod admin_authority_stopgaps;
mod admin_bootstrap;
mod admin_config;
mod admin_events;
mod admin_invites;
mod admin_passkeys;
mod admin_roles;
mod admin_roles_c2;
mod admin_verbs_spine;
mod audit_list;
mod audit_signout;
mod audit_verify;
mod auth_acl_roles;
mod auth_audience;
mod auth_authcrypt_sender_binding;
mod auth_di_trust_task;
mod auth_forged_plaintext;
// The workspace-wide authcrypt-only census, one file shared with
// `vta-service`'s test binary so a `vtc-service`-only PR runs it too.
#[path = "../../../vta-service/tests/it/authcrypt_only_census.rs"]
mod authcrypt_only_census;
mod backup;
mod backup_didcomm;
mod badges;
#[cfg(feature = "bbs")]
mod bbs_present;
mod board_tasks;
mod booking;
mod booking_team;
mod ceremonies_list;
mod ceremony_execute;
mod cnm_vtc_admin_live;
mod community_authority_renewal;
mod community_events;
mod community_events_anonymous;
mod community_events_attachments;
mod community_events_door;
mod community_events_feedback;
mod community_events_feedback_anonymous;
mod community_events_meetings;
mod community_events_meetings_voting;
mod community_events_not_found;
mod community_events_polls;
mod community_events_series;
mod community_events_sessions;
mod community_events_ticket_door;
mod community_logo;
mod community_profile;
mod community_rooms;
mod community_theme;
mod community_verbs_spine;
mod config_file;
mod config_identity;
mod console_list_limits;
mod console_signed_document;
mod cookie_session;
mod cooling_off_suspension;
mod diagnostics;
mod did_log;
mod did_register;
mod didcomm_envelope_binding;
mod direct_admission;
mod directory;
mod directory_external;
mod directory_notes;
mod directory_present;
mod election_tasks;
mod emergency_bootstrap;
mod endorsements;
mod git_ns_vtc_client;
mod group_authority;
mod groups;
mod hidden_vetting_tasks;
mod inbox_collection;
mod install_claim;
mod install_claim_v0_3;
mod install_flow;
mod invitations;
mod issuer_census;
mod join_didcomm;
mod join_requests;
mod join_tsp;
mod key_refresh_live;
mod member_portal;
mod member_portal_oob;
mod member_push_didcomm;
mod member_reissue;
mod members_crud;
mod members_role_set;
mod networks;
mod no_rebuild;
mod notifications_admin;
mod npm_install_scripts;
mod oidc_provider_entry;
mod openapi_response_census;
mod openapi_schema_names;
mod openapi_snapshot;
mod operation_budget;
mod passkey_state;
mod passkey_step_up;
mod personhood;
mod personhood_cli;
mod policies;
mod policy_canonical;
mod policy_spine;
mod rate_limit_source;
mod recognise;
mod registry_admin;
mod registry_didcomm;
mod relationships;
mod removal;
mod removal_notice_didcomm;
mod renewal;
mod resources;
mod room_catch_up;
mod room_rate_limits;
mod room_storage_auth;
mod room_storage_configs;
mod room_usage_reports;
mod rotation;
mod routing_cors;
mod routing_modes;
mod session_idle_timeout;
mod signed_step_up;
mod single_admin_mode;
mod standing_gates;
mod status_lists;
mod step_up_approvers;
mod step_up_handoff;
mod step_up_passkey_notice_didcomm;
mod step_up_passkey_priority;
mod step_up_passkeys;
mod surface_verbs_spine;
mod test_support_smoke;
mod trust_task_manifest;
mod trust_task_size;
mod unrestricted_admin_consent;
mod verifier_identities;
mod vetting_journey;
mod vtc_client_live;
mod wallet_login_siop;
mod wallet_session;
mod webauthn_harness;
mod website_spine;
mod website_task_gating;
mod whoami_signed;
mod writer_departure;
