//! This bridge's half of the guard census.
//!
//! `vti-mcp-common` holds every pinned request Type URI to a classified verb.
//! The VTA's dispatch table is a different set — it carries the framework
//! specifications (`trust-task-discovery`, …) that cannot be pinned, and the
//! migration-window versions still served — so every URI the generic
//! `vta_call` tool can reach is held here as well. A new verb landing in the
//! SDK catalog fails this test rather than quietly defaulting to `Mutating`
//! forever.

#[test]
fn every_dispatchable_uri_has_a_known_verb() {
    vti_mcp_common::guard::assert_every_verb_is_known(vta_sdk::trust_tasks::dispatch_routed_uris());
}

/// The families an assistant manages the principal's time through.
const SCHEDULING_FAMILIES: &[&str] = &[
    "vta/calendar/",
    "vta/events/",
    "vta/findtime/",
    "vta/pcs/member/",
];

/// Operations a VTA receives from another party, never from its own client:
/// an invitee's operations reach the host's VTA through its collection for
/// the host persona (VTI-PEV-020 – 031, VTI-PEV-052, VTI-NTF-087), so
/// `vta_call` cannot and must not send them to the bridge's own VTA.
const ADDRESSED_TO_A_HOST: &[&str] = &["vta/events/invitee/", "vta/findtime/invitee/"];

/// Census: every pinned request version of the calendar, hosted-events,
/// find-a-time and PCS-registration families is reachable through `vta_call` — except the
/// operations addressed to a host — so a task the VTA gains in these families
/// cannot be missing from the assistant's catalog. Derived from the pins, not
/// a hand list: pinning a version without routing it fails here.
#[test]
fn every_scheduling_task_the_vta_pins_is_reachable_through_vta_call() {
    let dispatchable = vta_sdk::trust_tasks::dispatch_routed_uris();
    let mut checked = 0;
    for uri in vta_sdk::specs::schema_index::type_uris().filter(|u| !u.contains('#')) {
        let Some(slug) = vti_mcp_common::guard::slug_of(uri) else {
            continue;
        };
        if !SCHEDULING_FAMILIES.iter().any(|f| slug.starts_with(f)) {
            continue;
        }
        if ADDRESSED_TO_A_HOST.iter().any(|p| slug.starts_with(p)) {
            assert!(
                !dispatchable.contains(&uri),
                "{uri} is addressed to a host persona, never to the VTA's own client"
            );
            continue;
        }
        assert!(
            dispatchable.contains(&uri),
            "{uri} is pinned but vta_call cannot reach it: add it to vta_sdk::trust_tasks::ALL_URIS"
        );
        checked += 1;
    }
    assert!(
        checked >= 25,
        "only {checked} scheduling tasks found — the families moved?"
    );
}
