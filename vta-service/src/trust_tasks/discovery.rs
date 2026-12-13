//! Discovery slice. One URI family, one question: **which Trust Tasks does this
//! agent serve?**
//!
//! `spec/trust-task-discovery/0.4` — the published canonical family from the
//! dtgwg-trust-tasks-tf registry, carried by `trust-tasks-rs`. Any
//! authenticated caller. This is what a client should ask before assuming a
//! task exists. The superseded 0.3 is still answered; 0.1 is not.
//!
//! The answer carries the acceptance window this VTA applies, at response
//! level (VTI-TRN-047): in 0.4 with the thirty-day expiry horizon up to which a
//! stated `expiresAt` is honoured, in 0.3 without it. It is built by
//! [`vti_common::trust_task::discovery::respond_v0_4`] from the same
//! [`VTI_ACCEPTANCE_WINDOW`](vti_common::trust_task::acceptance::VTI_ACCEPTANCE_WINDOW)
//! this VTA's spine applies (`super::freshness_policy`), so the advertised
//! window cannot be wider than the applied one; the tests below pin it.
//!
//! `vta/discovery/capabilities/1.0` and `GET /capabilities` used to live here
//! too. Both are retired (#1039, #1043) — see
//! `vta_sdk::protocols::discovery` for what each of their members turned out to
//! duplicate, and why a task named "capabilities" accumulated them.

use super::helpers::TrustTaskOutcome;
use serde_json::Value;
use trust_tasks_rs::TrustTask;
use vti_common::trust_task::discovery;

use crate::auth::AuthClaims;
use crate::server::AppState;

use super::helpers::{parse_payload, success_response};

/// Handler for `spec/trust-task-discovery/0.4` and the superseded 0.3 —
/// canonical capability negotiation, with this VTA's acceptance window at
/// response level (VTI-TRN-047). Each version is answered in its own shape.
///
/// The answer is **derived from the dispatch table**, so it cannot claim a task
/// this service does not actually route. A hand-maintained list would be a
/// second source of truth, and an overstated discovery response is worse than
/// none: a client believes a task is available and finds out on a live call,
/// which on DIDComm is a 30-second timeout with no explanation.
// trust-tasks-rs 0.45.3 marks trust-task-discovery/0.4 superseded by 0.5;
// 0.4 is what this workspace speaks until it moves.
#[allow(deprecated)]
pub(super) async fn handle_trust_task_discovery(
    #[cfg_attr(not(feature = "hcp"), allow(unused))] state: &AppState,
    #[cfg_attr(not(feature = "hcp"), allow(unused))] auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    #[allow(deprecated)] // 0.3 is superseded, and still answered
    use trust_tasks_rs::specs::trust_task_discovery::v0_3;
    use trust_tasks_rs::specs::trust_task_discovery::v0_4;

    #[allow(unused_mut)]
    let mut served = super::dispatched_uris();
    // The HCP agent client reaches discovery with no ACL entry (hcp.md §9.4):
    // a caller the ACL does not know is told only what it may invoke. A store
    // error tells it the same — never more.
    #[cfg(feature = "hcp")]
    if !matches!(
        vti_common::acl::get_acl_entry(&state.acl_ks, &auth.did).await,
        Ok(Some(_))
    ) {
        served.retain(|u| super::hcp::stranger_may_invoke(u));
    }

    if doc.type_uri.for_routing().to_string() == discovery::DISCOVERY_V0_3 {
        #[allow(deprecated)]
        let req: v0_3::Payload = match parse_payload(&doc) {
            Ok(r) => r,
            Err(resp) => return resp,
        };
        return success_response(&doc, discovery::respond_v0_3(served, &req));
    }
    let req: v0_4::Payload = match parse_payload(&doc) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    success_response(&doc, discovery::respond_v0_4(served, &req))
}

#[cfg(test)]
mod tests {
    use trust_tasks_rs::specs::trust_task_discovery::v0_4;
    use vti_common::trust_task::acceptance::AcceptanceWindow;

    /// What this VTA answers a discovery 0.4 query with, read back as a
    /// discoverer reads it.
    // trust-tasks-rs 0.45.3 marks trust-task-discovery/0.4 superseded by 0.5;
    // 0.4 is what this workspace speaks until it moves.
    #[allow(deprecated)]
    fn advertised() -> AcceptanceWindow {
        let response = vti_common::trust_task::discovery::respond_v0_4(
            crate::trust_tasks::dispatched_uris(),
            &v0_4::Payload::default(),
        );
        AcceptanceWindow::from_advertised(
            response
                .acceptance_window
                .as_ref()
                .expect("VTI-TRN-047: a VTA SHOULD advertise its window"),
        )
    }

    /// The window this VTA advertises in its discovery 0.4 answer is the window
    /// its spine applies — neither wider (VTI-TRN-047's MUST NOT) nor narrower,
    /// expiry horizon included.
    ///
    /// Compared against `freshness_policy`, the policy the spine refuses
    /// documents with: were either side to take its own constant again, this
    /// is where it would show.
    #[test]
    fn vti_trn_047_the_advertised_window_is_the_applied_window() {
        let advertised = advertised();
        let applied = super::super::freshness_policy();
        assert_eq!(advertised.max_age.to_std().ok(), applied.max_age);
        assert_eq!(advertised.clock_skew.to_std().ok(), Some(applied.skew));
        assert_eq!(
            advertised.expiry_horizon.map(|h| h.to_std().unwrap()),
            applied.expiry_horizon
        );
    }

    /// The same property for a document that states an `expiresAt` beyond the
    /// horizon: accepted until the advertised horizon (and skew), and refused
    /// at it — the window is half-open.
    #[test]
    fn vti_trn_047_a_stated_expiry_is_honoured_to_the_advertised_horizon() {
        let w = advertised();
        let horizon = w
            .expiry_horizon
            .expect("VTI-OPS-028: a horizon is advertised");
        let issued = chrono::SubsecRound::trunc_subsecs(chrono::Utc::now(), 0);
        let mut doc = trust_tasks_rs::TrustTask::new(
            "urn:uuid:00000000-0000-4000-8000-000000000000".to_string(),
            "https://trusttasks.org/spec/acl/list/0.4".parse().unwrap(),
            serde_json::json!({}),
        );
        doc.issued_at = Some(vta_sdk::tt_time::stamp(issued));
        doc.expires_at = Some(vta_sdk::tt_time::stamp(
            issued + chrono::TimeDelta::days(365),
        ));
        let policy = super::super::freshness_policy();
        let edge = issued + horizon + w.clock_skew;
        assert!(
            doc.validate_freshness(
                std::time::SystemTime::from(edge - chrono::TimeDelta::seconds(1)),
                &policy
            )
            .is_ok()
        );
        assert!(
            doc.validate_freshness(std::time::SystemTime::from(edge), &policy)
                .is_err()
        );
    }

    /// The same property, measured the way a producer meets it: a document
    /// issued a second less than the advertised window ago is still accepted,
    /// and one issued exactly the window ago is refused (half-open). An
    /// advertisement wider than the policy fails the second assertion; a
    /// narrower one fails the first.
    #[test]
    fn vti_trn_047_a_document_at_the_advertised_edge_is_accepted_and_one_past_it_refused() {
        let w = advertised();
        let now = chrono::SubsecRound::trunc_subsecs(chrono::Utc::now(), 0);
        let doc = |issued| {
            let mut d = trust_tasks_rs::TrustTask::new(
                "urn:uuid:00000000-0000-4000-8000-000000000000".to_string(),
                "https://trusttasks.org/spec/acl/list/0.4".parse().unwrap(),
                serde_json::json!({}),
            );
            d.issued_at = Some(issued);
            d
        };
        let policy = super::super::freshness_policy();
        let edge = now - w.max_age - w.clock_skew;
        assert!(
            doc(vta_sdk::tt_time::stamp(
                edge + chrono::TimeDelta::seconds(1)
            ))
            .validate_freshness(std::time::SystemTime::from(now), &policy)
            .is_ok()
        );
        assert!(
            doc(vta_sdk::tt_time::stamp(edge))
                .validate_freshness(std::time::SystemTime::from(now), &policy)
                .is_err()
        );
    }

    /// VTI-B041: the published discovery schema bounds `patterns` at 16, and
    /// this VTA validates every payload against its schema before a handler
    /// runs, so an oversized pattern list is refused before any matching. The
    /// bridge forwards what it is given; this is the bound that holds.
    #[tokio::test]
    async fn an_oversized_pattern_list_is_refused_before_matching() {
        let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
        for uri in [
            vta_sdk::trust_tasks::TASK_TRUST_TASK_DISCOVERY_0_4,
            vta_sdk::trust_tasks::TASK_TRUST_TASK_DISCOVERY_0_3,
        ] {
            let doc = |n: usize| -> trust_tasks_rs::TrustTask<serde_json::Value> {
                let patterns: Vec<String> = (0..n).map(|i| format!("p{i}/*")).collect();
                serde_json::from_value(serde_json::json!({
                    "id": "urn:uuid:00000000-0000-0000-0000-000000000041",
                    "type": uri,
                    "payload": { "patterns": patterns },
                }))
                .expect("valid trust task")
            };
            assert!(
                super::super::validate_payload(&state, uri, &doc(16))
                    .await
                    .is_none(),
                "{uri}: sixteen patterns are within the bound"
            );
            assert!(
                super::super::validate_payload(&state, uri, &doc(17))
                    .await
                    .is_some(),
                "{uri}: a seventeenth pattern is refused"
            );
        }
    }

    /// Discovery answers from the dispatch table, and that table is non-trivial.
    ///
    /// The property under test is that the two are connected at all: if
    /// `dispatched_uris` were emptied by a refactor, the pattern tests in
    /// `vti_common::trust_task::discovery` would still pass while discovery
    /// answered "I support nothing".
    #[test]
    fn discovery_draws_on_the_real_dispatch_table() {
        let all = crate::trust_tasks::dispatched_uris();
        assert!(
            all.len() > 50,
            "only {} dispatched URIs — discovery would under-report; fix the \
             table rather than this floor",
            all.len()
        );
        for version in [
            vta_sdk::trust_tasks::TASK_TRUST_TASK_DISCOVERY_0_4,
            vta_sdk::trust_tasks::TASK_TRUST_TASK_DISCOVERY_0_3,
        ] {
            assert!(
                all.contains(&version),
                "discovery must advertise itself ({version}) — a client that \
                 cannot see it cannot know to ask again"
            );
        }
    }
}
