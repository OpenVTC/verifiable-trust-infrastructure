//! The Type URIs the client sends, and the ones it answers. Each is the pinned
//! version `vta-sdk` names, never a literal.

use vta_sdk::trust_tasks as t;

/// `hcp/grants/request/0.3` — asking for a grant, and resubmitting a held one.
pub const REQUEST: &str = t::TASK_HCP_GRANTS_REQUEST_0_3;
/// `hcp/grants/renew/0.1` — sent first when a persistent grant's token has run out.
pub const RENEW: &str = t::TASK_HCP_GRANTS_RENEW_0_1;
/// `hcp/entries/query/0.1`.
pub const QUERY: &str = t::TASK_HCP_ENTRIES_QUERY_0_1;
/// `hcp/grants/revoked/0.1` — the notice the VTA pushes; answered, never sent.
pub const REVOKED: &str = t::TASK_HCP_GRANTS_REVOKED_0_1;
/// `hcp/entries/create/0.2` — a write under a grant that holds the `write` action.
pub const ENTRIES_CREATE: &str = t::TASK_HCP_ENTRIES_CREATE_0_2;
/// `hcp/entries/get/0.3`.
pub const ENTRIES_GET: &str = t::TASK_HCP_ENTRIES_GET_0_3;
/// `hcp/entries/revise/0.3`.
pub const ENTRIES_REVISE: &str = t::TASK_HCP_ENTRIES_REVISE_0_3;
/// `hcp/entries/withdraw/0.3`.
pub const ENTRIES_WITHDRAW: &str = t::TASK_HCP_ENTRIES_WITHDRAW_0_3;
/// `hcp/shares/report/0.1`.
pub const SHARES_REPORT: &str = t::TASK_HCP_SHARES_REPORT_0_1;
/// `hcp/grants/read-own/0.1`.
pub const GRANTS_READ_OWN: &str = t::TASK_HCP_GRANTS_READ_OWN_0_1;
/// `hcp/grants/relinquish/0.1`.
pub const GRANTS_RELINQUISH: &str = t::TASK_HCP_GRANTS_RELINQUISH_0_1;
/// `hcp/grants/fetch-request/0.1` — the VTA asking a one-scan site for its
/// request (leg B); answered, never sent.
pub const FETCH_REQUEST: &str = t::TASK_HCP_GRANTS_FETCH_REQUEST_0_1;
/// `hcp/grants/issued/0.1` — the VTA pushing a one-scan site its grant;
/// acknowledged, never sent.
pub const ISSUED: &str = t::TASK_HCP_GRANTS_ISSUED_0_1;

/// `hcp/grants/vta-answer/0.1` — the VTA's signed answer to a site's "which
/// VTA?" code (the connect scan); read, never sent.
///
/// A literal, not a `vta-sdk` constant: the task is a local draft
/// (a `dtgwg-trust-tasks-tf` draft) that is not yet
/// published or pinned, so no generated module exists. The census test
/// `vta_answer_is_not_yet_pinned` fails once it is, as the reminder to take the
/// URI and the payload type from the generated crate.
pub const VTA_ANSWER: &str = "https://trusttasks.org/spec/hcp/grants/vta-answer/0.1";
