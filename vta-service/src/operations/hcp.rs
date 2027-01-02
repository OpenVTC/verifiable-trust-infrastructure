//! The Human Context Protocol provider's place in the VTA (feature `hcp`;
//! docs/05-design-notes/hcp.md, task A2 of hcp-tasks.md).
//!
//! Requirements: key custody rule 8 (`vta_keys::custody`, instance secrets);
//! VTI-AUD-004 (the read index is a projection of the hash chain, rebuilt
//! after a restore); HCP 4.8 is answered by VTI's custody, not asked of HCP.
//!
//! The provider itself is the `vta-hcp` subsystem crate. This module holds the
//! three things only the service can supply it:
//!
//! - [`HcpState`]: the HCP keyspaces (under the VTA's at-rest encryption), the
//!   policy (from `[hcp]`), the keys, and the provider as
//!   `Arc<dyn HcpProvider>`: [`vta_hcp::VtaHcp`], whose task modules answer
//!   every task (A3–A6), with no fixture behind any of them; the
//!   spine (A8) calls whatever is installed here.
//! - [`CustodyHcpKeys`]: `vta_hcp::HcpKeys` over key custody. The
//!   `subject.id` and disclosure-`ref` keys are instance secrets derived from
//!   the seed through `vta_keys::custody::derive_instance_secret` (custody
//!   rule 8), so they need no stored secret, survive a backup and restore, and
//!   never enter `vta-hcp`. Each output is HMAC-SHA256 under its key.
//! - [`rebuild_index_after_restore`]: the HCP read index is excluded from
//!   backup (hcp.md §7, §10), so a restore rebuilds it from the audit chain it
//!   carried.
//! - [`sweep_loop`]: forgets the holds the VTA no longer needs to remember,
//!   with their `consent:` rows (`vta_hcp::request::sweep_ended_holds`; hcp.md
//!   §5.2, §10), and the token hashes of ended grants
//!   (`vta_hcp::check::sweep_ended_tokens`). The one owner of those removals;
//!   the request path never deletes a hold or a token row.

use std::sync::Arc;

use async_trait::async_trait;
use hmac::{KeyInit, Mac};
use sha2::Sha256;

use vta_hcp::model::{EntryId, GrantId};
use vta_hcp::policy::ConfiguredPurpose;
use vta_hcp::{HcpError, HcpKeys, HcpPolicy, HcpProvider, HcpStores, Vid, VtaHcp};
use vti_common::store::KeyspaceHandle;

use crate::error::AppError;
use crate::keys::custody::{InstanceSecret, derive_instance_secret};
use crate::keys::seed_store::SeedStore;

/// `HcpKeys` through key custody (hcp.md §3: "the `subject.id` secret,
/// reached only through key custody").
pub struct CustodyHcpKeys {
    keys_ks: KeyspaceHandle,
    engine: crate::keys::engine::KeyEngine,
}

impl CustodyHcpKeys {
    /// Over the `keys` keyspace and the seed store.
    #[must_use]
    pub fn new(keys_ks: KeyspaceHandle, seed_store: Arc<dyn SeedStore>) -> Self {
        Self {
            keys_ks,
            engine: crate::keys::engine::KeyEngine::new(seed_store),
        }
    }

    /// HMAC-SHA256 of `parts`, each length-prefixed, under `which`. The key is
    /// derived for this call and dropped (zeroized) before it returns.
    async fn mac(&self, which: InstanceSecret, parts: &[&[u8]]) -> Result<String, HcpError> {
        let key = derive_instance_secret(&self.keys_ks, &self.engine, which)
            .await
            .map_err(|e| HcpError::Internal(format!("hcp instance secret: {e}")))?;
        let mut mac = <hmac::Hmac<Sha256> as KeyInit>::new_from_slice(key.as_slice())
            .map_err(|e| HcpError::Internal(format!("hmac key: {e}")))?;
        for p in parts {
            mac.update(&(p.len() as u64).to_be_bytes());
            mac.update(p);
        }
        Ok(hex::encode(mac.finalize().into_bytes()))
    }
}

#[async_trait]
impl HcpKeys for CustodyHcpKeys {
    async fn pairwise_subject_id(&self, client: &Vid) -> Result<String, HcpError> {
        let tag = self
            .mac(InstanceSecret::HcpSubjectId, &[client.as_str().as_bytes()])
            .await?;
        Ok(format!("urn:vti:hcp:subject:{tag}"))
    }

    async fn disclosure_ref(&self, grant: &GrantId, entry: &EntryId) -> Result<String, HcpError> {
        self.mac(
            InstanceSecret::HcpDisclosureRef,
            &[grant.as_str().as_bytes(), entry.as_str().as_bytes()],
        )
        .await
    }
}

/// The VC Evidence Profile's status lists (HCP 14.7) through the vault's
/// status-list resolver: the one hardened foreign-fetch client (HTTPS only,
/// public addresses, no redirects, a finite timeout, a capped body), the
/// list credential's own proof verified and its issuer bound to the
/// credential's before anything is read. No second HTTP client.
pub struct VaultStatusLists(pub Arc<dyn crate::vault::status::StatusListResolver>);

#[async_trait]
impl vta_hcp::vc_evidence::StatusLists for VaultStatusLists {
    async fn fetch(
        &self,
        url: &str,
        issuer: &str,
    ) -> Result<vta_hcp::vc_evidence::StatusListDoc, String> {
        let list = self
            .0
            .resolve(url, Some(issuer))
            .await
            .map_err(|e| e.to_string())?;
        Ok(vta_hcp::vc_evidence::StatusListDoc {
            encoded_list: list.encoded_list,
            size: list.size,
            purpose: list.status_purpose.as_str().to_owned(),
        })
    }
}

/// What a VC Evidence credential is verified with (HCP 14.6, 14.7): the
/// VTA's DID resolver, purpose-checked, and its status-list resolver where
/// this build has one (without, a credential carrying `credentialStatus`
/// fails closed).
pub fn credential_sources(
    vm: vti_common::auth::TrustTaskVmResolver,
    status: Option<Arc<dyn crate::vault::status::StatusListResolver>>,
) -> vta_hcp::vc_evidence::CredentialSources {
    vta_hcp::vc_evidence::CredentialSources::new(
        Arc::new(vm),
        status.map(|s| Arc::new(VaultStatusLists(s)) as Arc<dyn vta_hcp::vc_evidence::StatusLists>),
    )
    .with_cache(status_cache())
}

/// The process's one cache of status lists (HCP 14.7): filled at ingest and
/// by the sweep, read by every disclosure, which never fetches. Bounded
/// (`vc_evidence::MAX_CACHED_LISTS`); not persisted, so after a restart an
/// entry resting on a list is withheld until the first sweep re-reads it.
fn status_cache() -> Arc<vta_hcp::vc_evidence::StatusCache> {
    static CACHE: std::sync::OnceLock<Arc<vta_hcp::vc_evidence::StatusCache>> =
        std::sync::OnceLock::new();
    CACHE
        .get_or_init(|| Arc::new(vta_hcp::vc_evidence::StatusCache::new()))
        .clone()
}

/// The HCP provider as `AppState` holds it.
#[derive(Clone)]
pub struct HcpState {
    /// The HCP keyspaces.
    pub stores: HcpStores,
    /// The provider: [`VtaHcp`].
    pub provider: Arc<dyn HcpProvider>,
    /// The provider policy.
    pub policy: Arc<HcpPolicy>,
    /// The custody-backed HCP secrets.
    pub keys: Arc<dyn HcpKeys>,
    /// Chunked export and import transfers (`hcp/export/initiate`,
    /// `hcp/import/initiate`, `hcp/transfer/*`): the bundle records, chunk
    /// plans and each transfer's binding, in `hcp_transfers`, which is never
    /// backed up.
    pub transfers: KeyspaceHandle,
    /// Where a transfer's staged bytes live (`<data_dir>/hcp-transfers`),
    /// mode 0700, each file 0600; swept with [`Self::transfers`].
    pub transfer_dir: std::path::PathBuf,
}

impl HcpState {
    /// Open the HCP keyspaces through `open` (which applies the VTA's at-rest
    /// encryption) and install the provider. `vta_did` is the provider's
    /// identifier in audit participants (HCP 8.2); `config` is `[hcp]`;
    /// `transfer_dir` is where chunked transfers stage their bytes;
    /// `memory_locks` are the namespace locks `vta/memory` takes, which the
    /// one store shares (`operations::hcp_one_store`).
    #[allow(clippy::too_many_arguments)]
    pub fn build<F>(
        open: F,
        keys_ks: KeyspaceHandle,
        seed_store: Arc<dyn SeedStore>,
        vta_did: Option<String>,
        config: &crate::config::HcpConfig,
        transfer_dir: std::path::PathBuf,
        memory_locks: crate::operations::app_state::NamespaceLocks,
    ) -> Result<Self, AppError>
    where
        F: Fn(&str) -> Result<KeyspaceHandle, AppError>,
    {
        let transfers = open(crate::keyspaces::HCP_TRANSFERS)?;
        let stores = one_store_stores(&open, memory_locks)?;
        Ok(Self {
            stores,
            provider: Arc::new(VtaHcp),
            policy: Arc::new(policy_from(config, vta_did)?),
            keys: Arc::new(CustodyHcpKeys::new(keys_ks, seed_store)),
            transfers,
            transfer_dir,
        })
    }
}

/// The provider policy from `[hcp]` (task X5's VTA half; hcp.md §4.1,
/// decision 9): the configured purposes, Client Operator, Management Client
/// removal delay (refused outside 3600..=604800 seconds), persistence election
/// window (60..=3600 seconds), renewal horizon (1..=365 days), credential
/// status interval (60..=86400 seconds) and per-client entry cap
/// (1..=1000000). The lifetimes
/// stay the provider's defaults: a 300-second hold, a one-hour resubmission
/// window, a 4-hour grant, a 5-second `retryAfter`.
pub fn policy_from(
    config: &crate::config::HcpConfig,
    vta_did: Option<String>,
) -> Result<HcpPolicy, AppError> {
    let mut policy = HcpPolicy::default();
    policy.provider_id = vta_did;
    policy.purposes = config
        .purposes
        .iter()
        .map(|p| ConfiguredPurpose {
            code: p.code.clone(),
            description: p.description.clone(),
        })
        .collect();
    policy.client_operator = config
        .client_operator
        .as_ref()
        .map(|o| {
            serde_json::from_value(serde_json::json!({ "id": o.id, "name": o.name }))
                .map_err(|e| AppError::Config(format!("[hcp] client_operator: {e}")))
        })
        .transpose()?;
    if let Some(secs) = config.management_client_removal_delay_secs {
        let delay = std::time::Duration::from_secs(secs);
        if !(vta_hcp::policy::MIN_REMOVAL_DELAY..=vta_hcp::policy::MAX_REMOVAL_DELAY)
            .contains(&delay)
        {
            return Err(AppError::Config(format!(
                "[hcp] management_client_removal_delay_secs = {secs} is outside 3600..=604800 \
                 (one hour to seven days, trust-tasks-tf #1506)"
            )));
        }
        policy.removal_delay = delay;
    }
    if let Some(secs) = config.election_window_secs {
        let window = std::time::Duration::from_secs(secs);
        if !(vta_hcp::policy::MIN_ELECTION_WINDOW..=vta_hcp::policy::MAX_ELECTION_WINDOW)
            .contains(&window)
        {
            return Err(AppError::Config(format!(
                "[hcp] election_window_secs = {secs} is outside 60..=3600 \
                 (one minute to one hour, hcp/grants/elect rule 2)"
            )));
        }
        policy.election_window = window;
    }
    if let Some(days) = config.renewal_horizon_days {
        let horizon = days
            .checked_mul(24 * 60 * 60)
            .map(std::time::Duration::from_secs)
            .filter(|h| {
                (vta_hcp::policy::MIN_RENEWAL_HORIZON..=vta_hcp::policy::MAX_RENEWAL_HORIZON)
                    .contains(h)
            })
            .ok_or_else(|| {
                AppError::Config(format!(
                    "[hcp] renewal_horizon_days = {days} is outside 1..=365 \
                     (HCP 13.4's refresh-token lifetime for a persistent grant)"
                ))
            })?;
        policy.renewal_horizon = horizon;
    }
    if let Some(secs) = config.credential_status_interval_secs {
        let interval = std::time::Duration::from_secs(secs);
        if !(vta_hcp::policy::MIN_CREDENTIAL_STATUS_INTERVAL
            ..=vta_hcp::policy::MAX_CREDENTIAL_STATUS_INTERVAL)
            .contains(&interval)
        {
            return Err(AppError::Config(format!(
                "[hcp] credential_status_interval_secs = {secs} is outside 60..=86400 \
                 (one minute to 24 hours, HCP 14.7)"
            )));
        }
        policy.credential_status_interval = interval;
    }
    if let Some(max) = config.max_entries_per_client {
        if !(vta_hcp::policy::MIN_MAX_ENTRIES_PER_CLIENT
            ..=vta_hcp::policy::MAX_MAX_ENTRIES_PER_CLIENT)
            .contains(&max)
        {
            return Err(AppError::Config(format!(
                "[hcp] max_entries_per_client = {max} is outside 1..=1000000 \
                 (live entries one Context Client may create in one context)"
            )));
        }
        policy.max_entries_per_client = max;
    }
    if policy.client_operator.is_none() {
        // HCP 3.2.8: the person must be shown an operator they can
        // recognise. Without one configured, every grant names the client's
        // own DID as "Client Operator not configured" (#2897 item 10).
        tracing::warn!(
            "[hcp] client_operator is not set: grants will show the person \
             \"Client Operator not configured\" instead of an organization they can \
             recognise (HCP 3.2.8); set [hcp.client_operator] id and name"
        );
    }
    Ok(policy)
}

/// How often [`sweep_loop`] looks for holds and token hashes to forget. A hold is remembered
/// for over an hour after its last answerable resubmission, so a minute's lag
/// is nothing.
const HOLD_SWEEP_INTERVAL: std::time::Duration = std::time::Duration::from_secs(60);

/// One pass: forget every hold past `vta_hcp::request::remembered_until`,
/// every `consent:` row whose hold is gone, and every token hash whose grant
/// has ended (revoked, or past its `expiresAt`). A failed pass is logged and tried
/// again next time; nothing depends on it but the keyspace's size.
pub async fn sweep_holds(state: &crate::server::AppState) {
    match vta_hcp::request::sweep_ended_holds(
        &state.hcp.stores,
        &state.hcp.policy,
        std::time::SystemTime::now(),
    )
    .await
    {
        Ok(s) if s.holds == 0 && s.consents == 0 => {}
        Ok(s) => tracing::debug!(
            holds = s.holds,
            consents = s.consents,
            "forgot hcp holds no resubmission can reach"
        ),
        Err(e) => tracing::warn!(error = %e, "hcp hold sweep failed; retrying next pass"),
    }
    match vta_hcp::check::sweep_ended_tokens(&state.hcp.stores, std::time::SystemTime::now()).await
    {
        Ok(0) => {}
        Ok(n) => tracing::debug!(tokens = n, "forgot the token hashes of ended hcp grants"),
        Err(e) => tracing::warn!(error = %e, "hcp token sweep failed; retrying next pass"),
    }
    apply_due_removals(state, crate::clock::now()).await;
    match vta_hcp::management_client::sweep_removal_notices(
        &state.hcp.stores,
        std::time::SystemTime::now(),
    )
    .await
    {
        Ok(0) => {}
        Ok(n) => tracing::debug!(deliveries = n, "forgot ended hcp removal notice deliveries"),
        Err(e) => tracing::warn!(error = %e, "hcp removal notice sweep failed; retrying next pass"),
    }
    // Before a status changes: a withdrawn entry must not come back.
    crate::trust_tasks::hcp::carry_through_withdrawals(state, crate::clock::now()).await;
    // VC Evidence: keep the status lists fresh and move entries between
    // active, suspended and revoked (HCP 14.7).
    crate::trust_tasks::hcp::refresh_credential_statuses(state).await;
    // Chunked transfers: expiry, retention, and the bindings of the ones gone.
    crate::trust_tasks::hcp::transfer::sweep(state).await;
}

/// Apply the Management Client removals due at `now` (trust-tasks-tf #1506,
/// [`vta_hcp::management_client::apply_due`]): bounded, audited, and never
/// fatal to the sweep, so a failure is logged and the removal stays pending
/// for the next pass. While `[hcp] management_client` names the Management
/// Client, none takes effect: each is held, and once the configuration no
/// longer names one, each held removal waits a fresh removal delay. Each
/// removal held, resumed, applied or lapsed is then told to the person's keys
/// and its target ([`notify_removal_events`]), best effort.
pub(crate) async fn apply_due_removals(
    state: &crate::server::AppState,
    now: std::time::SystemTime,
) {
    let list = ListWrite::begin().await;
    let configured = state.config.read().await.hcp.management_client.clone();
    let candidates = match list.candidates(state).await {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!(error = %e, "hcp management-client removals not checked; retrying next pass");
            return;
        }
    };
    let due = vta_hcp::management_client::apply_due_with_events(
        &state.hcp.stores,
        &state.audit_sink,
        configured.as_deref(),
        &candidates,
        &state.hcp.policy,
        now,
    )
    .await;
    drop(list);
    match due {
        Ok((o, _)) if o == vta_hcp::management_client::DueOutcome::default() => {}
        Ok((o, events)) => {
            tracing::info!(
                applied = o.applied,
                lapsed = o.lapsed,
                held = o.held,
                resumed = o.resumed,
                "hcp management-client pending removals settled"
            );
            notify_removal_events(state, &events).await;
        }
        Err(e) => {
            tracing::warn!(error = %e, "hcp management-client removals not applied; retrying next pass")
        }
    }
}

/// Tell each removal event to its recipients
/// (`hcp/management-client/removal-notice`; the suite's
/// `hcp/management-client/set`, Removal delay, items 1 to 5): per event one
/// `noticeId`; per recipient a signed document on its own `threadId`, its
/// delivery recorded, pushed through the push engine's one retry loop until
/// that key acknowledges, refuses, or 24 hours pass
/// ([`crate::messaging::push::push_trust_task_until_answered`]: TSP before
/// DIDComm, and the TSP reconnect resend). Best effort: the change is already
/// recorded, and a failure is logged and audited
/// ([`vta_hcp::management_client::NOTICE_ACTION`], `notQueued`), never
/// returned.
///
/// Every delivery is recorded before the first is signed. One that is recorded
/// and could not be signed or queued is queued again by the push sweep
/// ([`requeue_removal_notices`]); one that could not be recorded is not.
pub(crate) async fn notify_removal_events(
    state: &crate::server::AppState,
    events: &[vta_hcp::management_client::RemovalEvent],
) {
    if events.is_empty() {
        return;
    }
    let mut deliveries = Vec::new();
    for event in events {
        let notice_id = format!("urn:uuid:{}", uuid::Uuid::new_v4());
        let payload = event.payload(&notice_id);
        for recipient in &event.recipients {
            let thread_id = format!("urn:uuid:{}", uuid::Uuid::new_v4());
            let recorded =
                record_removal_notice(state, &notice_id, recipient, &thread_id, &payload).await;
            deliveries.push((event, notice_id.clone(), recipient, thread_id, recorded));
        }
    }
    let vta_did = state.config.read().await.vta_did.clone();
    for (event, notice_id, recipient, thread_id, recorded) in deliveries {
        let outcome = match recorded {
            Ok(delivery) => queue_removal_notice(state, vta_did.as_deref(), &delivery).await,
            Err(e) => Err(e),
        };
        let (result, error) = match &outcome {
            Ok(push) => {
                tracing::info!(
                    notice = %notice_id,
                    event = event.kind.as_str(),
                    push = %push,
                    "hcp removal notice queued"
                );
                ("queued", None)
            }
            Err(e) => {
                tracing::warn!(
                    notice = %notice_id,
                    event = event.kind.as_str(),
                    error = %e,
                    "hcp removal notice not queued; the change stands"
                );
                ("notQueued", Some(e.as_str()))
            }
        };
        let detail = serde_json::json!({
            "noticeId": notice_id,
            "threadId": thread_id,
            "event": event.kind.as_str(),
            "target": event.removal.did.as_str(),
            "requestedBy": event.removal.requested_by.as_str(),
            "error": error,
        })
        .to_string();
        vta_audit::record_with_detail_best_effort(
            &state.audit_sink,
            vta_hcp::management_client::NOTICE_ACTION,
            vta_did.as_deref().unwrap_or("vta"),
            Some(recipient.as_str()),
            result,
            None,
            None,
            Some(&detail),
        )
        .await;
    }
}

/// Record the delivery of one removal notice to `recipient`, so that an attempt
/// that cannot be signed or queued (no VTA DID yet, a signing failure, no
/// transport) is queued again by [`requeue_removal_notices`] until its 24 hours
/// end.
async fn record_removal_notice(
    state: &crate::server::AppState,
    notice_id: &str,
    recipient: &Vid,
    thread_id: &str,
    payload: &serde_json::Value,
) -> Result<vta_hcp::model::RemovalNoticeDelivery, String> {
    let now = std::time::SystemTime::now();
    let gives_up_at = now
        .checked_add(vta_hcp::management_client::REMOVAL_NOTICE_DELIVER_FOR)
        .ok_or("delivery window out of range")?;
    let delivery = vta_hcp::model::RemovalNoticeDelivery::pending(
        notice_id.to_owned(),
        thread_id.to_owned(),
        recipient.clone(),
        now,
        gives_up_at,
        payload.clone(),
    );
    state
        .hcp
        .stores
        .put_removal_notice(&delivery)
        .await
        .map_err(|e| format!("delivery not recorded: {e}"))?;
    Ok(delivery)
}

/// The `hcp/management-client/removal-notice` version a notice with `payload`
/// is sent at: the earliest whose schema carries it. That is 0.1, which every
/// Management Client speaks, unless the payload names a DID longer than 0.1's
/// 2,048 characters (0.2: 4,096, trust-tasks-tf #1543; 0.3: 8,192, #1648). A
/// notice is never sent at a version its own payload does not fit: the key
/// would refuse it as malformed, which ends its delivery.
pub(crate) fn removal_notice_type(payload: &serde_json::Value) -> &'static str {
    use vta_sdk::trust_tasks::{
        TASK_HCP_MANAGEMENT_CLIENT_REMOVAL_NOTICE_0_1 as V0_1,
        TASK_HCP_MANAGEMENT_CLIENT_REMOVAL_NOTICE_0_2 as V0_2,
        TASK_HCP_MANAGEMENT_CLIENT_REMOVAL_NOTICE_0_3 as V0_3,
    };
    [V0_1, V0_2]
        .into_iter()
        .find(|uri| {
            vti_specs::schema_index::schema_for(uri)
                .is_some_and(|schema| vta_sdk::schema_cache::check(schema, payload).is_ok())
        })
        .unwrap_or(V0_3)
}

/// Sign an attempt at `delivery` (a fresh document on its `threadId`, its
/// payload unchanged) and hand it to the push engine for the rest of its 24
/// hours. `Ok` is the push id.
async fn queue_removal_notice(
    state: &crate::server::AppState,
    vta_did: Option<&str>,
    delivery: &vta_hcp::model::RemovalNoticeDelivery,
) -> Result<String, String> {
    let Some(vta_did) = vta_did else {
        return Err("no VTA DID".into());
    };
    let now = crate::clock::now();
    let deliver_by = delivery
        .gives_up_at
        .duration_since(now)
        .map_err(|_| "past its 24 hours".to_string())?;
    let mut doc = serde_json::json!({
        "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        "type": removal_notice_type(&delivery.payload),
        "issuer": vta_did,
        "recipient": delivery.recipient.as_str(),
        "issuedAt": crate::clock::rfc3339_secs(now),
        "threadId": delivery.thread_id,
        "payload": delivery.payload,
    });
    if !crate::trust_tasks::sign_outbound_request(state, &mut doc).await {
        return Err("the notice could not be signed".into());
    }
    crate::messaging::push::push_trust_task_until_answered(
        state,
        delivery.recipient.as_str(),
        doc,
        deliver_by,
    )
    .await
    .map_err(|e| e.to_string())
}

/// Queue again every removal notice delivery still owed that no push
/// carries: its first attempt could not be signed or queued. Run on the push
/// engine's sweep, through the same engine, so the engine stays the one
/// retry owner, as [`crate::trust_tasks::hcp::requeue_notices`] does for
/// `hcp/grants/revoked`. One that fails again is tried on the next pass
/// until its 24 hours end.
pub(crate) async fn requeue_removal_notices(state: &crate::server::AppState) {
    let in_flight = match vti_common::trust_task_push::unsettled_threads(
        &state.trust_task_pushes_ks,
    )
    .await
    {
        Ok(threads) => threads,
        Err(e) => {
            tracing::warn!(error = %e, "push records not read; hcp removal notices not re-queued");
            return;
        }
    };
    let unsent = match vta_hcp::management_client::unsent_removal_notices(
        &state.hcp.stores,
        std::time::SystemTime::now(),
        |thread| in_flight.contains(thread),
    )
    .await
    {
        Ok(unsent) => unsent,
        Err(e) => {
            tracing::warn!(error = %e, "hcp removal notices not read; none re-queued");
            return;
        }
    };
    if unsent.is_empty() {
        return;
    }
    let vta_did = state.config.read().await.vta_did.clone();
    for delivery in unsent {
        match queue_removal_notice(state, vta_did.as_deref(), &delivery).await {
            Ok(push) => tracing::info!(
                notice = %delivery.notice_id,
                push = %push,
                "hcp removal notice re-queued"
            ),
            // Logged at debug: it is tried every pass while it is owed.
            Err(e) => tracing::debug!(
                notice = %delivery.notice_id,
                error = %e,
                "hcp removal notice still not queued"
            ),
        }
    }
}

/// For the push engine ([`vti_common::trust_task_push::PushReissuer::still_owed`]):
/// `Some` for a removal notice, owed while its delivery is pending and inside
/// its 24 hours; `None` for any other document. A store fault keeps it going.
pub(crate) async fn removal_notice_still_owed(
    state: &crate::server::AppState,
    document: &serde_json::Value,
) -> Option<bool> {
    let ty = document.get("type").and_then(serde_json::Value::as_str)?;
    let bare = ty.strip_suffix("#request").unwrap_or(ty);
    if bare != vta_sdk::trust_tasks::TASK_HCP_MANAGEMENT_CLIENT_REMOVAL_NOTICE_0_1
        && bare != vta_sdk::trust_tasks::TASK_HCP_MANAGEMENT_CLIENT_REMOVAL_NOTICE_0_2
        && bare != vta_sdk::trust_tasks::TASK_HCP_MANAGEMENT_CLIENT_REMOVAL_NOTICE_0_3
    {
        return None;
    }
    let thread = document
        .get("threadId")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default();
    Some(
        match vta_hcp::management_client::removal_notice_owed(
            &state.hcp.stores,
            thread,
            std::time::SystemTime::now(),
        )
        .await
        {
            Ok(owed) => owed,
            Err(e) => {
                tracing::warn!(error = %e, "hcp removal notice state not read");
                true
            }
        },
    )
}

/// A key's acknowledgement of the removal notice on `thread`, from the
/// transport-authenticated `sender`: ends delivery to it.
pub(crate) async fn removal_notice_acknowledged(
    state: &crate::server::AppState,
    sender: &Vid,
    thread: &str,
) {
    if let Err(e) =
        vta_hcp::management_client::removal_notice_answered(&state.hcp.stores, thread, sender, true)
            .await
    {
        tracing::warn!(error = %e, "hcp removal notice acknowledgement not recorded");
    }
}

/// A `trust-task-error` on `thread`: `None` when no removal notice went on
/// it; else `Some(true)`, consumed. A non-retryable error that the key it
/// went to signed ends delivery to that key; a retryable one, or one without
/// that key's proof, leaves it to the push engine, until its 24 hours end.
pub(crate) async fn removal_notice_error(
    state: &crate::server::AppState,
    sender: &str,
    thread: &str,
    doc: &serde_json::Value,
) -> Option<bool> {
    let delivery = match state.hcp.stores.removal_notice(thread).await {
        Ok(Some(delivery)) => delivery,
        _ => return None,
    };
    let retryable = doc
        .pointer("/payload/retryable")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let code = doc
        .pointer("/payload/code")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default();
    if retryable || code == "unavailable" {
        tracing::info!(code, "a key asked for the hcp removal notice to be retried");
        return Some(true);
    }
    if delivery.recipient.as_str() == sender
        && !crate::trust_tasks::error_is_proven(state, sender, doc).await
    {
        return Some(true);
    }
    if let Err(e) = vta_hcp::management_client::removal_notice_answered(
        &state.hcp.stores,
        thread,
        &Vid::new(sender),
        false,
    )
    .await
    {
        tracing::warn!(error = %e, "hcp removal notice refusal not recorded");
    }
    Some(true)
}

/// Run [`sweep_holds`] every [`HOLD_SWEEP_INTERVAL`] for the life of the
/// process. Spawned once at startup, off the startup path, and ended at
/// shutdown (`server::run`).
pub async fn sweep_loop(state: crate::server::AppState) {
    let mut tick = tokio::time::interval(HOLD_SWEEP_INTERVAL);
    loop {
        tick.tick().await;
        sweep_holds(&state).await;
    }
}

/// The HCP stores with the one store holding the entries
/// (`operations::hcp_one_store`; design hcp-memory-one-store.md §8): every
/// path that reads or writes entries opens them this way, the restore's
/// included, so none reads `hcp_entries` alone.
pub fn one_store_stores<F>(
    open: &F,
    memory_locks: crate::operations::app_state::NamespaceLocks,
) -> Result<HcpStores, AppError>
where
    F: Fn(&str) -> Result<KeyspaceHandle, AppError>,
{
    let stores = HcpStores::open_with(open).map_err(hcp_to_app)?;
    let memory = open(crate::keyspaces::MEMORY)?;
    let backend = crate::operations::hcp_one_store::OneStore::new(memory, memory_locks, &stores);
    Ok(stores.with_entry_backend(Arc::new(backend)))
}

/// The one store over `state`'s memory keyspace.
pub fn one_store(state: &crate::server::AppState) -> crate::operations::hcp_one_store::OneStore {
    crate::operations::hcp_one_store::OneStore::new(
        state.memory_ks.clone(),
        state.memory_locks.clone(),
        &state.hcp.stores,
    )
}

fn hcp_to_app(e: HcpError) -> AppError {
    AppError::Internal(format!("hcp: {e}"))
}

/// The admins in `acl_ks` unrestricted in scope (through `act_scope()`, never
/// an empty context list) and unexpired: the candidates for the person's
/// Management Client (the suite's `hcp/management-client/set`, Definitions).
pub(crate) async fn management_candidates_in(
    acl_ks: &KeyspaceHandle,
) -> Result<Vec<Vid>, HcpError> {
    let now = u64::try_from(crate::clock::now_secs()).unwrap_or(0);
    let entries = crate::acl::list_acl_entries(acl_ks)
        .await
        .map_err(|e| HcpError::Internal(format!("acl: {e}")))?;
    let mut candidates: Vec<Vid> = Vec::new();
    for e in entries {
        if e.role == crate::acl::Role::Admin
            && e.act_scope().is_unrestricted()
            && vti_common::acl::entry_stands(acl_ks, &e, now).await
        {
            candidates.push(Vid::new(e.did));
        }
    }
    candidates.sort();
    candidates.dedup();
    Ok(candidates)
}

/// Held from reading the candidates in the ACL to writing the Management
/// Client list they decide. A rotation moves the ACL entry and then the list
/// ([`ListWrite::candidates`]): between the two, another writer that had read
/// the candidates before the move would take the new key for one that is no
/// longer an administrator, and drop it.
pub(crate) struct ListWrite {
    _held: tokio::sync::MutexGuard<'static, ()>,
}

impl ListWrite {
    pub(crate) async fn begin() -> Self {
        static LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
        Self {
            _held: LOCK.lock().await,
        }
    }

    /// The candidates for the person's Management Client, once the stored list
    /// follows every listed key whose holder has rotated it (VTI-CLT-025;
    /// `vta_hcp::management_client::follow_rotation`). Every path that writes
    /// the list reads them here, so a rotated key is followed and not dropped,
    /// also where the process ended between the ACL's move and the list's. An
    /// error is returned, and the caller then drops nothing.
    pub(crate) async fn candidates(
        &self,
        state: &crate::server::AppState,
    ) -> Result<Vec<Vid>, HcpError> {
        let configured = state.config.read().await.hcp.management_client.clone();
        // Each round that goes on has followed a rotation, and an entry
        // rotates twice in ten minutes at most.
        for _ in 0..=2 * vta_hcp::management_client::MAX_KEYS {
            let candidates = crate::trust_tasks::hcp::management_candidates(state).await?;
            if configured.is_some() || !follow_one_rotation(state, &candidates).await? {
                return Ok(candidates);
            }
        }
        Err(HcpError::Internal(
            "the HCP Management Client's keys kept rotating".into(),
        ))
    }
}

/// Follow the rotation of the first listed key that is not in `candidates` and
/// has one the list can follow; whether there was one.
async fn follow_one_rotation(
    state: &crate::server::AppState,
    candidates: &[Vid],
) -> Result<bool, HcpError> {
    let Some(stored) = state.hcp.stores.management_client_for_update().await? else {
        return Ok(false);
    };
    for key in &stored.record.keys {
        if candidates.contains(&key.did) {
            continue;
        }
        let Some(to) = crate::trust_tasks::hcp::rotated_to(state, &key.did).await? else {
            continue;
        };
        // Read after the move, so that they have the new DID.
        let now = crate::trust_tasks::hcp::management_candidates(state).await?;
        let followed = vta_hcp::management_client::follow_rotation(
            &state.hcp.stores,
            &state.audit_sink,
            None,
            &now,
            &key.did,
            &to,
            crate::clock::now(),
        )
        .await?;
        if let Some(events) = followed {
            notify_removal_events(state, &events).await;
            return Ok(true);
        }
    }
    Ok(false)
}

/// After `acl/swap-key` moved `from`'s entry to `to`: the Management Client
/// list follows. Best effort, since the entry has moved: what fails here is
/// done by the next writer of the list, the sweep's pass at the latest
/// ([`ListWrite::candidates`]). `[hcp] management_client` is the operator's to
/// change (VTI-HCP-023), so one that names `from` is only reported.
pub(crate) async fn after_rotation(state: &crate::server::AppState, from: &str, to: &str) {
    let configured = state.config.read().await.hcp.management_client.clone();
    if configured.as_deref() == Some(from) {
        tracing::warn!(
            from,
            to,
            "[hcp] management_client names a key that has rotated: HCP requests reach nobody \
             until the configuration names its new DID"
        );
    }
    if let Err(e) = ListWrite::begin().await.candidates(state).await {
        tracing::warn!(error = %e, "the hcp management-client list has not followed a key swap; retrying next pass");
    }
}

/// Whether `did` is a key on the Management Client list in effect (`config`,
/// `store` or `soleAdmin`), chosen from `configured` (`[hcp]
/// management_client`), the stored list and the candidates in `acl_ks`. Read
/// only: no stale key is dropped. An error resolving the list is returned, so
/// a caller fails closed; with no list in effect, no key is listed.
pub(crate) async fn is_management_key_in(
    stores: &HcpStores,
    configured: Option<&str>,
    acl_ks: &KeyspaceHandle,
    did: &str,
) -> Result<bool, HcpError> {
    let candidates = management_candidates_in(acl_ks).await?;
    Ok(
        vta_hcp::management_client::resolve(stores, configured, &candidates)
            .await?
            .lists(&Vid::new(did)),
    )
}

/// Rebuild the HCP read index from the restored audit chain (the index is
/// never backed up). Run by the restore before its stage is dropped, so a crash
/// re-runs it.
pub async fn rebuild_index_after_restore<F>(open: F) -> Result<usize, AppError>
where
    F: Fn(&str) -> Result<KeyspaceHandle, AppError>,
{
    let audit = open(crate::keyspaces::AUDIT)?;
    let stores = HcpStores::open_with(open).map_err(hcp_to_app)?;
    vta_hcp::events::rebuild_index(&audit, &stores)
        .await
        .map_err(hcp_to_app)
}

/// End every grant the restore brought back live
/// ([`vta_hcp::revoke::end_restored_grants`]), so a revocation made after the
/// backup was taken cannot come back undone. Run by the restore before its
/// stage is dropped, so a crash re-runs it; idempotent.
pub async fn end_grants_after_restore<F>(open: F) -> Result<usize, AppError>
where
    F: Fn(&str) -> Result<KeyspaceHandle, AppError>,
{
    let stores = HcpStores::open_with(open).map_err(hcp_to_app)?;
    let ended = vta_hcp::revoke::end_restored_grants(&stores, std::time::SystemTime::now())
        .await
        .map_err(hcp_to_app)?;
    if ended > 0 {
        tracing::info!(
            ended,
            "hcp: the restore ended every live grant; clients must ask again"
        );
    }
    Ok(ended)
}

/// The `bootstrap` row that carries the ids of hard-deleted HCP entries across
/// a restore's wipe. `bootstrap` is the one keyspace a restore never wipes, so
/// a crash after the wipe re-runs the restore with the ids still in hand.
const ERASED_CARRY: &str = "hcp:erased-carry";

/// The `bootstrap` row that carries the one store's hard-delete markers with
/// their addresses (`hcp_one_store::ErasedMarker`) across the wipe, so the
/// restore can empty an item a backup taken before the delete still holds
/// (design hcp-memory-one-store.md §10 item 19). Dropped with the carry.
const ERASED_MARKER_CARRY: &str = "hcp:erased-marker-carry";

/// The one store over the keyspaces `open` names, for the restore's passes.
fn restore_one_store<F>(open: &F) -> Result<crate::operations::hcp_one_store::OneStore, AppError>
where
    F: Fn(&str) -> Result<KeyspaceHandle, AppError>,
{
    let stores = HcpStores::open_with(open).map_err(hcp_to_app)?;
    Ok(crate::operations::hcp_one_store::OneStore::new(
        open(crate::keyspaces::MEMORY)?,
        crate::operations::app_state::NamespaceLocks::default(),
        &stores,
    ))
}

/// Before a restore wipes the store: carry the ids of every entry a hard delete
/// erased here into `bootstrap` (hcp.md §10, HCP 5.4.2), so a backup taken
/// before the delete cannot bring the entry back. Ids only, never content; the
/// markers' keys are never encrypted, so a store sealed under the previous
/// storage key is read too. Merged with any carry an interrupted restore left.
pub async fn carry_erased_across_restore<F>(
    open: F,
    bootstrap: &KeyspaceHandle,
) -> Result<usize, AppError>
where
    F: Fn(&str) -> Result<KeyspaceHandle, AppError>,
{
    let stores = one_store_stores(
        &open,
        crate::operations::app_state::NamespaceLocks::default(),
    )?;
    let mut ids: Vec<String> = bootstrap
        .get::<Vec<String>>(ERASED_CARRY)
        .await?
        .unwrap_or_default();
    for id in stores.erased_ids().await.map_err(hcp_to_app)? {
        let id = id.as_str().to_owned();
        if !ids.contains(&id) {
            ids.push(id);
        }
    }
    if !ids.is_empty() {
        bootstrap.insert(ERASED_CARRY, &ids).await?;
    }
    // The markers' addresses, where this store's values can still be read
    // (a store sealed under another storage key cannot: then the ids alone
    // are carried, and the restored markers' own addresses apply).
    let mut markers: Vec<(String, crate::operations::hcp_one_store::ErasedMarker)> = bootstrap
        .get(ERASED_MARKER_CARRY)
        .await?
        .unwrap_or_default();
    match restore_one_store(&open)?.erased_markers().await {
        Ok(held) => {
            for (id, m) in held {
                if m.address_known() && !markers.iter().any(|(i, _)| i == id.as_str()) {
                    markers.push((id.as_str().to_owned(), m));
                }
            }
        }
        Err(e) => tracing::warn!(
            error = %e,
            "hcp: the erased entries' addresses could not be read before the restore; their ids are carried"
        ),
    }
    if !markers.is_empty() {
        bootstrap.insert(ERASED_MARKER_CARRY, &markers).await?;
    }
    Ok(ids.len())
}

/// After the restored rows are written: erase again every entry the carry or
/// the restored markers name ([`vta_hcp::store::HcpStores::erase_restored`]).
/// Run before the stage is dropped, so a crash re-runs it; idempotent.
pub async fn erase_entries_after_restore<F>(
    open: F,
    bootstrap: &KeyspaceHandle,
) -> Result<usize, AppError>
where
    F: Fn(&str) -> Result<KeyspaceHandle, AppError>,
{
    let stores = one_store_stores(
        &open,
        crate::operations::app_state::NamespaceLocks::default(),
    )?;
    let mut ids: Vec<EntryId> = bootstrap
        .get::<Vec<String>>(ERASED_CARRY)
        .await?
        .unwrap_or_default()
        .into_iter()
        .map(EntryId::new)
        .collect();
    for id in stores.erased_ids().await.map_err(hcp_to_app)? {
        if !ids.contains(&id) {
            ids.push(id);
        }
    }
    let mut dropped = stores.erase_restored(&ids).await.map_err(hcp_to_app)?;
    // An item a backup taken before the delete (or before the item became an
    // entry) still holds at the erased address: emptied before materializing
    // could make it an entry again.
    let one = restore_one_store(&open)?;
    let mut markers: Vec<(EntryId, crate::operations::hcp_one_store::ErasedMarker)> = bootstrap
        .get::<Vec<(String, crate::operations::hcp_one_store::ErasedMarker)>>(ERASED_MARKER_CARRY)
        .await?
        .unwrap_or_default()
        .into_iter()
        .map(|(id, m)| (EntryId::new(id), m))
        .collect();
    markers.extend(one.erased_markers().await.map_err(hcp_to_app)?);
    dropped += one.erase_addresses(&markers).await.map_err(hcp_to_app)?;
    if dropped > 0 {
        tracing::info!(
            dropped,
            "hcp: the restore brought back entries a hard delete had erased; erased again"
        );
    }
    Ok(dropped)
}

/// Drop the carry once the restore is finished.
pub async fn clear_erased_carry(bootstrap: &KeyspaceHandle) -> Result<(), AppError> {
    bootstrap.remove(ERASED_CARRY).await?;
    bootstrap.remove(ERASED_MARKER_CARRY).await
}

/// A live memory item of the person's HCP context, as HCP will see it
/// (`docs/05-design-notes/hcp-memory-one-store.md` §4.2, §5): its category
/// from the person's prefix map and who stated it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContextItem {
    /// The source context.
    pub context_id: String,
    /// The memory key.
    pub key: String,
    /// The memory version.
    pub version: u64,
    /// The category the prefix map gives it.
    pub category: String,
    /// The recorded writer of this version, `None` when unknown.
    pub writer: Option<String>,
    /// Who stated it, judged against the Management Client in effect.
    pub provenance: vta_hcp::context_sources::Provenance,
}

impl ContextItem {
    /// Whether HCP may disclose it before the Memory Manager profile (H3):
    /// only what the person stated (design §5); every other writer's, and an
    /// unknown writer's, is withheld.
    #[must_use]
    pub fn disclosable(&self) -> bool {
        self.provenance == vta_hcp::context_sources::Provenance::PersonDeclared
    }
}

/// Every live memory item that is an HCP entry under the setting in effect,
/// classified (longest prefix; excluded and provider-excluded prefixes, such
/// as `credential/`, left out) and attributed to its recorded writer, whose
/// provenance the Management Client key history decides at the version's
/// write time (`vta_hcp::context_sources::provenance`; `unstored` is the key
/// in effect when no list is stored, from `config` or as the sole admin). Nothing
/// is read from a context that is not a source, so a context that left the
/// setting is invisible here and back as it was once set again.
///
/// This is the classification step of the one store (design §9 phase 2);
/// the sidecar that records a category at creation, and HCP's query, get and
/// export reading from items, build on it.
pub async fn context_items(
    memory_ks: &KeyspaceHandle,
    stores: &HcpStores,
    unstored: Option<&str>,
) -> Result<Vec<ContextItem>, HcpError> {
    use vta_hcp::context_sources::{classify, provenance};
    let Some(setting) = stores.context_sources().await? else {
        return Ok(Vec::new());
    };
    let history = vta_hcp::management_client::key_history(stores).await?;
    let internal =
        |e: crate::operations::app_state::AppStateError| HcpError::Internal(format!("memory: {e}"));
    let mut out = Vec::new();
    for source in &setting.sources {
        let mut cursor: Option<String> = None;
        loop {
            let page = crate::operations::memory::list(
                memory_ks,
                &source.context_id,
                None,
                None,
                false,
                Some(false),
                Some(500),
                cursor.as_deref(),
                None,
            )
            .await
            .map_err(internal)?;
            let entries: Vec<_> = page
                .records
                .iter()
                .filter_map(|r| {
                    classify(&setting.sources, &source.context_id, &r.key).map(|c| {
                        let at = affinidi_time::parse_rfc3339(&r.updated_at).ok();
                        (r.key.as_str(), r.version, c.to_owned(), at)
                    })
                })
                .collect();
            let asked: Vec<(&str, u64)> = entries.iter().map(|(k, v, _, _)| (*k, *v)).collect();
            let writers = crate::operations::memory::writers(memory_ks, &source.context_id, &asked)
                .await
                .map_err(internal)?;
            for ((key, version, category, at), writer) in entries.into_iter().zip(writers) {
                out.push(ContextItem {
                    context_id: source.context_id.clone(),
                    key: key.to_owned(),
                    version,
                    category,
                    provenance: provenance(writer.as_deref(), at, &history, unstored),
                    writer,
                });
            }
            match page.cursor {
                Some(next) if page.truncated => cursor = Some(next),
                _ => break,
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Mem(Vec<u8>);
    impl SeedStore for Mem {
        fn get(
            &self,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<Option<Vec<u8>>, AppError>> + Send + '_>,
        > {
            let s = self.0.clone();
            Box::pin(async move { Ok(Some(s)) })
        }
        fn set(
            &self,
            _: &[u8],
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), AppError>> + Send + '_>>
        {
            Box::pin(async { Ok(()) })
        }
    }

    fn keys(seed: u8) -> (tempfile::TempDir, CustodyHcpKeys) {
        let dir = tempfile::tempdir().unwrap();
        let store = vti_common::store::test_fixture::open_with_keyspaces(
            dir.path(),
            &[crate::keyspaces::KEYS],
        )
        .unwrap()
        .with_layouts(crate::keyspaces::layouts::LAYOUTS);
        let ks = store.keyspace(crate::keyspaces::KEYS).unwrap();
        (dir, CustodyHcpKeys::new(ks, Arc::new(Mem(vec![seed; 32]))))
    }

    /// hcp.md §3, §11 decision 2: `subject.id` is pairwise per client, stable
    /// for a seed, and a `ref` is grant-scoped; both come through key custody.
    #[tokio::test]
    async fn hcp_3_subject_id_is_pairwise_and_ref_is_grant_scoped() {
        let (_d, k) = keys(3);
        let a = Vid::new("did:key:z6MkA");
        let b = Vid::new("did:key:z6MkB");
        let sa = k.pairwise_subject_id(&a).await.unwrap();
        assert_eq!(sa, k.pairwise_subject_id(&a).await.unwrap());
        assert_ne!(sa, k.pairwise_subject_id(&b).await.unwrap());
        let (_d2, other_seed) = keys(4);
        assert_ne!(sa, other_seed.pairwise_subject_id(&a).await.unwrap());

        let e = EntryId::new("urn:uuid:00000000-0000-4000-8000-000000000001");
        let g1 = GrantId::mint();
        let g2 = GrantId::mint();
        let r1 = k.disclosure_ref(&g1, &e).await.unwrap();
        assert_eq!(r1, k.disclosure_ref(&g1, &e).await.unwrap());
        assert_ne!(r1, k.disclosure_ref(&g2, &e).await.unwrap());
        assert!(!sa.contains(&r1));
    }
    /// `[hcp] election_window_secs` and `renewal_horizon_days`: unset keep the
    /// provider's defaults, in range they are used, and out of range (or
    /// overflowing) refuse to start, never clamped.
    #[test]
    fn hcp_c9_election_window_and_renewal_horizon_are_configurable_within_bounds() {
        let mut config = crate::config::HcpConfig::default();
        let p = policy_from(&config, None).unwrap();
        assert_eq!(p.election_window, vta_hcp::policy::DEFAULT_ELECTION_WINDOW);
        assert_eq!(p.renewal_horizon, vta_hcp::policy::DEFAULT_RENEWAL_HORIZON);

        config.election_window_secs = Some(900);
        config.renewal_horizon_days = Some(90);
        let p = policy_from(&config, None).unwrap();
        assert_eq!(p.election_window, std::time::Duration::from_secs(900));
        assert_eq!(
            p.renewal_horizon(),
            std::time::Duration::from_secs(90 * 86_400)
        );

        for secs in [0, 59, 3601, u64::MAX] {
            config.election_window_secs = Some(secs);
            config.renewal_horizon_days = None;
            let err = policy_from(&config, None).unwrap_err().to_string();
            assert!(err.contains("election_window_secs"), "{secs}: {err}");
        }
        config.election_window_secs = None;
        for days in [0, 366, u64::MAX] {
            config.renewal_horizon_days = Some(days);
            let err = policy_from(&config, None).unwrap_err().to_string();
            assert!(err.contains("renewal_horizon_days"), "{days}: {err}");
        }
    }

    /// `[hcp] max_entries_per_client`: unset is 10000, in range it is used,
    /// and out of range refuses to start, never clamped.
    #[test]
    fn the_per_client_entry_cap_is_configurable_within_bounds() {
        let mut config = crate::config::HcpConfig::default();
        let p = policy_from(&config, None).unwrap();
        assert_eq!(
            p.max_entries_per_client(),
            vta_hcp::policy::DEFAULT_MAX_ENTRIES_PER_CLIENT
        );
        assert_eq!(p.max_entries_per_client(), 10_000);
        for max in [1, 250, 1_000_000] {
            config.max_entries_per_client = Some(max);
            assert_eq!(
                policy_from(&config, None).unwrap().max_entries_per_client(),
                max
            );
        }
        for max in [0, 1_000_001, u64::MAX] {
            config.max_entries_per_client = Some(max);
            let err = policy_from(&config, None).unwrap_err().to_string();
            assert!(err.contains("max_entries_per_client"), "{max}: {err}");
        }
    }

    /// `[hcp] credential_status_interval_secs` (HCP 14.7): unset is one hour,
    /// in range it is used, and out of range refuses to start (HCP 14.7 caps
    /// it at 24 hours), never clamped.
    #[test]
    fn hcp_14_7_credential_status_interval_is_configurable_within_bounds() {
        let mut config = crate::config::HcpConfig::default();
        let p = policy_from(&config, None).unwrap();
        assert_eq!(
            p.credential_status_interval(),
            vta_hcp::policy::DEFAULT_CREDENTIAL_STATUS_INTERVAL
        );
        config.credential_status_interval_secs = Some(900);
        let p = policy_from(&config, None).unwrap();
        assert_eq!(
            p.credential_status_interval(),
            std::time::Duration::from_secs(900)
        );
        for secs in [0, 59, 86_401, u64::MAX] {
            config.credential_status_interval_secs = Some(secs);
            let err = policy_from(&config, None).unwrap_err().to_string();
            assert!(
                err.contains("credential_status_interval_secs"),
                "{secs}: {err}"
            );
        }
    }
}
