//! Who is sent the delivery receipts it asks for (VTI-TRN-061).
//!
//! Since `affinidi-messaging-delivery` 0.4 a service built
//! `MessagingService::with_receipts` sends no receipt until the node installs a
//! [`ReceiptPolicy`]: being authenticated by the transport does not, by itself,
//! entitle a sender to learn when this VTA is online. [`VtaReceiptPolicy`] is
//! this VTA's, installed on every messaging service it runs (the main session,
//! the collector's persona sessions, the watch addresses and the transient
//! handshake).
//!
//! A sender has standing when it holds a live access control entry here (the
//! rule sign-in uses, so a disabled or wiped device has none), or is a party the
//! principal holds a relationship with of the kind VTI-NTF-030 counts: a
//! membership or relationship credential in force, in any trust context, or a
//! DID the principal named in `[notifications] accept_from`. `accept_any` is
//! **not** standing here: it would give every sender a receipt, which
//! VTI-TRN-061 forbids.
//!
//! The work is charged to the operation budget (VTI-TRN-029): the credential
//! lookup for a sender the access control list does not know to the bound of
//! senders without standing, and the receipt itself to the sender's own share.
//! A bound that refuses declines the receipt, which VTI-TRN-061 permits.

use affinidi_messaging_delivery::{RECEIPT_TASK_TYPE, ReceiptPolicy};
use vta_sdk::notifications::identity;
use vti_trust_task_server::budget::Caller;

use crate::server::AppState;

/// This VTA's receipt policy (VTI-TRN-061). Cheap to clone: it holds the
/// shared state.
#[derive(Clone)]
pub struct VtaReceiptPolicy {
    state: AppState,
}

impl VtaReceiptPolicy {
    /// The policy over `state`'s access control list, credentials and budget.
    pub fn new(state: AppState) -> Self {
        Self { state }
    }

    /// The policy as the delivery layer takes it.
    pub fn shared(state: &AppState) -> std::sync::Arc<dyn ReceiptPolicy> {
        std::sync::Arc::new(Self::new(state.clone()))
    }
}

/// Whether `sender` has standing for a receipt (VTI-TRN-061). A store failure
/// is no standing: a receipt is a courtesy, never owed.
pub async fn receipt_standing(state: &AppState, sender: &str) -> bool {
    let party = identity(sender);
    if crate::operations::notifications::holds_live_acl_entry(state, &party).await {
        return true;
    }
    // The lookups below read the credential store for a sender the access
    // control list does not know: charged to the bound of senders without
    // standing first, so a stranger cannot spend the VTA's reads for nothing.
    if state
        .operation_budget
        .charge(Caller::Unauthenticated, RECEIPT_TASK_TYPE)
        .is_err()
    {
        return false;
    }
    {
        let config = state.config.read().await;
        if config
            .notifications
            .accept_from
            .iter()
            .any(|d| identity(d) == party)
        {
            return true;
        }
    }
    match crate::operations::notifications::credential_standing(state, &party, None).await {
        Ok(standing) => standing.is_some(),
        Err(e) => {
            tracing::warn!(error = %e, "receipt standing lookup failed; no receipt (VTI-TRN-061)");
            false
        }
    }
}

#[async_trait::async_trait]
impl ReceiptPolicy for VtaReceiptPolicy {
    async fn has_standing(&self, sender: &str) -> bool {
        receipt_standing(&self.state, sender).await
    }

    async fn charge(&self, sender: &str) -> bool {
        let party = identity(sender);
        self.state
            .operation_budget
            .charge(Caller::Client(&party), RECEIPT_TASK_TYPE)
            .is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vti_common::acl::{AclEntry, Role, store_acl_entry};

    const STRANGER: &str = "did:key:z6MkReceiptStranger";
    const CLIENT: &str = "did:key:z6MkReceiptClient";

    #[tokio::test]
    async fn vti_trn_061_a_stranger_has_no_standing() {
        let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
        let policy = VtaReceiptPolicy::new(state);
        assert!(!policy.has_standing(STRANGER).await);
    }

    #[tokio::test]
    async fn vti_trn_061_an_acl_entry_is_standing_and_is_charged_to_its_own_share() {
        let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
        store_acl_entry(
            &state.acl_ks,
            &AclEntry::new(CLIENT, Role::Application, "test"),
        )
        .await
        .unwrap();
        let policy = VtaReceiptPolicy::new(state);
        assert!(policy.has_standing(CLIENT).await);
        assert!(policy.has_standing(&format!("{CLIENT}#key-0")).await);
        assert!(policy.charge(CLIENT).await);
    }

    #[tokio::test]
    async fn vti_trn_061_an_expired_entry_is_no_standing() {
        let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
        store_acl_entry(
            &state.acl_ks,
            &AclEntry::new(CLIENT, Role::Application, "test").with_expires_at(Some(1)),
        )
        .await
        .unwrap();
        assert!(!VtaReceiptPolicy::new(state).has_standing(CLIENT).await);
    }

    #[tokio::test]
    async fn vti_trn_061_accept_any_gives_no_standing() {
        let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
        state.config.write().await.notifications.accept_any = true;
        assert!(!VtaReceiptPolicy::new(state).has_standing(STRANGER).await);
    }

    #[tokio::test]
    async fn vti_trn_061_a_party_the_principal_named_has_standing() {
        let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
        state
            .config
            .write()
            .await
            .notifications
            .accept_from
            .push(STRANGER.to_string());
        assert!(VtaReceiptPolicy::new(state).has_standing(STRANGER).await);
    }
}
