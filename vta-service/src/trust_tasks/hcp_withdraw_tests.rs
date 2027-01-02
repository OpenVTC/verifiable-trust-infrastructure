//! A withdrawal through the spine and the one store: whatever the entry's
//! status, the memory item that holds its content goes too (HCP 5.2.5;
//! hcp-memory-one-store.md §3.4).

use super::*;
use crate::operations::hcp_one_store::vc_fixtures::{credential, signed, vc_write};
use vta_hcp::model::EntryStatus;

/// Leave the VTA's one entry in `status`, as the sweep of credential statuses
/// does (HCP 14.7).
async fn set_status(vta: &Vta, status: EntryStatus) {
    let stores = &vta.state.hcp.stores;
    let id = stores.entries().await.unwrap()[0].id.clone();
    let read = stores.entry_for_update(&id).await.unwrap().unwrap();
    let mut next = read.record.clone();
    next.status = status;
    assert!(stores.replace_entry(&read, &next).await.unwrap());
}

/// `vta/memory` get of `key`, as the person.
async fn memory_get(vta: &Vta, key: &str) -> Value {
    let doc = document(
        vta,
        ADMIN,
        uris::TASK_VTA_MEMORY_GET_0_1,
        json!({ "contextId": "general", "keys": [key] }),
        None,
    );
    didcomm(vta, ADMIN, &doc).await
}

#[tokio::test]
async fn hcp_5_2_5_a_withdrawal_empties_the_memory_item_in_every_status() {
    for (status, by_client) in [
        (EntryStatus::Active, true),
        (EntryStatus::Suspended, true),
        (EntryStatus::Suspended, false),
        (EntryStatus::Revoked, true),
        (EntryStatus::Revoked, false),
    ] {
        let case = format!("{status:?}, by the client: {by_client}");
        let vta = vta().await;
        seed_acl_entry(
            &vta.state.acl_ks,
            &did(AGENT),
            crate::acl::Role::Reader,
            Vec::new(),
        )
        .await;
        let (token, subject) = grant_with_subject(&vta, "urn:uuid:thread-withdraw").await;
        let now = crate::clock::now();
        let cred = signed(credential(AGENT, &subject, "Member", None, now), AGENT, now).await;
        let mut body = vc_write(&cred, &subject);
        body["accessToken"] = json!(token);
        let doc = document(&vta, AGENT, uris::TASK_HCP_ENTRIES_CREATE_0_1, body, None);
        let created = tsp(&vta, AGENT, &doc).await;
        assert!(code(&created).is_none(), "{case}: {created}");
        let id = vta.state.hcp.stores.entries().await.unwrap()[0]
            .id
            .as_str()
            .to_owned();
        let key = format!("hcp/{id}");
        set_status(&vta, status).await;
        assert!(item_live(&vta, &key).await, "{case}");
        let held = memory_get(&vta, &key).await;
        assert!(held.to_string().contains("Member"), "{case}: {held}");

        let reply = if by_client {
            let body = json!({
                "accessToken": token, "ref": created["payload"]["entry"]["ref"], "reason": "gone",
            });
            let doc = document(&vta, AGENT, uris::TASK_HCP_ENTRIES_WITHDRAW_0_1, body, None);
            tsp(&vta, AGENT, &doc).await
        } else {
            let body = json!({ "entryId": id, "reason": "gone" });
            let doc = document(&vta, ADMIN, uris::TASK_HCP_ENTRIES_WITHDRAW_0_2, body, None);
            didcomm(&vta, ADMIN, &doc).await
        };
        assert_eq!(reply["payload"]["status"], "deleted", "{case}: {reply}");

        assert!(!item_live(&vta, &key).await, "{case}");
        let gone = memory_get(&vta, &key).await;
        assert!(!gone.to_string().contains("Member"), "{case}: {gone}");
        let stored = &vta.state.hcp.stores.entries().await.unwrap()[0];
        assert_eq!(stored.status, EntryStatus::Deleted, "{case}");
    }
}

/// A withdrawal recorded earlier that left its entry as it was is carried
/// through once, and the memory item is emptied with it.
#[tokio::test]
async fn hcp_5_2_5_an_earlier_withdrawal_is_carried_through_on_the_sweep() {
    let vta = vta().await;
    assert_eq!(
        code(&memory_put_as(&vta, ADMIN, "user/seat", "Window").await),
        None
    );
    let id = entry_holding(&vta, "Window").await.id;
    let stores = &vta.state.hcp.stores;
    // The withdrawal's event, and the entry and item as they were before it.
    let was = stores.entry_for_update(&id).await.unwrap().unwrap().record;
    let body = json!({ "entryId": id.as_str(), "reason": "gone" });
    let doc = document(&vta, ADMIN, uris::TASK_HCP_ENTRIES_WITHDRAW_0_2, body, None);
    let reply = didcomm(&vta, ADMIN, &doc).await;
    assert_eq!(reply["payload"]["status"], "deleted", "{reply}");
    let later = crate::clock::now() + std::time::Duration::from_secs(120);
    let read = stores.entry_for_update(&id).await.unwrap().unwrap();
    assert!(stores.replace_entry(&read, &was).await.unwrap());
    assert!(entry_holding(&vta, "Window").await.is_active());

    crate::trust_tasks::hcp::carry_through_withdrawals(&vta.state, later).await;
    assert!(!entry_holding(&vta, "Window").await.is_active());
    assert!(!item_live(&vta, "user/seat").await);
}
