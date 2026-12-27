//! The payments client against the real router: `vta_sdk::client::payments`
//! (what `pnm payments` calls) driving a mock VTA with the simulated rail and
//! seller, over a real socket. See `client_round_trip.rs` for why a test of
//! both real halves exists.
#![cfg(feature = "payments")]

use serde_json::{Value, json};
use vta_sdk::client::VtaClient;
use vta_sdk::error::VtaError;
use vta_sdk::specs::affinidi::payments as pay;
use vta_test_support::MockVta;
use vti_common::acl::{Capability, list_acl_entries, store_acl_entry};

const TARGET: &str = "https://seller.example/forecast";

fn wire<T: serde::de::DeserializeOwned>(value: Value) -> T {
    serde_json::from_value(value).expect("a request its schema takes")
}

fn json_of<T: serde::Serialize>(value: &T) -> Value {
    serde_json::to_value(value).unwrap()
}

fn limits() -> Value {
    json!({"lines": [{
        "currency": "USD", "perPayment": 5_000,
        "day": {"amount": 10_000, "count": 10},
        "week": {"amount": 50_000, "count": 40},
        "month": {"amount": 100_000, "count": 120},
    }]})
}

/// An owner and an agent, each holding the payment capabilities by name (no
/// role implies one), in a VTA with the context `home`.
async fn parties(mock: &MockVta) -> (VtaClient, VtaClient, String) {
    vta_support::contexts::create_context(&mock.ctx.contexts_ks, "home", "Home")
        .await
        .unwrap();
    // The simulated seller sells only what a test prices.
    mock.ctx
        .state
        .payments
        .simulated_seller
        .as_ref()
        .expect("a test VTA runs the simulated seller")
        .set_price(
            TARGET,
            vta_payments::money::Money::new(
                1_250,
                vta_payments::money::Currency::new("USD").unwrap(),
            ),
            "one forecast",
        );
    let owner = mock
        .signing_client(0x51, "admin", vec!["home".into()])
        .await;
    let agent = mock
        .signing_client(0x52, "application", vec!["home".into()])
        .await;
    let mut agent_did = String::new();
    for mut entry in list_acl_entries(&mock.ctx.acl_ks).await.unwrap() {
        entry.capabilities = if entry.role == vti_common::acl::Role::Admin {
            vec![
                Capability::PaymentInstrumentRead,
                Capability::PaymentInstrumentManage,
                Capability::PaymentPolicyManage,
                Capability::PaymentPay,
                Capability::PaymentHistoryRead,
            ]
        } else {
            agent_did = entry.did.clone();
            vec![
                Capability::PaymentInstrumentRead,
                Capability::PaymentRequest,
            ]
        };
        store_acl_entry(&mock.ctx.acl_ks, &entry).await.unwrap();
    }
    (owner, agent, agent_did)
}

#[tokio::test]
async fn an_owner_enrols_and_an_agent_pays_through_the_real_client() {
    let mock = MockVta::start().await;
    let (owner, agent, agent_did) = parties(&mock).await;

    let providers = owner
        .payments_providers_status(&wire(json!({})))
        .await
        .expect("providers/status round-trips");
    let providers = json_of(&providers);
    let rail = providers["rails"][0]["rail"]
        .as_str()
        .unwrap_or_else(|| panic!("a rail: {providers:#}"))
        .to_owned();

    let enrolled = owner
        .payments_instruments_enrol(&wire(json!({
            "label": "Everyday card", "railId": rail,
            "scope": {"kind": "contextTree", "path": "home"}, "policy": limits(),
        })))
        .await
        .expect("enrol round-trips");
    let enrolled = json_of(&enrolled);
    let card = enrolled["instrument"]["instrumentId"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(enrolled["instrument"]["label"], "Everyday card");

    // `payments/instruments/authorize`, what `pnm payments cards authorize`
    // sends: the owner's alone, and a card waiting for no link is answered as
    // it stands.
    let returned: pay::instruments::authorize::v0_1::Payload = wire(json!({
        "instrumentId": card, "state": "kT9xQ2mV7pL4sR8wZ1nB5cD3", "code": "c_1",
    }));
    let stands = json_of(
        &owner
            .payments_instruments_authorize(&returned)
            .await
            .expect("authorize round-trips"),
    );
    assert_eq!(stands["instrument"]["status"], "active", "{stands:#}");
    assert!(
        agent
            .payments_instruments_authorize(&returned)
            .await
            .is_err(),
        "nobody but the owner hands one in"
    );

    owner
        .payments_mandates_create(&wire(json!({
            "instrumentId": card, "agent": agent_did,
            "terms": {
                "kind": "open", "notAfter": "2099-01-01T00:00:00Z",
                "policy": limits(), "sellers": {"kind": "anyVerified"},
            },
        })))
        .await
        .expect("mandates/create round-trips");

    // The agent sees the card and pays with it.
    let seen = json_of(
        &agent
            .payments_instruments_list(&wire(json!({})))
            .await
            .unwrap(),
    );
    assert_eq!(
        seen["instruments"][0]["instrumentId"],
        card.as_str(),
        "{seen:#}"
    );
    let pay_request: pay::pay::v0_1::Payload = wire(json!({
        "reference": "order-1", "instrumentId": card, "context": "home", "target": TARGET,
    }));
    let paid = json_of(
        &agent
            .payments_pay(&pay_request)
            .await
            .expect("pay round-trips"),
    );
    assert_eq!(paid["next"], "paid", "{paid:#}");
    assert_eq!(paid["payment"]["state"], "captured");
    // The same reference again is the same payment, not a second one.
    let again = json_of(&agent.payments_pay(&pay_request).await.unwrap());
    assert_eq!(again["payment"]["state"], "captured");

    let by_card = || json!({"instrumentId": card});
    let usage = owner
        .payments_budget_usage(&wire(json!({"instrumentId": card, "currency": "USD"})))
        .await
        .unwrap();
    assert_eq!(
        json_of(&usage)["day"]["countUsed"],
        1,
        "one payment, counted once"
    );
    let history = json_of(
        &owner
            .payments_transactions_list(&wire(by_card()))
            .await
            .unwrap(),
    );
    assert_eq!(
        history["payments"].as_array().map(Vec::len),
        Some(1),
        "{history:#}"
    );

    // A declared refusal reaches the caller as its code, which the CLI matches on.
    let refused = agent
        .payments_unfreeze(&wire(by_card()))
        .await
        .expect_err("an agent never unfreezes");
    assert!(
        matches!(refused, VtaError::Forbidden(_) | VtaError::Rejected { .. }),
        "{refused:?}"
    );
    let missing = owner
        .payments_status(&wire(
            json!({"instrumentId": card, "reference": "no-such-order"}),
        ))
        .await
        .expect_err("no such payment");
    assert!(
        matches!(&missing, VtaError::Rejected { code, .. } if code == "payments:paymentNotFound"),
        "{missing:?}"
    );
}
