//! The `payments/*` tasks end to end: the generated wire types in, the
//! generated wire types out, on the simulated rail and seller.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use std::time::SystemTime;

use crate::engine::EngineConfig;
use crate::model::DeploymentMode;
use crate::money::{Currency, Money};
use crate::rail::Rail;
use crate::service::{
    Caller, Capabilities, Directory, DirectoryError, Payments, ServiceError, actions, codes,
};
use crate::simulated::{SIMULATED_RAIL_ID, SimulatedRail};
use crate::simulated_seller::SimulatedSeller;
use crate::store::PaymentStores;

const OWNER: &str = "did:example:owner";
const AGENT: &str = "did:example:agent";
const OTHER_AGENT: &str = "did:example:other-agent";
const TARGET: &str = "https://seller.example/forecast";

fn now() -> SystemTime {
    crate::time::parse("2026-12-16T12:00:00Z").unwrap()
}

fn everywhere(_: &str) -> bool {
    true
}

fn in_home(context: &str) -> bool {
    context == "home" || context.starts_with("home/")
}

fn nowhere(_: &str) -> bool {
    false
}

fn owner() -> Caller<'static> {
    Caller {
        did: OWNER,
        capabilities: Capabilities {
            instrument_read: true,
            instrument_manage: true,
            policy_manage: true,
            pay: true,
            request: false,
            history_read: true,
            history_export: true,
        },
        acts_in: &everywhere,
        channel: "test",
        co_approvals: 0,
    }
}

fn agent(did: &'static str) -> Caller<'static> {
    Caller {
        did,
        capabilities: Capabilities {
            instrument_read: true,
            request: true,
            ..Capabilities::default()
        },
        acts_in: &in_home,
        channel: "test",
        co_approvals: 0,
    }
}

/// A payload or response as its generated type, from JSON.
fn wire<T: DeserializeOwned>(value: Value) -> T {
    serde_json::from_value(value).unwrap()
}

fn json_of<T: serde::Serialize>(value: &T) -> Value {
    serde_json::to_value(value).unwrap()
}

fn limits(per_payment: u64, day: u64) -> Value {
    json!({"lines": [{
        "currency": "USD", "perPayment": per_payment,
        "day": {"amount": day, "count": 10},
        "week": {"amount": day * 7, "count": 40},
        "month": {"amount": day * 30, "count": 120},
    }]})
}

/// The contexts and parties a test VTA has: `home` and its tree, made
/// before anything is enrolled, and every party, until a test says otherwise.
#[derive(Default)]
struct TestDirectory {
    /// When `home` was created; `None` once it is deleted.
    home: std::sync::Mutex<Option<SystemTime>>,
    gone: std::sync::Mutex<Vec<String>>,
    /// Entries made again, and when.
    remade: std::sync::Mutex<Vec<(String, SystemTime)>>,
    /// The administrators of every context.
    admins: std::sync::Mutex<Vec<String>>,
}

#[async_trait::async_trait]
impl Directory for TestDirectory {
    async fn context_created_at(&self, path: &str) -> Result<Option<SystemTime>, DirectoryError> {
        Ok(in_home(path).then(|| *self.home.lock().unwrap()).flatten())
    }
    async fn entry_made_at(&self, did: &str) -> Result<Option<SystemTime>, DirectoryError> {
        if self.gone.lock().unwrap().iter().any(|gone| gone == did) {
            return Ok(None);
        }
        let remade = self.remade.lock().unwrap();
        let made = remade.iter().rev().find(|(remade, _)| remade == did);
        // Otherwise an entry as old as the test's world.
        Ok(Some(made.map_or(std::time::UNIX_EPOCH, |(_, at)| *at)))
    }
    async fn administrators_of(&self, _: Option<&str>) -> Result<Vec<String>, DirectoryError> {
        Ok(self.admins.lock().unwrap().clone())
    }
}

/// The audit sink of a test VTA, which a test can take down.
struct SwitchedSink {
    inner: vta_audit::SharedAuditSink,
    down: Arc<std::sync::atomic::AtomicBool>,
}

#[async_trait::async_trait]
impl vta_audit::AuditSink for SwitchedSink {
    async fn record(
        &self,
        entry: &vta_sdk::protocols::audit_management::list::AuditLogEntry,
    ) -> Result<(), vti_common::error::AppError> {
        if self.down.load(Ordering::Relaxed) {
            return Err(vti_common::error::AppError::Internal("sink is down".into()));
        }
        self.inner.record(entry).await
    }
    async fn commit(&self, value: &str) -> Option<String> {
        self.inner.commit(value).await
    }
}

struct World {
    /// Set to take the audit log down.
    audit_down: Arc<std::sync::atomic::AtomicBool>,
    directory: Arc<TestDirectory>,
    _dir: tempfile::TempDir,
    payments: Payments,
    rail: Arc<SimulatedRail>,
    seller: Arc<SimulatedSeller>,
    audit: vti_common::store::KeyspaceHandle,
}

impl World {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mut names = vta_keyspaces::PAYMENTS.to_vec();
        names.extend([vta_keyspaces::AUDIT, vta_keyspaces::AUDIT_KEY]);
        let store = vti_common::store::test_fixture::open_with_keyspaces(dir.path(), &names)
            .unwrap()
            .with_layouts(vta_keyspaces::layouts::LAYOUTS);
        let audit = store.keyspace(vta_keyspaces::AUDIT).unwrap();
        let sink = vta_audit::shared_chained_sink(
            audit.clone(),
            store.keyspace(vta_keyspaces::AUDIT_KEY).unwrap(),
        );
        let audit_down = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let sink: vta_audit::SharedAuditSink = Arc::new(SwitchedSink {
            inner: sink,
            down: audit_down.clone(),
        });
        let rail = Arc::new(SimulatedRail::new());
        let seller = Arc::new(SimulatedSeller::new(rail.clone(), now()));
        seller.set_price(
            TARGET,
            Money::new(1_250, Currency::new("USD").unwrap()),
            "one forecast",
        );
        let serial = AtomicU64::new(0);
        let directory = Arc::new(TestDirectory::default());
        *directory.home.lock().unwrap() = Some(now() - crate::time::days(1));
        let payments = Payments::new(
            PaymentStores::open(&store).unwrap(),
            vec![rail.clone() as Arc<dyn Rail>],
            seller.clone(),
            sink,
            Arc::new(move || format!("id_{}", serial.fetch_add(1, Ordering::Relaxed))),
            DeploymentMode::Personal,
            EngineConfig::default(),
            directory.clone(),
        );
        Self {
            audit_down,
            directory,
            _dir: dir,
            payments,
            rail,
            seller,
            audit,
        }
    }

    /// Enrols an instrument for the `home` tree and returns its id.
    async fn enrolled(&self) -> String {
        let response = self
            .payments
            .enrol(
                &owner(),
                &wire(json!({
                    "label": "Everyday card", "railId": SIMULATED_RAIL_ID,
                    "scope": {"kind": "contextTree", "path": "home"},
                    "policy": limits(5_000, 10_000),
                })),
                now(),
            )
            .await
            .unwrap();
        json_of(&response)["instrument"]["instrumentId"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    async fn open_mandate(&self, instrument: &str, agent: &str) -> String {
        let response = self
            .payments
            .create_mandate(
                &owner(),
                &wire(json!({
                    "instrumentId": instrument, "agent": agent,
                    "terms": {
                        "kind": "open", "notAfter": "2027-01-16T12:00:00Z",
                        "policy": limits(2_000, 3_000), "sellers": {"kind": "anyVerified"},
                    },
                })),
                now(),
            )
            .await
            .unwrap();
        json_of(&response)["mandate"]["mandateId"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    async fn pay(&self, caller: &Caller<'_>, instrument: &str, reference: &str) -> Value {
        json_of(
            &self
                .try_pay(caller, instrument, reference, TARGET)
                .await
                .unwrap(),
        )
    }

    async fn try_pay(
        &self,
        caller: &Caller<'_>,
        instrument: &str,
        reference: &str,
        target: &str,
    ) -> Result<vti_specs_payments::affinidi::payments::pay::v0_1::Response, ServiceError> {
        self.payments
            .pay(
                caller,
                &wire(json!({
                    "reference": reference, "instrumentId": instrument,
                    "context": "home/shopping", "target": target,
                })),
                now(),
            )
            .await
    }

    async fn instrument_status(&self, id: &str) -> Value {
        let got = self
            .payments
            .get_instrument(&owner(), &wire(json!({"instrumentId": id})))
            .await
            .unwrap();
        json_of(&got)["instrument"]["status"].clone()
    }

    async fn mandate_count(&self, caller: &Caller<'_>, id: &str) -> usize {
        let listed = self
            .payments
            .list_mandates(caller, &wire(json!({"instrumentId": id})))
            .await
            .unwrap();
        json_of(&listed)["mandates"].as_array().unwrap().len()
    }

    async fn page(&self, caller: &Caller<'_>, payload: Value) -> Result<Value, ServiceError> {
        let listed = self.payments.list_payments(caller, &wire(payload)).await?;
        Ok(json_of(&listed))
    }

    async fn set_policy(&self, id: &str, policy: Value) -> Result<Value, ServiceError> {
        let payload = wire(json!({"instrumentId": id, "policy": policy}));
        Ok(json_of(
            &self.payments.set_policy(&owner(), &payload).await?,
        ))
    }

    async fn create_mandate(&self, id: &str, terms: Value) -> Result<Value, ServiceError> {
        let payload = wire(json!({"instrumentId": id, "agent": AGENT, "terms": terms}));
        Ok(json_of(
            &self
                .payments
                .create_mandate(&owner(), &payload, now())
                .await?,
        ))
    }

    async fn audit_actions(&self) -> Vec<String> {
        let mut actions = Vec::new();
        for (_, value) in self.audit.prefix_iter_raw(Vec::new()).await.unwrap() {
            let text = String::from_utf8_lossy(&value).into_owned();
            for action in actions::ALL {
                if text.contains(&format!("\"{action}\"")) {
                    actions.push((*action).to_owned());
                }
            }
        }
        actions
    }
}

fn declared(result: Result<impl Sized, ServiceError>) -> &'static str {
    match result {
        Err(ServiceError::Declared(code)) => code,
        Err(other) => panic!("refused with {other:?}"),
        Ok(_) => panic!("not refused"),
    }
}

#[tokio::test]
async fn an_owner_enrols_an_instrument_and_it_shows_no_more_than_brand_and_last_four() {
    let world = World::new();
    let id = world.enrolled().await;
    let got = world
        .payments
        .get_instrument(&owner(), &wire(json!({"instrumentId": id})))
        .await
        .unwrap();
    let got = json_of(&got);
    assert_eq!(got["instrument"]["status"], "active");
    assert_eq!(got["instrument"]["owner"], OWNER);
    assert_eq!(got["instrument"]["brand"], "simulated");
    assert_eq!(got["instrument"]["lastFour"], "0000");
    assert_eq!(got["instrument"]["rails"], json!([SIMULATED_RAIL_ID]));
    assert_eq!(got["policy"], limits(5_000, 10_000));
    // The provider's reference to the payment method is not disclosed.
    assert!(!got.to_string().contains("sim_pm_"));
}

#[tokio::test]
async fn enrolment_is_refused_without_the_capability_for_an_unknown_rail_and_for_card_data() {
    let world = World::new();
    let payload = |label: &str, rail: &str| {
        wire(json!({
            "label": label, "railId": rail, "scope": {"kind": "vta"}, "policy": limits(1, 1),
        }))
    };
    assert!(matches!(
        world
            .payments
            .enrol(&agent(AGENT), &payload("x", SIMULATED_RAIL_ID), now())
            .await,
        Err(ServiceError::PermissionDenied)
    ));
    assert_eq!(
        declared(
            world
                .payments
                .enrol(&owner(), &payload("x", "test.absent"), now())
                .await
        ),
        codes::RAIL_UNKNOWN
    );
    assert_eq!(
        declared(
            world
                .payments
                .enrol(
                    &owner(),
                    &payload("4242 4242 4242 4242", SIMULATED_RAIL_ID),
                    now()
                )
                .await
        ),
        codes::CARD_DATA_REFUSED
    );
    // Nothing was stored by any of them.
    let listed = world
        .payments
        .list_instruments(&owner(), &wire(json!({})))
        .await
        .unwrap();
    assert_eq!(json_of(&listed)["instruments"], json!([]));
}

#[tokio::test]
async fn an_enrolment_the_provider_has_not_finished_stays_pending_until_it_has() {
    use crate::conformance::FaultInjection;
    let world = World::new();
    world.rail.outage_next();
    let id = world.enrolled().await;
    // Stored pending, and nothing can be paid with it.
    world.rail.outage_next();
    assert_eq!(world.instrument_status(&id).await, "pending");
    world.open_mandate(&id, AGENT).await;
    let paid = world.pay(&agent(AGENT), &id, "order-1").await;
    assert_eq!(paid["next"], "ended");
    assert_eq!(paid["payment"]["reason"], "instrumentNotUsable");
    // The next read finds the provider and finishes.
    assert_eq!(world.instrument_status(&id).await, "active");
}

#[tokio::test]
async fn an_agent_pays_inside_an_open_mandate_and_never_sees_a_credential() {
    let world = World::new();
    let id = world.enrolled().await;
    let mandate = world.open_mandate(&id, AGENT).await;

    let paid = world.pay(&agent(AGENT), &id, "order-1").await;
    assert_eq!(paid["next"], "paid");
    assert_eq!(paid["payment"]["state"], "captured");
    assert_eq!(
        paid["payment"]["amount"],
        json!({"amount": 1_250, "currency": "USD"})
    );
    assert_eq!(paid["payment"]["seller"]["verified"], true);
    assert_eq!(paid["payment"]["mandateId"], mandate.as_str());
    assert_eq!(paid["payment"]["unattended"], true);
    assert!(!paid.to_string().contains("sim_secret"), "{paid}");

    // Asking again is asking about the same payment.
    let again = world.pay(&agent(AGENT), &id, "order-1").await;
    assert_eq!(again["next"], "paid");
    let events = world.rail.events(Default::default()).await.unwrap().events;
    assert_eq!(events.len(), 1, "{events:?}");

    let usage = world
        .payments
        .usage(
            &agent(AGENT),
            &wire(json!({"instrumentId": id, "currency": "USD"})),
            now(),
        )
        .await;
    // The agent acts in `home/shopping`, and the tree's root is `home`.
    let usage = json_of(&usage.unwrap());
    assert_eq!(usage["day"]["amountUsed"], 1_250);
    assert_eq!(usage["day"]["amountLimit"], 10_000);
    assert_eq!(usage["day"]["countUsed"], 1);
    assert_eq!(usage["perPayment"], 5_000);
}

#[tokio::test]
async fn with_no_mandate_the_owner_approves_exactly_what_the_seller_asked_for() {
    let world = World::new();
    let id = world.enrolled().await;
    let waiting = world.pay(&agent(AGENT), &id, "order-1").await;
    assert_eq!(waiting["next"], "awaitingApproval");
    assert_eq!(waiting["payment"]["state"], "awaitingApproval");
    let seller = waiting["payment"]["seller"]["id"].clone();

    let approve = |amount: u64, reference: &str, to: &str| {
        let payload = wire(json!({
            "instrumentId": id, "agent": to,
            "terms": {
                "kind": "closed", "notAfter": "2026-12-16T12:15:00Z",
                "reference": reference, "seller": seller,
                "amount": {"amount": amount, "currency": "USD"},
            },
        }));
        let payments = &world.payments;
        async move { payments.create_mandate(&owner(), &payload, now()).await }
    };
    // Another amount, another payment or another agent approves nothing.
    assert_eq!(
        declared(approve(1_300, "order-1", AGENT).await),
        codes::NOT_APPROVABLE
    );
    assert_eq!(
        declared(approve(1_250, "order-2", AGENT).await),
        codes::NOT_APPROVABLE
    );
    assert_eq!(
        declared(approve(1_250, "order-1", OTHER_AGENT).await),
        codes::NOT_APPROVABLE
    );
    assert_eq!(
        world.pay(&agent(AGENT), &id, "order-1").await["next"],
        "awaitingApproval"
    );

    // What the host shows the owner is what the seller asked for.
    let reference = crate::model::PaymentReference::new("order-1").unwrap();
    let shown = world
        .payments
        .waiting(&id, &reference)
        .await
        .unwrap()
        .unwrap();
    assert_eq!((shown.owner.as_str(), shown.agent.as_str()), (OWNER, AGENT));
    assert_eq!(
        shown.amount,
        Money::new(1_250, Currency::new("USD").unwrap())
    );
    assert_eq!(json!(shown.seller_id), seller);
    assert_eq!(world.payments.waiting_of(OWNER).await.unwrap(), vec![shown]);
    assert!(world.payments.waiting_of(AGENT).await.unwrap().is_empty());

    approve(1_250, "order-1", AGENT).await.unwrap();
    let paid = world.pay(&agent(AGENT), &id, "order-1").await;
    // Paid, so no longer waiting.
    assert_eq!(world.payments.waiting(&id, &reference).await.unwrap(), None);
    assert_eq!(paid["next"], "paid");
    assert_eq!(paid["payment"]["unattended"], false);
}

#[tokio::test]
async fn the_owner_denies_a_waiting_payment_and_it_stays_ended() {
    let world = World::new();
    let id = world.enrolled().await;
    world.pay(&agent(AGENT), &id, "order-1").await;
    let payload = || wire(json!({"instrumentId": id, "reference": "order-1"}));

    // Another agent can neither see nor stop it.
    assert_eq!(
        declared(
            world
                .payments
                .cancel(&agent(OTHER_AGENT), &payload(), now())
                .await
        ),
        codes::PAYMENT_NOT_FOUND
    );
    let denied = world
        .payments
        .cancel(&owner(), &payload(), now())
        .await
        .unwrap();
    let denied = json_of(&denied);
    assert_eq!(denied["payment"]["state"], "denied");
    assert_eq!(denied["payment"]["reason"], "ownerDenied");
    // Idempotent, and the agent asking again does not revive it.
    world
        .payments
        .cancel(&owner(), &payload(), now())
        .await
        .unwrap();
    let again = world.pay(&agent(AGENT), &id, "order-1").await;
    assert_eq!(again["next"], "ended");
    assert_eq!(again["payment"]["reason"], "ownerDenied");
}

#[tokio::test]
async fn a_paid_payment_cannot_be_cancelled() {
    let world = World::new();
    let id = world.enrolled().await;
    world.open_mandate(&id, AGENT).await;
    world.pay(&agent(AGENT), &id, "order-1").await;
    assert_eq!(
        declared(
            world
                .payments
                .cancel(
                    &agent(AGENT),
                    &wire(json!({"instrumentId": id, "reference": "order-1"})),
                    now()
                )
                .await
        ),
        codes::NOT_CANCELLABLE
    );
}

#[tokio::test]
async fn a_payment_the_limits_refuse_is_a_payment_that_ended_not_an_error() {
    let world = World::new();
    let id = world.enrolled().await;
    world.open_mandate(&id, AGENT).await;
    // The mandate allows 3,000 a day and each payment is 1,250.
    for reference in ["order-1", "order-2"] {
        assert_eq!(
            world.pay(&agent(AGENT), &id, reference).await["next"],
            "paid"
        );
    }
    let third = world.pay(&agent(AGENT), &id, "order-3").await;
    assert_eq!(third["next"], "ended");
    assert_eq!(third["payment"]["state"], "denied");
    assert_eq!(third["payment"]["reason"], "overBudget");

    let listed = world
        .payments
        .list_payments(
            &owner(),
            &wire(json!({"instrumentId": id, "state": "denied"})),
        )
        .await
        .unwrap();
    assert_eq!(json_of(&listed)["payments"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn a_reference_is_one_payment() {
    let world = World::new();
    let id = world.enrolled().await;
    world.open_mandate(&id, AGENT).await;
    world.open_mandate(&id, OTHER_AGENT).await;
    world.pay(&agent(AGENT), &id, "order-1").await;
    // Another address, or another agent, under the same reference.
    assert_eq!(
        declared(
            world
                .try_pay(
                    &agent(AGENT),
                    &id,
                    "order-1",
                    "https://seller.example/other"
                )
                .await
        ),
        codes::REFERENCE_REUSED
    );
    assert_eq!(
        declared(
            world
                .try_pay(&agent(OTHER_AGENT), &id, "order-1", TARGET)
                .await
        ),
        codes::REFERENCE_REUSED
    );
}

#[tokio::test]
async fn only_the_owner_changes_an_instrument_whatever_capabilities_another_holds() {
    let world = World::new();
    let id = world.enrolled().await;
    // Every capability, in every context, and not the owner.
    let mut admin = owner();
    admin.did = "did:example:admin";
    let by_id = || wire(json!({"instrumentId": id}));

    assert!(matches!(
        world.payments.suspend(&admin, &by_id()).await,
        Err(ServiceError::PermissionDenied)
    ));
    assert!(matches!(
        world
            .payments
            .delete(&admin, &wire(json!({"instrumentId": id})))
            .await,
        Err(ServiceError::PermissionDenied)
    ));
    assert!(matches!(
        world
            .payments
            .set_policy(
                &admin,
                &wire(json!({"instrumentId": id, "policy": limits(9, 9)}))
            )
            .await,
        Err(ServiceError::PermissionDenied)
    ));
    let mandate = wire(json!({
        "instrumentId": id, "agent": "did:example:admin",
        "terms": {"kind": "open", "notAfter": "2027-01-16T12:00:00Z",
                  "policy": limits(9, 9), "sellers": {"kind": "anyVerified"}},
    }));
    assert!(matches!(
        world.payments.create_mandate(&admin, &mandate, now()).await,
        Err(ServiceError::PermissionDenied)
    ));

    // The owner can.
    let suspended = world.payments.suspend(&owner(), &by_id()).await.unwrap();
    assert_eq!(json_of(&suspended)["instrument"]["status"], "suspended");
    world.open_mandate(&id, AGENT).await;
    let refused = world.pay(&agent(AGENT), &id, "order-1").await;
    assert_eq!(refused["payment"]["reason"], "instrumentNotUsable");
    let resumed = world
        .payments
        .resume(&owner(), &wire(json!({"instrumentId": id})))
        .await;
    assert_eq!(json_of(&resumed.unwrap())["instrument"]["status"], "active");
}

#[tokio::test]
async fn an_instrument_a_caller_cannot_reach_does_not_exist_for_it() {
    let world = World::new();
    let id = world.enrolled().await;
    world.open_mandate(&id, AGENT).await;
    let mut stranger = agent("did:example:stranger");
    stranger.acts_in = &nowhere;

    assert_eq!(
        declared(
            world
                .payments
                .get_instrument(&stranger, &wire(json!({"instrumentId": id})))
                .await
        ),
        codes::INSTRUMENT_NOT_FOUND
    );
    let listed = world
        .payments
        .list_instruments(&stranger, &wire(json!({})))
        .await
        .unwrap();
    assert_eq!(json_of(&listed)["instruments"], json!([]));
    // And it cannot pay in a context it does not act in.
    assert!(matches!(
        world.try_pay(&stranger, &id, "order-1", TARGET).await,
        Err(ServiceError::PermissionDenied)
    ));
    // An agent that acts in `home` cannot use it in a context outside the
    // instrument's scope.
    let outside = world
        .payments
        .pay(
            &owner(),
            &wire(
                json!({"reference": "o", "instrumentId": id, "context": "work", "target": TARGET}),
            ),
            now(),
        )
        .await;
    // The owner holds no `PaymentRequest` here.
    assert!(matches!(outside, Err(ServiceError::PermissionDenied)));
}

#[tokio::test]
async fn an_agent_sees_its_own_mandates_and_payments_and_nobody_elses() {
    let world = World::new();
    let id = world.enrolled().await;
    world.open_mandate(&id, AGENT).await;
    world.open_mandate(&id, OTHER_AGENT).await;
    world.pay(&agent(AGENT), &id, "order-a").await;
    world.pay(&agent(OTHER_AGENT), &id, "order-b").await;

    assert_eq!(world.mandate_count(&owner(), &id).await, 2);
    assert_eq!(world.mandate_count(&agent(AGENT), &id).await, 1);

    let by_id = || json!({"instrumentId": id});
    let all = world.page(&owner(), by_id()).await.unwrap();
    assert_eq!(all["payments"].as_array().unwrap().len(), 2);
    let own = world.page(&agent(AGENT), by_id()).await.unwrap();
    assert_eq!(own["payments"].as_array().unwrap().len(), 1);
    assert_eq!(own["payments"][0]["reference"], "order-a");

    assert_eq!(
        declared(
            world
                .payments
                .status(
                    &agent(AGENT),
                    &wire(json!({"instrumentId": id, "reference": "order-b"}))
                )
                .await
        ),
        codes::PAYMENT_NOT_FOUND
    );
    let own = world
        .payments
        .status(
            &agent(AGENT),
            &wire(json!({"instrumentId": id, "reference": "order-a"})),
        )
        .await;
    assert_eq!(json_of(&own.unwrap())["payment"]["state"], "captured");
}

#[tokio::test]
async fn payments_are_listed_in_pages_and_a_cursor_is_bound_to_its_filter() {
    let world = World::new();
    let id = world.enrolled().await;
    for reference in ["a", "b", "c"] {
        world.pay(&agent(AGENT), &id, reference).await;
    }
    let first = world
        .page(&owner(), json!({"instrumentId": id, "limit": 2}))
        .await
        .unwrap();
    assert_eq!(first["payments"].as_array().unwrap().len(), 2);
    let cursor = first["nextCursor"].as_str().unwrap().to_owned();
    let second = world
        .page(
            &owner(),
            json!({"instrumentId": id, "limit": 2, "cursor": cursor}),
        )
        .await
        .unwrap();
    assert_eq!(second["payments"].as_array().unwrap().len(), 1);
    assert_eq!(second["payments"][0]["reference"], "c");
    assert!(second.get("nextCursor").is_none());
    // The cursor of one filter is refused for another.
    assert!(matches!(
        world
            .page(
                &owner(),
                json!({"instrumentId": id, "state": "denied", "cursor": cursor})
            )
            .await,
        Err(ServiceError::Malformed(_))
    ));
}

#[tokio::test]
async fn deleting_waits_for_outstanding_payments_and_takes_the_mandates_with_it() {
    let world = World::new();
    let id = world.enrolled().await;
    world.open_mandate(&id, AGENT).await;
    // A payment the seller is reviewing: its budget is held.
    world.seller.review_next();
    let held = world.pay(&agent(AGENT), &id, "order-1").await;
    assert_eq!(held["next"], "tryLater");
    assert_eq!(held["wait"], "sellerReview");
    let by_id = || wire(json!({"instrumentId": id}));
    assert_eq!(
        declared(world.payments.delete(&owner(), &by_id()).await),
        codes::PAYMENTS_OUTSTANDING
    );

    world
        .seller
        .end_review(&crate::model::PaymentReference::new("order-1").unwrap());
    assert_eq!(
        world.pay(&agent(AGENT), &id, "order-1").await["next"],
        "paid"
    );
    world.payments.delete(&owner(), &by_id()).await.unwrap();
    world.payments.delete(&owner(), &by_id()).await.unwrap();

    // Gone for the agent; history kept for the owner.
    assert_eq!(
        declared(world.try_pay(&agent(AGENT), &id, "order-2", TARGET).await),
        codes::INSTRUMENT_NOT_FOUND
    );
    let got = world
        .payments
        .get_instrument(&owner(), &wire(json!({"instrumentId": id})))
        .await
        .unwrap();
    assert_eq!(json_of(&got)["instrument"]["status"], "removed");
    let listed = world
        .payments
        .list_mandates(&owner(), &wire(json!({"instrumentId": id})))
        .await
        .unwrap();
    assert_eq!(json_of(&listed)["mandates"], json!([]));
    let history = world
        .payments
        .list_payments(&owner(), &wire(json!({"instrumentId": id})))
        .await
        .unwrap();
    assert_eq!(json_of(&history)["payments"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn new_limits_replace_the_old_and_a_currency_cannot_appear_twice() {
    let world = World::new();
    let id = world.enrolled().await;
    let response = world.set_policy(&id, limits(100, 200)).await.unwrap();
    assert_eq!(response["policy"], limits(100, 200));

    let mut twice = limits(1, 1);
    let line = twice["lines"][0].clone();
    twice["lines"].as_array_mut().unwrap().push(line);
    assert!(matches!(
        world.set_policy(&id, twice).await,
        Err(ServiceError::Malformed(_))
    ));

    // The new per-payment limit refuses what the old one allowed.
    world.open_mandate(&id, AGENT).await;
    let refused = world.pay(&agent(AGENT), &id, "order-1").await;
    assert_eq!(refused["payment"]["reason"], "overBudget");
}

#[tokio::test]
async fn a_mandate_that_has_ended_or_does_not_fit_its_kind_is_refused() {
    let world = World::new();
    let id = world.enrolled().await;
    let open = |not_after: &str| {
        json!({"kind": "open", "notAfter": not_after,
               "policy": limits(1, 1), "sellers": {"kind": "anyVerified"}})
    };
    assert!(matches!(
        world
            .create_mandate(&id, open("2026-12-16T12:00:00Z"))
            .await,
        Err(ServiceError::Malformed(_))
    ));
    // An open mandate carrying a closed one's member.
    let mut mixed = open("2027-01-01T00:00:00Z");
    mixed["reference"] = json!("order-1");
    assert!(matches!(
        world.create_mandate(&id, mixed).await,
        Err(ServiceError::Malformed(_))
    ));
    // `only` with no sellers named.
    let mut nobody = open("2027-01-01T00:00:00Z");
    nobody["sellers"] = json!({"kind": "only"});
    assert!(matches!(
        world.create_mandate(&id, nobody).await,
        Err(ServiceError::Malformed(_))
    ));
}

#[tokio::test]
async fn every_change_leaves_an_audit_row() {
    let world = World::new();
    let id = world.enrolled().await;
    let mandate = world.open_mandate(&id, AGENT).await;
    world.pay(&agent(AGENT), &id, "order-1").await;
    world
        .payments
        .revoke_mandate(
            &owner(),
            &wire(json!({"instrumentId": id, "mandateId": mandate})),
        )
        .await
        .unwrap();
    world
        .payments
        .suspend(&owner(), &wire(json!({"instrumentId": id})))
        .await
        .unwrap();

    let recorded = world.audit_actions().await;
    for action in [
        actions::INSTRUMENT_ENROL,
        actions::INSTRUMENT_ACTIVATE,
        actions::MANDATE_CREATE,
        actions::PAYMENT_STEP,
        actions::MANDATE_REVOKE,
        actions::INSTRUMENT_SUSPEND,
    ] {
        assert!(
            recorded.iter().any(|seen| seen == action),
            "no {action} in {recorded:?}"
        );
    }
}

#[tokio::test]
async fn a_deleted_context_takes_its_instrument_out_of_use_and_a_new_one_at_its_path_inherits_nothing()
 {
    let world = World::new();
    let instrument = world.enrolled().await;
    world.open_mandate(&instrument, AGENT).await;
    assert_eq!(
        world.pay(&agent(AGENT), &instrument, "before").await["payment"]["state"],
        "captured"
    );

    // The context is deleted: the instrument pays nowhere.
    *world.directory.home.lock().unwrap() = None;
    assert_eq!(
        declared(
            world
                .try_pay(&agent(AGENT), &instrument, "gone", TARGET)
                .await
        ),
        codes::INSTRUMENT_NOT_FOUND
    );
    // A context made again at the same path is another context.
    *world.directory.home.lock().unwrap() = Some(now() + std::time::Duration::from_secs(1));
    assert_eq!(
        declared(
            world
                .try_pay(&agent(AGENT), &instrument, "again", TARGET)
                .await
        ),
        codes::INSTRUMENT_NOT_FOUND
    );
    // A payment already made is still read, and asking again pays nothing.
    assert_eq!(
        world.pay(&agent(AGENT), &instrument, "before").await["payment"]["state"],
        "captured"
    );
    // Nothing can be enrolled into a context that is not there.
    *world.directory.home.lock().unwrap() = None;
    let enrol = world
        .payments
        .enrol(
            &owner(),
            &wire(json!({
                "label": "x", "railId": SIMULATED_RAIL_ID,
                "scope": {"kind": "context", "path": "home"}, "policy": limits(1, 1),
            })),
            now(),
        )
        .await;
    assert!(matches!(enrol, Err(ServiceError::Malformed(_))));
}

#[tokio::test]
async fn an_instrument_whose_owner_is_gone_pays_nothing() {
    let world = World::new();
    let instrument = world.enrolled().await;
    world.open_mandate(&instrument, AGENT).await;
    world.directory.gone.lock().unwrap().push(OWNER.to_owned());
    assert_eq!(
        declared(
            world
                .try_pay(&agent(AGENT), &instrument, "ownerless", TARGET)
                .await
        ),
        codes::INSTRUMENT_NOT_FOUND
    );
}

#[tokio::test]
async fn a_credential_already_charged_is_never_revoked_and_its_budget_never_returned() {
    let world = World::new();
    let id = world.enrolled().await;
    world.open_mandate(&id, AGENT).await;
    let reference = crate::model::PaymentReference::new("order-1").unwrap();
    // The seller holds the payment for review, then charges the credential
    // without telling the VTA.
    world.seller.review_next();
    let held = world.pay(&agent(AGENT), &id, "order-1").await;
    assert_eq!(held["wait"], "sellerReview");
    assert!(world.rail.charge(&reference));

    let ask = wire(json!({"instrumentId": id, "reference": "order-1"}));
    let answer = world
        .payments
        .revoke_credential(&owner(), &ask, now())
        .await
        .unwrap();
    let answer = json_of(&answer);
    // Not failed, not settled: the seller has yet to acknowledge it.
    assert_eq!(answer["payment"]["state"], "unknown", "{answer:#}");
    assert_eq!(answer["settled"], false);
    let usage = world
        .payments
        .usage(
            &owner(),
            &wire(json!({"instrumentId": id, "currency": "USD"})),
            now(),
        )
        .await
        .unwrap();
    // The budget stays held while the charge may stand.
    assert_eq!(json_of(&usage)["day"]["amountUsed"], 1_250);

    // Asking again changes nothing: charged at the provider and not yet
    // acknowledged by the seller is waited on, never released.
    let again = world.pay(&agent(AGENT), &id, "order-1").await;
    assert_eq!(again["payment"]["state"], "unknown", "{again:#}");
    assert_eq!(again["next"], "tryLater");
}

#[tokio::test]
async fn a_mandate_does_not_pass_to_an_agent_entry_made_after_it() {
    let world = World::new();
    let id = world.enrolled().await;
    world.open_mandate(&id, AGENT).await;
    assert_eq!(
        world.pay(&agent(AGENT), &id, "order-1").await["next"],
        "paid"
    );

    // The agent's entry is deleted and granted again: the same identifier,
    // and not the entry the owner gave the mandate to.
    let later = now() + crate::time::hours(1);
    let remade = (AGENT.to_owned(), later);
    world.directory.remade.lock().unwrap().push(remade);
    let asked = world.pay(&agent(AGENT), &id, "order-2").await;
    assert_eq!(asked["next"], "awaitingApproval", "{asked:#}");

    // A mandate given to the entry that is there now pays again.
    let terms = json!({
        "kind": "open", "notAfter": "2027-01-16T12:00:00Z",
        "policy": limits(2_000, 3_000), "sellers": {"kind": "anyVerified"},
    });
    let mandate = wire(json!({"instrumentId": id, "agent": AGENT, "terms": terms}));
    world
        .payments
        .create_mandate(&owner(), &mandate, later)
        .await
        .unwrap();
    assert_eq!(
        world.pay(&agent(AGENT), &id, "order-3").await["next"],
        "paid"
    );
}

#[tokio::test]
async fn a_key_rotation_carries_an_owners_instruments_and_an_agents_mandates() {
    const NEW_OWNER: &str = "did:example:owner-rotated";
    const NEW_AGENT: &str = "did:example:agent-rotated";
    let world = World::new();
    let id = world.enrolled().await;
    world.open_mandate(&id, AGENT).await;
    let later = now() + crate::time::hours(1);

    // The agent rotates: its successor's entry is new, and the mandate is
    // carried to it. The old identifier pays nothing more.
    assert_eq!(
        world
            .payments
            .carry_identity(AGENT, NEW_AGENT, later)
            .await
            .unwrap(),
        1
    );
    let entry = (NEW_AGENT.to_owned(), later);
    world.directory.remade.lock().unwrap().push(entry);
    assert_eq!(
        world.pay(&agent(NEW_AGENT), &id, "order-1").await["next"],
        "paid"
    );
    let old = world.pay(&agent(AGENT), &id, "order-2").await;
    assert_eq!(old["next"], "awaitingApproval", "{old:#}");

    // The owner rotates: the instrument and its mandate follow, and the old
    // identifier no longer owns it.
    assert_eq!(
        world
            .payments
            .carry_identity(OWNER, NEW_OWNER, later)
            .await
            .unwrap(),
        2
    );
    world.directory.gone.lock().unwrap().push(OWNER.to_owned());
    let successor = Caller {
        did: NEW_OWNER,
        ..owner()
    };
    world
        .payments
        .suspend(&successor, &wire(json!({"instrumentId": id})))
        .await
        .unwrap();
    world
        .payments
        .resume(&successor, &wire(json!({"instrumentId": id})))
        .await
        .unwrap();
    assert!(matches!(
        world
            .payments
            .suspend(&owner(), &wire(json!({"instrumentId": id})))
            .await,
        Err(ServiceError::PermissionDenied)
    ));
    assert_eq!(
        world.pay(&agent(NEW_AGENT), &id, "order-3").await["next"],
        "paid"
    );
    // Carrying again moves nothing.
    assert_eq!(
        world
            .payments
            .carry_identity(OWNER, NEW_OWNER, later)
            .await
            .unwrap(),
        0
    );
}

fn by_card<T: DeserializeOwned>(id: &str) -> T {
    wire(json!({"instrumentId": id}))
}

#[tokio::test]
async fn a_freeze_and_the_owners_pause_are_lifted_separately() {
    let world = World::new();
    let id = world.enrolled().await;
    world
        .payments
        .suspend(&owner(), &by_card(&id))
        .await
        .unwrap();

    // An agent freezes a card its owner has paused: it stays paused, and the
    // freeze is recorded beside the pause.
    let freeze = wire(json!({"instrumentId": id, "reason": "odd requests"}));
    let frozen = json_of(
        &world
            .payments
            .freeze(&agent(AGENT), &freeze, now())
            .await
            .unwrap(),
    );
    assert_eq!(frozen["instrument"]["status"], "suspended");
    assert!(
        frozen["instrument"]["freeze"].is_null(),
        "the owner's to see: {frozen:#}"
    );
    let seen = json_of(
        &world
            .payments
            .get_instrument(&owner(), &by_card(&id))
            .await
            .unwrap(),
    );
    assert_eq!(seen["instrument"]["freeze"]["by"], AGENT, "{seen:#}");
    assert_eq!(seen["instrument"]["freeze"]["reason"], "odd requests");

    // Resuming lifts the pause only.
    let resumed = json_of(
        &world
            .payments
            .resume(&owner(), &by_card(&id))
            .await
            .unwrap(),
    );
    assert_eq!(resumed["instrument"]["status"], "frozen");
    let unfrozen = json_of(
        &world
            .payments
            .unfreeze(&owner(), &by_card(&id), true)
            .await
            .unwrap(),
    );
    assert_eq!(unfrozen["instrument"]["status"], "active");
    assert!(unfrozen["instrument"]["freeze"].is_null());

    // The other order: unfreezing a paused card lifts the freeze only.
    world
        .payments
        .suspend(&owner(), &by_card(&id))
        .await
        .unwrap();
    world
        .payments
        .freeze(&agent(AGENT), &freeze, now())
        .await
        .unwrap();
    let still = json_of(
        &world
            .payments
            .unfreeze(&owner(), &by_card(&id), true)
            .await
            .unwrap(),
    );
    assert_eq!(still["instrument"]["status"], "suspended");
    let resumed = json_of(
        &world
            .payments
            .resume(&owner(), &by_card(&id))
            .await
            .unwrap(),
    );
    assert_eq!(resumed["instrument"]["status"], "active");
    // A paused card that was never frozen is not the owner's to "unfreeze".
    world
        .payments
        .suspend(&owner(), &by_card(&id))
        .await
        .unwrap();
    assert!(matches!(
        world.payments.unfreeze(&owner(), &by_card(&id), true).await,
        Err(ServiceError::PermissionDenied)
    ));
}

#[tokio::test]
async fn a_payment_waiting_for_its_owner_waits_out_a_freeze() {
    let world = World::new();
    let id = world.enrolled().await;
    // No mandate: the payment is put to the owner.
    let waiting = world.pay(&agent(AGENT), &id, "order-1").await;
    assert_eq!(waiting["next"], "awaitingApproval", "{waiting:#}");
    let freeze = wire(json!({"instrumentId": id}));
    world
        .payments
        .freeze(&agent(AGENT), &freeze, now())
        .await
        .unwrap();

    // Asked again, it neither ends nor asks the owner again.
    let stopped = world.pay(&agent(AGENT), &id, "order-1").await;
    assert_eq!(stopped["next"], "tryLater", "{stopped:#}");
    assert_eq!(stopped["wait"], "instrumentStopped");
    assert_eq!(stopped["payment"]["state"], "awaitingApproval");
    // A new payment on the frozen card is refused outright.
    let new = world.pay(&agent(AGENT), &id, "order-2").await;
    assert_eq!(new["next"], "ended", "{new:#}");

    // The owner cannot approve it while the card is stopped.
    let approval = || {
        wire(json!({
            "instrumentId": id, "agent": AGENT,
            "terms": {
                "kind": "closed", "reference": "order-1",
                "seller": waiting["payment"]["seller"]["id"],
                "amount": waiting["payment"]["amount"],
                "notAfter": "2026-12-17T12:00:00Z",
            },
        }))
    };
    assert_eq!(
        declared(
            world
                .payments
                .create_mandate(&owner(), &approval(), now())
                .await
        ),
        codes::NOT_APPROVABLE
    );
    world
        .payments
        .unfreeze(&owner(), &by_card(&id), true)
        .await
        .unwrap();
    world
        .payments
        .create_mandate(&owner(), &approval(), now())
        .await
        .unwrap();
    assert_eq!(
        world.pay(&agent(AGENT), &id, "order-1").await["next"],
        "paid"
    );
}

#[tokio::test]
async fn a_freeze_revokes_what_is_unused_and_leaves_what_was_charged() {
    let world = World::new();
    let id = world.enrolled().await;
    world.open_mandate(&id, AGENT).await;
    // Two payments the seller is reviewing: a token is out for each. The
    // seller charges the second without saying so.
    for reference in ["order-1", "order-2"] {
        world.seller.review_next();
        let held = world.pay(&agent(AGENT), &id, reference).await;
        assert_eq!(held["wait"], "sellerReview", "{held:#}");
    }
    let charged = crate::model::PaymentReference::new("order-2").unwrap();
    assert!(world.rail.charge(&charged));

    let freeze = wire(json!({"instrumentId": id}));
    let frozen = json_of(
        &world
            .payments
            .freeze(&agent(AGENT), &freeze, now())
            .await
            .unwrap(),
    );
    assert_eq!(frozen["instrument"]["status"], "frozen");
    assert_eq!(frozen["credentialsRevoked"], 1, "{frozen:#}");

    let payments = &world.payments;
    let status = |reference: &'static str| {
        let ask = wire(json!({"instrumentId": id, "reference": reference}));
        async move { json_of(&payments.status(&owner(), &ask).await.unwrap()) }
    };
    assert_eq!(status("order-1").await["payment"]["state"], "failed");
    // Charged: never revoked, and its budget stays held.
    assert_eq!(status("order-2").await["payment"]["state"], "unknown");
    let usage = wire(json!({"instrumentId": id, "currency": "USD"}));
    let usage = json_of(&world.payments.usage(&owner(), &usage, now()).await.unwrap());
    assert_eq!(
        usage["day"]["amountUsed"], 1_250,
        "only the charged one: {usage:#}"
    );
    // Freezing again asks again and ends nothing more.
    let again = json_of(
        &world
            .payments
            .freeze(&agent(AGENT), &freeze, now())
            .await
            .unwrap(),
    );
    assert_eq!(again["credentialsRevoked"], 0);
}

#[tokio::test]
async fn a_freeze_goes_ahead_when_the_audit_log_is_down_and_nothing_else_does() {
    let world = World::new();
    let id = world.enrolled().await;
    world.open_mandate(&id, AGENT).await;
    world.seller.review_next();
    world.pay(&agent(AGENT), &id, "order-1").await;
    world.audit_down.store(true, Ordering::Relaxed);

    // A change that can start spending is refused without its audit row.
    assert!(matches!(
        world
            .payments
            .create_mandate(
                &owner(),
                &wire(json!({
                    "instrumentId": id, "agent": OTHER_AGENT,
                    "terms": {
                        "kind": "open", "notAfter": "2027-01-16T12:00:00Z",
                        "policy": limits(2_000, 3_000), "sellers": {"kind": "anyVerified"},
                    },
                })),
                now(),
            )
            .await,
        Err(ServiceError::AuditUnavailable)
    ));
    // The stop is not: the card is frozen and the unused token revoked.
    let freeze = wire(json!({"instrumentId": id, "reason": "odd requests"}));
    let frozen = json_of(
        &world
            .payments
            .freeze(&agent(AGENT), &freeze, now())
            .await
            .unwrap(),
    );
    assert_eq!(frozen["instrument"]["status"], "frozen", "{frozen:#}");
    assert_eq!(frozen["credentialsRevoked"], 1);
    // Who and why are kept with the card, the audit log notwithstanding.
    let seen = json_of(
        &world
            .payments
            .get_instrument(&owner(), &by_card(&id))
            .await
            .unwrap(),
    );
    assert_eq!(seen["instrument"]["freeze"]["by"], AGENT);
    assert_eq!(seen["instrument"]["freeze"]["reason"], "odd requests");
    // Starting to spend again still needs its row.
    assert!(matches!(
        world.payments.unfreeze(&owner(), &by_card(&id), true).await,
        Err(ServiceError::AuditUnavailable)
    ));
}

const SECOND_ADMIN: &str = "did:example:second-admin";

/// `did` as an administrator of the community, with `others` approvals the
/// host collected from other administrators.
fn admin(did: &'static str, others: u32) -> Caller<'static> {
    Caller {
        did,
        co_approvals: others,
        ..owner()
    }
}

impl World {
    /// A community card in `home`, enrolled by `OWNER` as an administrator.
    async fn community_card(&self, admins: &[&str]) -> String {
        *self.directory.admins.lock().unwrap() = admins.iter().map(|a| (*a).to_owned()).collect();
        let enrol = wire(json!({
            "label": "Family card", "railId": SIMULATED_RAIL_ID,
            "scope": {"kind": "contextTree", "path": "home"},
            "policy": limits(5_000, 10_000),
            "governance": {"kind": "administrators"},
        }));
        let response = self.payments.enrol(&owner(), &enrol, now()).await.unwrap();
        let card = json_of(&response);
        assert_eq!(card["instrument"]["governance"]["approvals"], 2, "{card:#}");
        card["instrument"]["instrumentId"]
            .as_str()
            .unwrap()
            .to_owned()
    }
}

#[tokio::test]
async fn a_community_card_with_one_administrator_is_that_administrators_alone() {
    let world = World::new();
    let id = world.community_card(&[OWNER]).await;
    let set = wire(json!({"instrumentId": id, "policy": limits(1_000, 2_000)}));
    world.payments.set_policy(&owner(), &set).await.unwrap();
    // Someone who administers nothing here decides nothing.
    assert!(matches!(
        world
            .payments
            .set_policy(&admin(SECOND_ADMIN, 5), &set)
            .await,
        Err(ServiceError::PermissionDenied)
    ));
}

#[tokio::test]
async fn a_community_card_with_several_administrators_needs_a_quorum_to_widen() {
    let world = World::new();
    let id = world.community_card(&[OWNER]).await;
    // A second administrator arrives: nothing is reconfigured.
    world
        .directory
        .admins
        .lock()
        .unwrap()
        .push(SECOND_ADMIN.to_owned());
    let set = wire(json!({"instrumentId": id, "policy": limits(1_000, 2_000)}));

    // Neither decides alone, the one who enrolled it included.
    for alone in [admin(OWNER, 0), admin(SECOND_ADMIN, 0)] {
        match world.payments.set_policy(&alone, &set).await {
            Err(ServiceError::NeedsApprovals { still_needed, .. }) => assert_eq!(still_needed, 1),
            other => panic!("decided alone: {other:?}"),
        }
    }
    // With the other's approval, either does.
    world
        .payments
        .set_policy(&admin(SECOND_ADMIN, 1), &set)
        .await
        .unwrap();

    // Any one of them stops it, and nobody alone starts it again.
    world
        .payments
        .suspend(&admin(SECOND_ADMIN, 0), &by_card(&id))
        .await
        .unwrap();
    assert!(matches!(
        world.payments.resume(&admin(OWNER, 0), &by_card(&id)).await,
        Err(ServiceError::NeedsApprovals { .. })
    ));
    world
        .payments
        .resume(&admin(OWNER, 1), &by_card(&id))
        .await
        .unwrap();

    // The administrators gone, nobody decides.
    world.directory.admins.lock().unwrap().clear();
    assert!(matches!(
        world.payments.set_policy(&admin(OWNER, 9), &set).await,
        Err(ServiceError::PermissionDenied)
    ));
}

#[tokio::test]
async fn only_an_administrator_of_the_context_enrols_a_community_card() {
    let world = World::new();
    *world.directory.admins.lock().unwrap() = vec![SECOND_ADMIN.to_owned()];
    let enrol = wire(json!({
        "label": "Family card", "railId": SIMULATED_RAIL_ID,
        "scope": {"kind": "contextTree", "path": "home"},
        "policy": limits(5_000, 10_000),
        "governance": {"kind": "administrators", "approvals": 3},
    }));
    assert!(matches!(
        world.payments.enrol(&owner(), &enrol, now()).await,
        Err(ServiceError::PermissionDenied)
    ));
}

#[tokio::test]
async fn every_stop_goes_ahead_when_the_audit_log_is_down_and_resuming_does_not() {
    let world = World::new();
    let id = world.enrolled().await;
    let mandate = world.open_mandate(&id, AGENT).await;
    // One payment with a live credential (held by the seller), one waiting
    // for the owner (an agent with no mandate).
    world.seller.review_next();
    world.pay(&agent(AGENT), &id, "order-1").await;
    world.pay(&agent(OTHER_AGENT), &id, "order-2").await;
    world.audit_down.store(true, Ordering::Relaxed);

    let revoked = world
        .payments
        .revoke_credential(
            &owner(),
            &wire(json!({"instrumentId": id, "reference": "order-1"})),
            now(),
        )
        .await
        .expect("credentials/revoke is a stop");
    assert_eq!(json_of(&revoked)["payment"]["state"], "failed");
    let cancelled = world
        .payments
        .cancel(
            &owner(),
            &wire(json!({"instrumentId": id, "reference": "order-2"})),
            now(),
        )
        .await
        .expect("cancel is a stop");
    assert_eq!(json_of(&cancelled)["payment"]["state"], "denied");
    world
        .payments
        .revoke_mandate(
            &owner(),
            &wire(json!({"instrumentId": id, "mandateId": mandate})),
        )
        .await
        .expect("mandates/revoke is a stop");
    let suspended = world
        .payments
        .suspend(&owner(), &by_card(&id))
        .await
        .expect("instruments/suspend is a stop");
    assert_eq!(json_of(&suspended)["instrument"]["status"], "suspended");
    // Lifting it starts spending again: never without its row.
    assert!(matches!(
        world.payments.resume(&owner(), &by_card(&id)).await,
        Err(ServiceError::AuditUnavailable)
    ));
}

#[test]
fn the_stops_are_named_and_none_of_them_starts_spending() {
    use crate::service::actions;
    let mut stops = actions::STOPS.to_vec();
    stops.sort_unstable();
    assert_eq!(
        stops,
        [
            actions::PAYMENT_CANCEL,
            actions::CREDENTIAL_REVOKE,
            actions::INSTRUMENT_FREEZE,
            actions::INSTRUMENT_SUSPEND,
            actions::MANDATE_REVOKE,
        ]
        .into_iter()
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>(),
        "a change to this list is a decision: add only what can only stop"
    );
}

#[tokio::test]
async fn a_quorum_larger_than_the_administrators_is_every_one_of_them() {
    let world = World::new();
    *world.directory.admins.lock().unwrap() = vec![OWNER.to_owned(), SECOND_ADMIN.to_owned()];
    let enrol = wire(json!({
        "label": "Family card", "railId": SIMULATED_RAIL_ID,
        "scope": {"kind": "contextTree", "path": "home"},
        "policy": limits(5_000, 10_000),
        "governance": {"kind": "administrators", "approvals": 3},
    }));
    let card = json_of(&world.payments.enrol(&owner(), &enrol, now()).await.unwrap());
    let id = card["instrument"]["instrumentId"].as_str().unwrap();
    let set = wire(json!({"instrumentId": id, "policy": limits(1_000, 2_000)}));
    // Three asked for, two administrators: both, and no more, decide.
    match world.payments.set_policy(&admin(OWNER, 0), &set).await {
        Err(ServiceError::NeedsApprovals { still_needed, .. }) => assert_eq!(still_needed, 1),
        other => panic!("decided alone: {other:?}"),
    }
    world
        .payments
        .set_policy(&admin(OWNER, 1), &set)
        .await
        .expect("every administrator approved");
}

/// An administrator who holds no history capability of their own: what they
/// read, they read because they decide for the card.
fn plain_admin(did: &'static str) -> Caller<'static> {
    Caller {
        capabilities: Capabilities {
            history_read: false,
            ..owner().capabilities
        },
        ..admin(did, 0)
    }
}

#[tokio::test]
async fn every_administrator_of_a_community_card_reads_its_history_and_one_who_left_does_not() {
    let world = World::new();
    let id = world.community_card(&[OWNER, SECOND_ADMIN]).await;
    // An agent's payment, waiting for the administrators.
    world.pay(&agent(AGENT), &id, "order-1").await;
    let second = plain_admin(SECOND_ADMIN);

    let listed = json_of(
        &world
            .payments
            .list_payments(&second, &wire(json!({"instrumentId": id})))
            .await
            .unwrap(),
    );
    assert_eq!(
        listed["payments"].as_array().unwrap().len(),
        1,
        "{listed:#}"
    );
    let receipt = world
        .payments
        .receipt(
            &second,
            &wire(json!({"instrumentId": id, "reference": "order-1"})),
        )
        .await
        .unwrap();
    assert_eq!(json_of(&receipt)["reference"], "order-1");
    world
        .payments
        .export_payments(&second, &wire(json!({"instrumentId": id})))
        .await
        .expect("an administrator exports the card's history");
    world
        .payments
        .list_credentials(&second, &wire(json!({"instrumentId": id})))
        .await
        .expect("an administrator lists what may still be charged");

    // No longer an administrator: no longer reads as one.
    *world.directory.admins.lock().unwrap() = vec![OWNER.to_owned()];
    assert!(matches!(
        world
            .payments
            .list_credentials(&second, &wire(json!({"instrumentId": id})))
            .await,
        Err(ServiceError::PermissionDenied)
    ));
    assert!(matches!(
        world
            .payments
            .receipt(
                &second,
                &wire(json!({"instrumentId": id, "reference": "order-1"}))
            )
            .await,
        Err(ServiceError::Declared(codes::PAYMENT_NOT_FOUND))
    ));
}

impl World {
    async fn pay_under(
        &self,
        caller: &Caller<'_>,
        instrument: &str,
        reference: &str,
        mandate: &str,
    ) -> Result<Value, ServiceError> {
        self.payments
            .pay(
                caller,
                &wire(json!({
                    "reference": reference, "instrumentId": instrument,
                    "context": "home/shopping", "target": TARGET, "mandateId": mandate,
                })),
                now(),
            )
            .await
            .map(|response| json_of(&response))
    }
}

#[tokio::test]
async fn one_agents_spending_never_uses_another_agents_mandate() {
    let world = World::new();
    let id = world.enrolled().await;
    // Each mandate: 3,000 a day; each payment 1,250.
    world.open_mandate(&id, AGENT).await;
    world.open_mandate(&id, OTHER_AGENT).await;
    for reference in ["a-1", "a-2"] {
        assert_eq!(
            world.pay(&agent(AGENT), &id, reference).await["next"],
            "paid"
        );
    }
    // Counted against the card as a whole, 2,500 spent would leave the
    // other agent's 3,000 a day room for none; it is the other's own.
    for reference in ["b-1", "b-2"] {
        let paid = world.pay(&agent(OTHER_AGENT), &id, reference).await;
        assert_eq!(paid["next"], "paid", "{paid:#}");
    }
    let third = world.pay(&agent(AGENT), &id, "a-3").await;
    assert_eq!(third["payment"]["reason"], "overBudget", "{third:#}");
}

#[tokio::test]
async fn a_payment_named_under_a_mandate_draws_on_that_mandate_alone() {
    let world = World::new();
    let id = world.enrolled().await;
    let first = world.open_mandate(&id, AGENT).await;
    let second = world.open_mandate(&id, AGENT).await;
    let others = world.open_mandate(&id, OTHER_AGENT).await;
    let me = agent(AGENT);

    for reference in ["a-1", "a-2"] {
        let paid = world.pay_under(&me, &id, reference, &first).await.unwrap();
        assert_eq!(paid["payment"]["mandateId"], first.as_str(), "{paid:#}");
    }
    // The first is spent for the day; the second is not drawn on for it.
    let over = world.pay_under(&me, &id, "a-3", &first).await.unwrap();
    assert_eq!(over["payment"]["reason"], "overBudget", "{over:#}");
    let paid = world.pay_under(&me, &id, "b-1", &second).await.unwrap();
    assert_eq!(paid["payment"]["mandateId"], second.as_str());

    // Only an open mandate of the caller's on this card can be named.
    for named in ["mnd_nobody", others.as_str()] {
        assert!(matches!(
            world.pay_under(&me, &id, "c-1", named).await,
            Err(ServiceError::Declared(codes::MANDATE_NOT_FOUND))
        ));
    }
    // A reference is one payment: under another mandate it is another.
    assert!(matches!(
        world.pay_under(&me, &id, "b-1", &first).await,
        Err(ServiceError::Declared(codes::REFERENCE_REUSED))
    ));
    assert!(matches!(
        world.try_pay(&me, &id, "b-1", TARGET).await,
        Err(ServiceError::Declared(codes::REFERENCE_REUSED))
    ));
}

impl World {
    /// `pay` with a `maxAmount`.
    async fn pay_at_most(
        &self,
        caller: &Caller<'_>,
        instrument: &str,
        reference: &str,
        max: Value,
    ) -> Result<Value, ServiceError> {
        self.payments
            .pay(
                caller,
                &wire(json!({
                    "reference": reference, "instrumentId": instrument,
                    "context": "home/shopping", "target": TARGET, "maxAmount": max,
                })),
                now(),
            )
            .await
            .map(|r| json_of(&r))
    }
}

#[tokio::test]
async fn a_seller_asking_more_than_max_amount_is_denied_before_anything_is_held() {
    let world = World::new();
    let id = world.enrolled().await;
    world.open_mandate(&id, AGENT).await;

    // The simulated seller asks 12.50 USD.
    let low = world
        .pay_at_most(
            &agent(AGENT),
            &id,
            "order-low",
            json!({"amount": 1_000, "currency": "USD"}),
        )
        .await
        .unwrap();
    assert_eq!(low["next"], "ended", "{low}");
    assert_eq!(low["payment"]["state"], "denied");
    assert_eq!(low["payment"]["reason"], "overMaxAmount");
    let other = world
        .pay_at_most(
            &agent(AGENT),
            &id,
            "order-eur",
            json!({"amount": 5_000, "currency": "EUR"}),
        )
        .await
        .unwrap();
    assert_eq!(other["payment"]["reason"], "overMaxAmount");
    assert!(
        world
            .rail
            .events(Default::default())
            .await
            .unwrap()
            .events
            .is_empty()
    );

    let ok = world
        .pay_at_most(
            &agent(AGENT),
            &id,
            "order-ok",
            json!({"amount": 1_250, "currency": "USD"}),
        )
        .await
        .unwrap();
    assert_eq!(ok["next"], "paid", "{ok}");

    // The ceiling is part of what the reference names.
    let changed = world
        .pay_at_most(
            &agent(AGENT),
            &id,
            "order-ok",
            json!({"amount": 2_000, "currency": "USD"}),
        )
        .await;
    assert!(
        matches!(changed, Err(ServiceError::Declared(c)) if c == codes::REFERENCE_REUSED),
        "{changed:?}"
    );
}

/// A rail that enrols by an account link: pending until the owner hands
/// back the state it gave out, then enrolled.
#[derive(Default)]
struct LinkingRail {
    linked: std::sync::Mutex<Vec<String>>,
    forgotten: std::sync::Mutex<Vec<String>>,
    /// Set to take the provider down for `forget_enrolment`.
    down: std::sync::atomic::AtomicBool,
    /// Lists `PLUGIN` alone, not `KEYRING` too.
    one_redirect: bool,
}

const PLUGIN: &str = "https://plugin.example/payments";
const KEYRING: &str = "https://keyring.example/linked";
const LINKING_STATE: &str = "state-0123456789abcdef";

#[async_trait::async_trait]
impl Rail for LinkingRail {
    fn describe(&self) -> crate::rail::RailDescriptor {
        crate::rail::RailDescriptor {
            id: crate::model::RailId::new("org.example.linking").unwrap(),
            api_version: "1".to_owned(),
            enrolment: crate::rail::EnrolmentKind::AccountLink,
            credential_kinds: vec![crate::rail::CredentialKind::SharedPaymentToken],
            enforces: crate::rail::ProviderEnforcement::default(),
            prompts_owner_each_payment: true,
            reporting: crate::rail::Reporting::Polling,
            currencies: vec![Currency::new("USD").unwrap()],
            modes: vec![DeploymentMode::Personal],
            hosts: Vec::new(),
        }
    }
    fn enrolment_redirect(
        &self,
        asked: Option<&str>,
    ) -> Result<Option<String>, crate::rail::RailError> {
        let listed = [PLUGIN.to_owned(), KEYRING.to_owned()];
        let listed = if self.one_redirect {
            &listed[..1]
        } else {
            &listed
        };
        crate::link::choose_redirect(listed, asked).map(Some)
    }
    async fn enrol(
        &self,
        request: crate::rail::EnrolRequest,
    ) -> Result<crate::rail::EnrolOutcome, crate::rail::RailError> {
        if self
            .linked
            .lock()
            .unwrap()
            .contains(&request.idempotency_key)
        {
            Ok(crate::rail::EnrolOutcome::Enrolled {
                provider_reference: format!("{}/pm_1", request.idempotency_key),
                brand: None,
                last_four: None,
            })
        } else {
            let redirect = request.redirect_uri.unwrap();
            Ok(crate::rail::EnrolOutcome::Continue {
                url: format!(
                    "https://provider.example/auth?state={LINKING_STATE}&redirect_uri={redirect}"
                ),
            })
        }
    }
    async fn finish_enrolment(
        &self,
        enrolment: crate::rail::EnrolReturn,
    ) -> Result<(), crate::rail::RailError> {
        if enrolment.state != LINKING_STATE || enrolment.owner != OWNER {
            return Err(crate::rail::RailError::Rejected("not waiting".into()));
        }
        self.linked.lock().unwrap().push(enrolment.idempotency_key);
        Ok(())
    }
    async fn forget_enrolment(&self, key: &str) -> Result<(), crate::rail::RailError> {
        if self.down.load(Ordering::Relaxed) {
            return Err(crate::rail::RailError::Unavailable);
        }
        self.forgotten.lock().unwrap().push(key.to_owned());
        Ok(())
    }
    async fn mint(
        &self,
        _: crate::rail::MintRequest,
    ) -> Result<crate::rail::MintOutcome, crate::rail::RailError> {
        Err(crate::rail::RailError::Unavailable)
    }
    async fn revoke(
        &self,
        _: &crate::rail::CredentialRef,
    ) -> Result<crate::rail::RevokeOutcome, crate::rail::RailError> {
        Err(crate::rail::RailError::Unavailable)
    }
    async fn lookup(
        &self,
        _: &crate::model::PaymentReference,
    ) -> Result<Option<crate::rail::ProviderRecord>, crate::rail::RailError> {
        Err(crate::rail::RailError::Unavailable)
    }
    async fn events(
        &self,
        since: crate::rail::Cursor,
    ) -> Result<crate::rail::EventPage, crate::rail::RailError> {
        Ok(crate::rail::EventPage {
            events: Vec::new(),
            next: since,
        })
    }
}

#[tokio::test]
async fn an_account_link_is_handed_back_by_its_owner_and_activates_the_instrument() {
    let dir = tempfile::tempdir().unwrap();
    let mut names = vta_keyspaces::PAYMENTS.to_vec();
    names.extend([vta_keyspaces::AUDIT, vta_keyspaces::AUDIT_KEY]);
    let store = vti_common::store::test_fixture::open_with_keyspaces(dir.path(), &names)
        .unwrap()
        .with_layouts(vta_keyspaces::layouts::LAYOUTS);
    let audit = store.keyspace(vta_keyspaces::AUDIT).unwrap();
    let sink = vta_audit::shared_chained_sink(
        audit.clone(),
        store.keyspace(vta_keyspaces::AUDIT_KEY).unwrap(),
    );
    let rail = Arc::new(LinkingRail::default());
    let seller = Arc::new(SimulatedSeller::new(Arc::new(SimulatedRail::new()), now()));
    let directory = Arc::new(TestDirectory::default());
    *directory.home.lock().unwrap() = Some(now() - crate::time::days(1));
    let payments = Payments::new(
        PaymentStores::open(&store).unwrap(),
        vec![rail.clone() as Arc<dyn Rail>],
        seller,
        sink,
        Arc::new(|| "ins_link".to_owned()),
        DeploymentMode::Personal,
        EngineConfig::default(),
        directory,
    );
    let enrolled = payments
        .enrol(
            &owner(),
            &wire(json!({
                "label": "Link wallet", "railId": "org.example.linking",
                "redirectUri": PLUGIN,
                "scope": {"kind": "vta"}, "policy": limits(5_000, 10_000),
            })),
            now(),
        )
        .await
        .unwrap();
    assert_eq!(json_of(&enrolled)["instrument"]["status"], "pending");
    let authorize = |caller: Caller<'static>, state: &'static str| {
        let payments = payments.clone();
        async move {
            payments
                .authorize(
                    &caller,
                    &wire(json!({"instrumentId": "ins_link", "state": state, "code": "c_1"})),
                )
                .await
        }
    };

    // Only the owner hands one in: another party does not see the instrument.
    let mut stranger = owner();
    stranger.did = "did:example:stranger";
    assert!(authorize(stranger, LINKING_STATE).await.is_err());
    // A state the rail did not give out links nothing.
    assert!(matches!(
        authorize(owner(), "state-not-the-one-given").await,
        Err(ServiceError::Declared(codes::AUTHORIZATION_REFUSED))
    ));
    let linked = json_of(&authorize(owner(), LINKING_STATE).await.unwrap());
    assert_eq!(linked["instrument"]["status"], "active");
    // A repeat is answered as it stands, and the rail is not asked again.
    let again = json_of(&authorize(owner(), LINKING_STATE).await.unwrap());
    assert_eq!(again["instrument"]["status"], "active");
    assert_eq!(rail.linked.lock().unwrap().len(), 1);

    // The code is never in the audit record.
    let rows = audit.prefix_iter_raw(Vec::<u8>::new()).await.unwrap();
    let all: String = rows
        .iter()
        .map(|(_, value)| String::from_utf8_lossy(value).into_owned())
        .collect();
    assert!(all.contains(actions::INSTRUMENT_AUTHORIZE));
    assert!(!all.contains("c_1"), "the code is not audited");

    // Deleting the instrument ends the link at the provider.
    payments
        .delete(&owner(), &wire(json!({"instrumentId": "ins_link"})))
        .await
        .unwrap();
    assert_eq!(*rail.forgotten.lock().unwrap(), vec!["ins_link".to_owned()]);
}

/// A VTA whose one rail links accounts, and the audit log it writes.
struct LinkingWorld {
    _dir: tempfile::TempDir,
    stores: PaymentStores,
    payments: Payments,
    rail: Arc<LinkingRail>,
    audit: vti_common::store::KeyspaceHandle,
    audit_down: Arc<std::sync::atomic::AtomicBool>,
}

impl LinkingWorld {
    fn new() -> Self {
        let World {
            _dir,
            audit,
            audit_down,
            payments,
            ..
        } = World::new();
        let rail = Arc::new(LinkingRail::default());
        let payments = payments.with_rails(vec![rail.clone() as Arc<dyn Rail>]);
        Self {
            _dir,
            stores: payments.stores().clone(),
            payments,
            rail,
            audit,
            audit_down,
        }
    }

    /// Enrols an instrument of the owner's, linked unless `pending`.
    async fn enrolled(&self, pending: bool) -> String {
        let response = self
            .payments
            .enrol(
                &owner(),
                &wire(json!({
                    "label": "Link wallet", "railId": "org.example.linking",
                "redirectUri": PLUGIN,
                    "scope": {"kind": "vta"}, "policy": limits(5_000, 10_000),
                })),
                now(),
            )
            .await
            .unwrap();
        let id = json_of(&response)["instrument"]["instrumentId"]
            .as_str()
            .unwrap()
            .to_owned();
        if !pending {
            let payload = json!({"instrumentId": id, "state": LINKING_STATE, "code": "c_1"});
            self.payments
                .authorize(&owner(), &wire(payload))
                .await
                .unwrap();
        }
        id
    }

    async fn unlink_rows(&self) -> usize {
        let rows = self.audit.prefix_iter_raw(Vec::<u8>::new()).await.unwrap();
        let action = format!("\"{}\"", actions::INSTRUMENT_UNLINK);
        rows.iter()
            .filter(|(_, row)| String::from_utf8_lossy(row).contains(&action))
            .count()
    }
}

#[tokio::test]
async fn a_deleted_owners_account_links_end_and_nobody_elses() {
    use crate::model::InstrumentStatus;
    let world = LinkingWorld::new();
    let linked = world.enrolled(false).await;
    let pending = world.enrolled(true).await;

    // Another party's DID: nothing of the owner's is touched.
    let none = world.payments.end_links_of(AGENT, now()).await.unwrap();
    assert_eq!(none, crate::service::EndedLinks::default());
    assert!(world.rail.forgotten.lock().unwrap().is_empty());

    let ended = world.payments.end_links_of(OWNER, now()).await.unwrap();
    assert_eq!((ended.ended, ended.waiting), (2, 0));
    let mut forgotten = world.rail.forgotten.lock().unwrap().clone();
    forgotten.sort();
    let mut both = vec![linked.clone(), pending.clone()];
    both.sort();
    assert_eq!(forgotten, both);
    for id in [&linked, &pending] {
        let record = world.stores.instrument(id).await.unwrap().unwrap();
        assert_eq!(record.instrument.status, InstrumentStatus::Suspended);
        assert!(record.instrument.rails.is_empty());
        assert!(record.pending_rail.is_none(), "it cannot be linked again");
    }
    assert_eq!(world.unlink_rows().await, 2);

    // Again: the provider is asked, in case a link was being made meanwhile,
    // and nothing more is recorded.
    let again = world.payments.end_links_of(OWNER, now()).await.unwrap();
    assert_eq!((again.ended, again.waiting), (0, 0));
    assert_eq!(world.unlink_rows().await, 2);
}

#[tokio::test]
async fn a_link_its_provider_could_not_end_waits_and_ends_on_a_later_pass() {
    let world = LinkingWorld::new();
    let id = world.enrolled(false).await;
    world.rail.down.store(true, Ordering::Relaxed);
    let down = world.payments.end_links_of(OWNER, now()).await.unwrap();
    assert_eq!((down.ended, down.waiting), (0, 1));
    let record = world.stores.instrument(&id).await.unwrap().unwrap();
    assert_eq!(record.instrument.rails.len(), 1, "still to be ended");
    assert_eq!(world.unlink_rows().await, 0);

    world.rail.down.store(false, Ordering::Relaxed);
    // The audit log is down: the link is ended all the same, and recorded
    // once the log is back.
    world.audit_down.store(true, Ordering::Relaxed);
    let unrecorded = world.payments.end_links_of(OWNER, now()).await.unwrap();
    assert_eq!((unrecorded.ended, unrecorded.waiting), (0, 1));
    assert_eq!(*world.rail.forgotten.lock().unwrap(), vec![id.clone()]);
    world.audit_down.store(false, Ordering::Relaxed);
    let up = world.payments.end_links_of(OWNER, now()).await.unwrap();
    assert_eq!((up.ended, up.waiting), (1, 0));
    assert_eq!(world.unlink_rows().await, 1);
}

#[tokio::test]
async fn a_payment_method_that_is_not_an_account_link_survives_its_owners_deletion() {
    let world = World::new();
    let id = world.enrolled().await;
    let ended = world.payments.end_links_of(OWNER, now()).await.unwrap();
    assert_eq!((ended.ended, ended.waiting), (0, 0));
    assert_eq!(world.instrument_status(&id).await, "active");
}

#[tokio::test]
async fn a_link_on_a_rail_no_longer_configured_is_still_waiting() {
    let world = LinkingWorld::new();
    world.enrolled(false).await;
    let without = world.payments.clone().with_rails(Vec::new());
    let ended = without.end_links_of(OWNER, now()).await.unwrap();
    assert_eq!((ended.ended, ended.waiting), (0, 1));
}

fn link_request(redirect: Option<&str>) -> Value {
    let mut request = json!({
        "label": "Link wallet", "railId": "org.example.linking",
        "scope": {"kind": "contextTree", "path": "home"}, "policy": limits(5_000, 10_000),
    });
    if let Some(redirect) = redirect {
        request["redirectUri"] = json!(redirect);
    }
    request
}

#[tokio::test]
async fn an_enrolment_names_a_listed_redirect_exactly_and_keeps_it() {
    let world = LinkingWorld::new();
    let enrol = |redirect: Option<&'static str>| {
        let payments = world.payments.clone();
        async move {
            payments
                .enrol(&owner(), &wire(link_request(redirect)), now())
                .await
        }
    };
    // Unlisted, near a listed one, and none named with two listed: refused,
    // each with its own code, and nothing is stored.
    for (redirect, code) in [
        (Some("https://evil.example/"), codes::REDIRECT_NOT_ALLOWED),
        (
            Some("https://keyring.example/linked/"),
            codes::REDIRECT_NOT_ALLOWED,
        ),
        (
            Some("https://keyring.example/linked?next=x"),
            codes::REDIRECT_NOT_ALLOWED,
        ),
        (None, codes::REDIRECT_REQUIRED),
    ] {
        let refused = enrol(redirect).await;
        assert!(
            matches!(refused, Err(ServiceError::Declared(c)) if c == code),
            "{redirect:?}: {refused:?}"
        );
    }
    assert!(world.stores.instruments().await.unwrap().is_empty());

    let made = json_of(&enrol(Some(KEYRING)).await.unwrap());
    let url = made["ownerActionUrl"].as_str().unwrap();
    assert!(url.ends_with(&format!("redirect_uri={KEYRING}")), "{url}");
    let id = made["instrument"]["instrumentId"].as_str().unwrap();
    let kept = world.stores.instrument(id).await.unwrap().unwrap();
    assert_eq!(kept.pending_redirect.as_deref(), Some(KEYRING));

    // One listed: none need be named, and the choice is kept all the same.
    let rail = Arc::new(LinkingRail {
        one_redirect: true,
        ..LinkingRail::default()
    });
    let single = world.payments.clone().with_rails(vec![rail]);
    let made = single
        .enrol(&owner(), &wire(link_request(None)), now())
        .await
        .unwrap();
    let id = json_of(&made)["instrument"]["instrumentId"].clone();
    let kept = world.stores.instrument(id.as_str().unwrap()).await;
    assert_eq!(
        kept.unwrap().unwrap().pending_redirect.as_deref(),
        Some(PLUGIN)
    );
}

#[tokio::test]
async fn a_redirect_named_to_a_rail_that_takes_none_is_refused_not_ignored() {
    let world = World::new();
    let mut request = link_request(Some(PLUGIN));
    request["railId"] = json!(crate::simulated::SIMULATED_RAIL_ID);
    let refused = world.payments.enrol(&owner(), &wire(request), now()).await;
    assert!(
        matches!(
            refused,
            Err(ServiceError::Declared(codes::REDIRECT_NOT_ALLOWED))
        ),
        "{refused:?}"
    );
}

#[tokio::test]
async fn a_pending_links_page_is_given_again_to_its_owner_only_and_never_once_it_is_over() {
    let world = LinkingWorld::new();
    let made = world
        .payments
        .enrol(&owner(), &wire(link_request(Some(KEYRING))), now())
        .await
        .unwrap();
    let made = json_of(&made);
    let id = made["instrument"]["instrumentId"]
        .as_str()
        .unwrap()
        .to_owned();
    let ask = || wire(json!({ "instrumentId": id }));

    // The owner: the same page, for the same application.
    let again = json_of(
        &world
            .payments
            .get_instrument(&owner(), &ask())
            .await
            .unwrap(),
    );
    assert!(made["ownerActionUrl"].is_string());
    assert_eq!(again["ownerActionUrl"], made["ownerActionUrl"]);

    // An agent that may read the instrument, one that also may enrol its
    // own, and the owner without the capability to enrol: no page.
    let mut reader = owner();
    reader.did = AGENT;
    reader.capabilities.instrument_manage = false;
    let mut manager = owner();
    manager.did = AGENT;
    let mut unable = owner();
    unable.capabilities.instrument_manage = false;
    for caller in [reader, manager, unable] {
        let seen = json_of(
            &world
                .payments
                .get_instrument(&caller, &ask())
                .await
                .unwrap(),
        );
        assert_eq!(seen["instrument"]["status"], "pending");
        assert!(seen.get("ownerActionUrl").is_none(), "{seen}");
    }

    // Not in the audit log.
    let rows = world.audit.prefix_iter_raw(Vec::<u8>::new()).await.unwrap();
    assert!(
        rows.iter()
            .all(|(_, row)| !String::from_utf8_lossy(row).contains(LINKING_STATE))
    );

    // Active: gone, and so is what the enrolment kept.
    let payload = json!({"instrumentId": id, "state": LINKING_STATE, "code": "c_1"});
    world
        .payments
        .authorize(&owner(), &wire(payload))
        .await
        .unwrap();
    let active = json_of(
        &world
            .payments
            .get_instrument(&owner(), &ask())
            .await
            .unwrap(),
    );
    assert_eq!(active["instrument"]["status"], "active");
    assert!(active.get("ownerActionUrl").is_none());
    let kept = world.stores.instrument(&id).await.unwrap().unwrap();
    assert!(kept.pending_redirect.is_none());

    // Ended before it was finished, or deleted: gone as well.
    let ended = world.enrolled(true).await;
    world.payments.end_links_of(OWNER, now()).await.unwrap();
    let deleted = world.enrolled(true).await;
    world
        .payments
        .delete(&owner(), &wire(json!({ "instrumentId": deleted })))
        .await
        .unwrap();
    for (id, status) in [(ended, "suspended"), (deleted, "removed")] {
        let ask = wire(json!({ "instrumentId": id }));
        let seen = json_of(&world.payments.get_instrument(&owner(), &ask).await.unwrap());
        assert_eq!(seen["instrument"]["status"], status);
        assert!(seen.get("ownerActionUrl").is_none(), "{seen}");
    }
}
