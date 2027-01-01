//! The SDK's voter and trustee methods made for elections registered under
//! `voting/election/register/0.5` send exactly the version they are named for, and the ones a
//! caller already uses still send what they did.

use std::future::Future;
use std::sync::Arc;

use serde_json::{Value, json};
use vta_sdk::client::VtaClient;
use vta_sdk::client::loopback::RecordingSink;
use vta_sdk::error::VtaError;

/// The task the call is for: the SDK holds a payload to its task's published schema before it
/// sends it, and names the task it refused an empty one for.
async fn sent<F>(call: impl FnOnce(VtaClient, Value) -> F) -> String
where
    F: Future<Output = Result<Value, VtaError>>,
{
    let sink = Arc::new(RecordingSink::new());
    let refused = call(VtaClient::loopback(sink.clone()), json!({}))
        .await
        .expect_err("an empty payload conforms to no task")
        .to_string();
    assert!(sink.recorded().is_empty(), "nothing is sent");
    let (_, task) = refused
        .split_once("/spec/vta/pcs/")
        .expect("a vta/pcs task");
    task.split(':').next().unwrap_or_default().into()
}

macro_rules! sends {
    ($($method:ident => $task:literal),+ $(,)?) => {
        $(assert_eq!(sent(|c, p| async move { c.$method(p).await }).await, $task);)+
    };
}

#[tokio::test]
async fn each_versioned_method_sends_its_own_version() {
    sends! {
        pcs_voter_read_0_9_json => "voter/read/0.9",
        pcs_voter_register_0_6_json => "voter/register/0.6",
        pcs_voter_register_0_7_json => "voter/register/0.7",
        pcs_vote_0_6_json => "vote/0.6",
        pcs_vote_0_7_json => "vote/0.7",
        pcs_vote_encrypted_0_6_json => "vote-encrypted/0.6",
        pcs_voter_receipt_0_2_json => "voter/receipt/0.2",
        pcs_trustee_enrol_0_5_json => "trustee/enrol/0.5",
        pcs_trustee_deal_0_6_json => "trustee/deal/0.6",
        pcs_trustee_keys_0_6_json => "trustee/keys/0.6",
        pcs_trustee_justify_0_6_json => "trustee/justify/0.6",
        pcs_trustee_read_0_5_json => "trustee/read/0.5",
        pcs_trustee_decrypt_0_3_json => "trustee/decrypt/0.3",
    }
}

#[tokio::test]
async fn the_unversioned_methods_send_what_they_did() {
    sends! {
        pcs_voter_read_json => "voter/read/0.6",
        pcs_voter_register_json => "voter/register/0.5",
        pcs_vote_json => "vote/0.4",
        pcs_vote_encrypted_json => "vote-encrypted/0.5",
        pcs_voter_receipt_json => "voter/receipt/0.1",
    }
}
