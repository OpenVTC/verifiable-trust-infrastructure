use std::collections::BTreeMap;

use ed25519_dalek::SigningKey;
use vti_common::config::StoreConfig;
use vti_common::store::{KeyspaceHandle, Store};

use super::*;
use crate::sink::ChainedKeyspaceAuditSink;
use crate::{AuditSink as _, PRUNE_WATERMARK_KEY, PruneWatermark};
use vta_sdk::protocols::audit_management::list::AuditLogEntry;

const VM: &str = "did:webvh:scid:vta.example#key-0";

struct Fixture {
    audit: KeyspaceHandle,
    checkpoints: KeyspaceHandle,
    sink: ChainedKeyspaceAuditSink,
    _dir: tempfile::TempDir,
}

fn fixture() -> Fixture {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = Store::open(&StoreConfig {
        data_dir: dir.path().to_path_buf(),
    })
    .expect("store")
    .with_layouts(vta_keyspaces::layouts::LAYOUTS);
    let audit = store.keyspace("audit").expect("audit");
    let key = store.keyspace("audit_key").expect("audit_key");
    let checkpoints = store.keyspace("audit_checkpoint").expect("checkpoints");
    Fixture {
        sink: ChainedKeyspaceAuditSink::new(audit.clone(), key),
        audit,
        checkpoints,
        _dir: dir,
    }
}

fn signer() -> SigningKey {
    SigningKey::from_bytes(&[7; 32])
}

fn keys() -> BTreeMap<String, Vec<u8>> {
    BTreeMap::from([(VM.to_string(), signer().verifying_key().to_bytes().to_vec())])
}

async fn write(f: &Fixture, n: usize) {
    for i in 0..n {
        f.sink
            .record(&AuditLogEntry {
                id: Uuid::new_v4().to_string(),
                timestamp: 1_700_000_000,
                action: format!("op.{i}"),
                actor: "did:key:z6MkA".to_string(),
                resource: None,
                outcome: "success".to_string(),
                channel: None,
                context_id: None,
                detail: None,
            })
            .await
            .expect("record");
    }
}

async fn emit(f: &Fixture) -> Option<AuditCheckpoint> {
    emit_checkpoint(
        &f.audit,
        &f.checkpoints,
        &signer(),
        VM,
        affinidi_time::now(),
    )
    .await
    .expect("emit")
}

/// The chained rows, oldest first.
async fn log_rows(f: &Fixture) -> Vec<(Vec<u8>, VtaAuditEnvelope)> {
    let mut rows = f.audit.prefix_iter_raw("log:").await.expect("scan");
    rows.sort_by(|(a, _), (b, _)| a.cmp(b));
    rows.into_iter()
        .filter_map(|(k, v)| serde_json::from_slice(&v).ok().map(|e| (k, e)))
        .collect()
}

#[tokio::test]
async fn a_checkpoint_over_the_log_verifies_and_reports_what_it_does_not_cover() {
    let f = fixture();
    write(&f, 3).await;
    let cp = emit(&f).await.expect("a first checkpoint");
    write(&f, 2).await;

    let found = verify(&f.audit, &f.checkpoints, &keys()).await;
    assert_eq!(found.status, "consistent", "{found:?}");
    assert_eq!(found.verified_checkpoints, 1);
    assert_eq!(found.attested_entries, Some(cp.entry_count));
    assert_eq!(found.unattested_entries, Some(2));
}

#[tokio::test]
async fn a_tick_with_nothing_new_emits_nothing() {
    let f = fixture();
    write(&f, 2).await;
    assert!(emit(&f).await.is_some());
    assert!(emit(&f).await.is_none(), "nothing written since");
}

#[tokio::test]
async fn a_shortened_log_is_truncation_and_is_never_signed_over() {
    let f = fixture();
    write(&f, 4).await;
    emit(&f).await.expect("checkpoint");
    let (last, _) = log_rows(&f).await.pop().expect("a row");
    f.audit.remove(last).await.expect("remove");

    let found = verify(&f.audit, &f.checkpoints, &keys()).await;
    assert_eq!(found.status, "truncated", "{found:?}");
    assert!(
        emit_checkpoint(
            &f.audit,
            &f.checkpoints,
            &signer(),
            VM,
            affinidi_time::now()
        )
        .await
        .is_err(),
        "a count below a signed one must never be signed"
    );
}

#[tokio::test]
async fn an_altered_anchor_is_a_head_mismatch() {
    let f = fixture();
    write(&f, 3).await;
    emit(&f).await.expect("checkpoint");
    let (key, mut env) = log_rows(&f).await.pop().expect("a row");
    env.entry_hash = [9; 32];
    f.audit.insert(key, &env).await.expect("rewrite");

    let found = verify(&f.audit, &f.checkpoints, &keys()).await;
    assert_eq!(found.status, "headMismatch", "{found:?}");
}

/// The VTA's log is pruned; the VTC's is not. An honest sweep leaves a
/// watermark counting what it removed, and the count a checkpoint attests is
/// pruned plus live — so retention never reads as truncation, and a checkpoint
/// whose anchor was swept away is still checked by its count.
#[tokio::test]
async fn an_honest_retention_sweep_is_not_truncation() {
    let f = fixture();
    write(&f, 4).await;
    emit(&f).await.expect("checkpoint");

    // Sweep the oldest three chained rows the way retention does: remove them
    // and record how many went and the hash of the newest one removed.
    let rows = log_rows(&f).await;
    let swept: Vec<_> = rows
        .iter()
        .filter(|(_, e)| e.schema_version >= 2)
        .take(3)
        .collect();
    for (key, _) in &swept {
        f.audit.remove(key.clone()).await.expect("remove");
    }
    f.audit
        .insert(
            PRUNE_WATERMARK_KEY.to_string(),
            &PruneWatermark {
                head: hex::encode(swept.last().expect("swept").1.entry_hash),
                pruned_entries: swept.len(),
                pruned_at: vta_sdk::tt_time::now_rfc3339_offset(),
            },
        )
        .await
        .expect("watermark");
    write(&f, 1).await;

    let found = verify(&f.audit, &f.checkpoints, &keys()).await;
    assert_eq!(found.status, "consistent", "{found:?}");
    assert_eq!(found.unattested_entries, Some(1));
    assert!(
        emit(&f).await.is_some(),
        "and the next checkpoint is signed"
    );
}

#[tokio::test]
async fn a_checkpoint_signed_by_a_key_this_vta_does_not_hold_is_unverifiable() {
    let f = fixture();
    write(&f, 1).await;
    emit(&f).await.expect("checkpoint");
    let found = verify(&f.audit, &f.checkpoints, &BTreeMap::new()).await;
    assert_eq!(found.status, "unverifiable", "{found:?}");
}

#[tokio::test]
async fn a_forged_signature_breaks_the_checkpoint_chain() {
    let f = fixture();
    write(&f, 1).await;
    emit(&f).await.expect("checkpoint");
    let other = SigningKey::from_bytes(&[8; 32]);
    let wrong = BTreeMap::from([(VM.to_string(), other.verifying_key().to_bytes().to_vec())]);
    let found = verify(&f.audit, &f.checkpoints, &wrong).await;
    assert_eq!(found.status, "chainBroken", "{found:?}");
}

#[tokio::test]
async fn an_empty_store_has_no_checkpoints() {
    let f = fixture();
    let found = verify(&f.audit, &f.checkpoints, &keys()).await;
    assert_eq!(found.status, "noCheckpoints", "{found:?}");
}

/// Remove the oldest `n` chained rows the way retention does, advancing the
/// watermark past them.
async fn sweep_oldest(f: &Fixture, n: usize) {
    let rows = log_rows(f).await;
    let swept: Vec<_> = rows
        .iter()
        .filter(|(_, e)| e.schema_version >= 2)
        .take(n)
        .collect();
    for (key, _) in &swept {
        f.audit.remove(key.clone()).await.expect("remove");
    }
    let before = crate::prune_watermark(&f.audit)
        .await
        .expect("watermark")
        .map_or(0, |w| w.pruned_entries);
    f.audit
        .insert(
            PRUNE_WATERMARK_KEY.to_string(),
            &PruneWatermark {
                head: hex::encode(swept.last().expect("swept").1.entry_hash),
                pruned_entries: before + swept.len(),
                pruned_at: vta_sdk::tt_time::now_rfc3339_offset(),
            },
        )
        .await
        .expect("watermark");
}

async fn whole_log(f: &Fixture) -> ChainState {
    measure_chain(&f.audit, None).await.expect("measure").0
}

#[tokio::test]
async fn a_checkpoint_counts_only_what_was_written_since_the_last() {
    let f = fixture();
    write(&f, 3).await;
    let first = emit(&f).await.expect("first");
    write(&f, 4).await;

    let since = measure_since(&f.audit, &first)
        .await
        .expect("measure")
        .expect("the new rows chain onto the signed head");
    assert_eq!(since, whole_log(&f).await);
    assert_eq!(since.entry_count, first.entry_count + 4);

    let second = emit(&f).await.expect("second");
    assert_eq!(second.entry_count, first.entry_count + 4);
    let found = verify(&f.audit, &f.checkpoints, &keys()).await;
    assert_eq!(found.status, "consistent", "{found:?}");
}

#[tokio::test]
async fn nothing_new_since_the_last_checkpoint_measures_as_its_head() {
    let f = fixture();
    write(&f, 2).await;
    let cp = emit(&f).await.expect("checkpoint");
    let since = measure_since(&f.audit, &cp)
        .await
        .expect("measure")
        .expect("the anchor is the newest row");
    assert_eq!(since, whole_log(&f).await);
    assert_eq!((since.head, since.entry_count), (cp.head, cp.entry_count));
}

#[tokio::test]
async fn an_honest_sweep_below_the_head_leaves_the_shortcut_exact() {
    let f = fixture();
    write(&f, 4).await;
    let cp = emit(&f).await.expect("checkpoint");
    sweep_oldest(&f, 2).await;
    write(&f, 2).await;

    let since = measure_since(&f.audit, &cp)
        .await
        .expect("measure")
        .expect("the anchor survived the sweep");
    assert_eq!(since, whole_log(&f).await);
}

#[tokio::test]
async fn a_pruned_anchor_falls_back_to_the_whole_log() {
    let f = fixture();
    write(&f, 3).await;
    let cp = emit(&f).await.expect("checkpoint");
    let chained = log_rows(&f)
        .await
        .iter()
        .filter(|(_, e)| e.schema_version >= 2)
        .count();
    sweep_oldest(&f, chained).await;
    write(&f, 1).await;

    assert_eq!(measure_since(&f.audit, &cp).await.expect("measure"), None);
    let next = emit(&f).await.expect("signed from the whole log");
    assert_eq!(next.entry_count, whole_log(&f).await.entry_count);
}

#[tokio::test]
async fn a_new_row_that_does_not_chain_falls_back_to_the_whole_log() {
    let f = fixture();
    write(&f, 2).await;
    let cp = emit(&f).await.expect("checkpoint");
    write(&f, 3).await;
    let rows = log_rows(&f).await;
    let (middle, _) = &rows[rows.len() - 2];
    f.audit.remove(middle.clone()).await.expect("remove");

    assert_eq!(
        measure_since(&f.audit, &cp).await.expect("measure"),
        None,
        "a gap among the new rows is not counted around"
    );
}

/// What the shortcut gives up, and where it is caught instead: a row removed
/// below the last checkpoint's head is no longer refused at emission, but the
/// signed count still exceeds what the log holds, and verify says so
/// (VTI-AUD-004).
#[tokio::test]
async fn a_removal_below_the_last_checkpoint_is_still_found_by_verify() {
    let f = fixture();
    write(&f, 4).await;
    emit(&f).await.expect("checkpoint");
    let (oldest, _) = log_rows(&f)
        .await
        .into_iter()
        .find(|(_, e)| e.schema_version >= 2)
        .expect("a chained row");
    f.audit.remove(oldest).await.expect("remove");
    write(&f, 1).await;
    emit(&f).await.expect("the shortcut signs over the new row");

    let found = verify(&f.audit, &f.checkpoints, &keys()).await;
    assert_eq!(found.status, "truncated", "{found:?}");
}

#[tokio::test]
async fn a_last_checkpoint_under_another_key_is_measured_from_the_whole_log() {
    let f = fixture();
    write(&f, 2).await;
    let other = SigningKey::from_bytes(&[8; 32]);
    emit_checkpoint(&f.audit, &f.checkpoints, &other, VM, affinidi_time::now())
        .await
        .expect("emit")
        .expect("checkpoint");
    write(&f, 2).await;
    let next = emit(&f).await.expect("checkpoint");
    assert_eq!(next.entry_count, whole_log(&f).await.entry_count);
}

#[tokio::test]
async fn the_latest_checkpoint_is_the_last_one_loaded() {
    let f = fixture();
    assert_eq!(latest_checkpoint(&f.checkpoints).await.expect("read"), None);
    for _ in 0..3 {
        write(&f, 1).await;
        emit(&f).await.expect("checkpoint");
    }
    let all = load_checkpoints(&f.checkpoints).await.expect("load");
    assert_eq!(
        latest_checkpoint(&f.checkpoints).await.expect("read"),
        all.last().cloned()
    );
}
