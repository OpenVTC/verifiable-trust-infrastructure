//! What a DID's log or document once said, and which keys were once kept here,
//! kept when the log, the document or the record goes, or another takes its
//! place.
//!
//! A DID that is an access-control subject is tied to the names and the keys
//! its log ever stated, in the contexts its record ever was in. The log says
//! most of that itself, since it only grows. What would take part of it away
//! writes it here first: deleting the DID, clearing a log left behind, putting
//! back a log over another, moving the record to another context, and each
//! change of a `did:webs`, whose record keeps its present document alone.
//!
//! A key's record is kept the same way ([`KeyTie`]) when it is deleted: the
//! same key may still be kept under another.
//!
//! A row is written once and never changed or removed. It is filed under the
//! DID's [identity](identity), or `key`, and a digest of what it says, so
//! writing it again changes nothing, and two histories are merged by keeping
//! the rows of both. That is what a restore does ([`carried`], [`merge`]).

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, LazyLock, Mutex};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use vta_sdk::keys::{KeyOrigin, KeyRecord, KeyType};
use vta_sdk::webvh::WebvhDidRecord;
use vti_common::error::AppError;
use vti_common::store::KeyspaceHandle;

/// The key prefix of the rows: `ties:<identity>:<digest>`.
pub const TIES_PREFIX: &str = "ties:";

/// What the entries of a log, or one document, state of a DID.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Stated {
    /// Every `id` and `alsoKnownAs`, as written.
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub names: BTreeSet<String>,
    /// Every key listed, wherever a document lists it: a multikey as text, a
    /// JWK as itself.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub keys: Vec<Value>,
    /// Every key that could authorize an entry.
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub update_keys: BTreeSet<String>,
    /// The hash of every key committed to authorize one.
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub next_key_hashes: BTreeSet<String>,
    /// Whether some of it could not be read, and so could state anything.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub unreadable: bool,
}

/// How many logs [`Stated::of_log`] keeps the reading of.
const READ_LOGS: usize = 4096;

/// What was read of a log, by the digest of the whole log: a log that changed
/// is another, so nothing here goes stale.
static READ: LazyLock<Mutex<HashMap<[u8; 32], Arc<Stated>>>> = LazyLock::new(Mutex::default);

impl Stated {
    /// What every entry of `log` (JSON Lines) states. An entry without a
    /// document that can be read makes it [`unreadable`](Self::unreadable).
    pub fn of_log(log: &[u8]) -> Arc<Self> {
        let digest: [u8; 32] = Sha256::digest(log).into();
        let cached = || READ.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(read) = cached().get(&digest) {
            return read.clone();
        }
        let read = Arc::new(Self::read_log(log));
        let mut cache = cached();
        if cache.len() >= READ_LOGS {
            cache.clear();
        }
        cache.insert(digest, read.clone());
        read
    }

    fn read_log(log: &[u8]) -> Self {
        let mut out = Self::default();
        let Ok(log) = std::str::from_utf8(log) else {
            out.unreadable = true;
            return out;
        };
        for line in log.lines().filter(|line| !line.trim().is_empty()) {
            let entry: Value = serde_json::from_str(line).unwrap_or_default();
            match entry.get("state") {
                Some(document @ Value::Object(_)) => out.add_document(document),
                _ => out.unreadable = true,
            }
            let texts = |member: &str| {
                entry
                    .pointer(&format!("/parameters/{member}"))
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect::<Vec<_>>()
            };
            out.update_keys.extend(texts("updateKeys"));
            out.next_key_hashes.extend(texts("nextKeyHashes"));
        }
        out
    }

    /// Add what `document` states.
    pub fn add_document(&mut self, document: &Value) {
        let listed = |member: &str| match document.get(member) {
            Some(Value::Array(items)) => items.iter().collect(),
            Some(one) => vec![one],
            None => Vec::new(),
        };
        for name in listed("id").into_iter().chain(listed("alsoKnownAs")) {
            if let Value::String(name) = name {
                self.names.insert(name.clone());
            }
        }
        self.add_keys(document);
    }

    fn add_keys(&mut self, of: &Value) {
        match of {
            Value::Object(members) => {
                for (name, value) in members {
                    match (name.as_str(), value) {
                        ("publicKeyMultibase", Value::String(_))
                        | ("publicKeyJwk", Value::Object(_)) => {
                            if !self.keys.contains(value) {
                                self.keys.push(value.clone());
                            }
                        }
                        _ => self.add_keys(value),
                    }
                }
            }
            Value::Array(items) => items.iter().for_each(|item| self.add_keys(item)),
            _ => {}
        }
    }

    /// Add what `other` states.
    pub fn merge(&mut self, other: &Self) {
        self.names.extend(other.names.iter().cloned());
        for key in &other.keys {
            if !self.keys.contains(key) {
                self.keys.push(key.clone());
            }
        }
        self.update_keys.extend(other.update_keys.iter().cloned());
        self.next_key_hashes
            .extend(other.next_key_hashes.iter().cloned());
        self.unreadable |= other.unreadable;
    }
}

/// One row: what was stated of `did` while its record was in `context`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Tie {
    pub did: String,
    /// `None` where no record said which.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<String>,
    #[serde(flatten)]
    pub stated: Stated,
}

impl Tie {
    /// What the rows of a `did:webvh` say now: its log's, in the context of its
    /// record.
    pub fn of_webvh(did: &str, record: Option<&[u8]>, log: Option<&[u8]>) -> Self {
        Self {
            did: did.to_string(),
            context: record
                .and_then(|raw| serde_json::from_slice::<WebvhDidRecord>(raw).ok())
                .map(|record| record.context_id),
            stated: log.map_or_else(Stated::default, |log| Stated::clone(&Stated::of_log(log))),
        }
    }

    fn row(&self) -> Result<(String, Vec<u8>), AppError> {
        let value = serde_json::to_vec(self)?;
        Ok((row_key(&identity(&self.did), &value), value))
    }
}

/// A key once kept here: what of its record says which key it is, whose, and
/// where it was kept.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KeyTie {
    pub key_id: String,
    pub public_key: String,
    /// `None` where it was not written down.
    #[serde(default)]
    pub key_type: Option<KeyType>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seed_id: Option<u32>,
    /// Of a key derived from a seed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub derivation_path: Option<String>,
}

impl From<&KeyRecord> for KeyTie {
    fn from(record: &KeyRecord) -> Self {
        let derived =
            record.origin == KeyOrigin::Derived && !record.derivation_path.trim().is_empty();
        Self {
            key_id: record.key_id.clone(),
            public_key: record.public_key.clone(),
            key_type: Some(record.key_type.clone()),
            context_id: record.context_id.clone(),
            label: record.label.clone(),
            seed_id: record.seed_id,
            derivation_path: derived.then(|| record.derivation_path.clone()),
        }
    }
}

/// What the rows of deleted keys are filed under.
const KEY_TIES: &str = "key";

impl KeyTie {
    fn row(&self) -> Result<(String, Vec<u8>), AppError> {
        let value = serde_json::to_vec(self)?;
        Ok((row_key(KEY_TIES, &value), value))
    }
}

/// The key prefix of a retired derivation path's tombstone, a [`KeyTie`]:
/// `retired_path:<canonical path>@<seed>:<digest>`. One written before the seed
/// was part of it ends with the path.
pub const RETIRED_PATH_PREFIX: &str = "retired_path:";

/// The key prefix of the tombstone of a deleted key that no path derives, a
/// [`KeyTie`]: `retired_material:<hex of the multicodec material>:<digest>`.
/// One written before the digest was part of it ends with the material.
pub const RETIRED_MATERIAL_PREFIX: &str = "retired_material:";

impl KeyTie {
    /// The tombstone kept under `store_key`. What an earlier version did not
    /// write down stays unknown, but for the path, which its key says.
    pub fn of_tombstone(store_key: &[u8], value: &[u8]) -> Self {
        let value: Value = serde_json::from_slice(value).unwrap_or_default();
        let text = |member: &str| value[member].as_str().map(str::to_string);
        let path = || {
            let key = String::from_utf8_lossy(store_key).into_owned();
            let path = key.strip_prefix(RETIRED_PATH_PREFIX)?;
            Some(path.split('@').next()?.to_string())
        };
        Self {
            key_id: text("keyId").unwrap_or_default(),
            public_key: text("publicKey").unwrap_or_default(),
            key_type: serde_json::from_value(value["keyType"].clone()).ok(),
            context_id: text("contextId"),
            label: text("label"),
            seed_id: serde_json::from_value(value["seedId"].clone()).ok(),
            derivation_path: text("derivationPath").or_else(path),
        }
    }

    /// The last part of a tombstone's key, so that no tombstone takes the place
    /// of another.
    pub fn digest(&self) -> Result<String, AppError> {
        Ok(digest(&serde_json::to_vec(self)?))
    }
}

/// Every key once kept here: the rows kept across a restore, and the tombstone
/// of each record deleted.
pub async fn all_keys(keys_ks: &KeyspaceHandle) -> Result<Vec<KeyTie>, AppError> {
    let mut out: Vec<KeyTie> = read_all(keys_ks).await?;
    for prefix in [RETIRED_PATH_PREFIX, RETIRED_MATERIAL_PREFIX] {
        for (key, value) in keys_ks.prefix_iter_raw(prefix).await? {
            out.push(KeyTie::of_tombstone(&key, &value));
        }
    }
    Ok(out)
}

/// [`all_keys`] without the rows that cannot be read, for a use that must not
/// stop at one of them.
pub async fn readable_keys(keys_ks: &KeyspaceHandle) -> Result<Vec<KeyTie>, AppError> {
    let mut out = Vec::new();
    for (key, value) in keys_ks.prefix_iter_raw(TIES_PREFIX).await? {
        match serde_json::from_slice(&value) {
            Ok(tie) => out.push(tie),
            Err(_) => tracing::warn!(
                row = %String::from_utf8_lossy(&key),
                "a row kept for a key cannot be read; passed over"
            ),
        }
    }
    for prefix in [RETIRED_PATH_PREFIX, RETIRED_MATERIAL_PREFIX] {
        for (key, value) in keys_ks.prefix_iter_raw(prefix).await? {
            out.push(KeyTie::of_tombstone(&key, &value));
        }
    }
    Ok(out)
}

/// The keyspaces that hold ties, or what they are read from.
pub struct TiedKeyspaces {
    pub keys: KeyspaceHandle,
    pub webvh: KeyspaceHandle,
    pub webs: KeyspaceHandle,
}

/// A row a restore adds to what it restored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CarriedRow {
    keyspace: Kept,
    key: String,
    value: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Kept {
    Keys,
    Webvh,
    Webs,
}

impl TiedKeyspaces {
    fn of(&self, keyspace: Kept) -> &KeyspaceHandle {
        match keyspace {
            Kept::Keys => &self.keys,
            Kept::Webvh => &self.webvh,
            Kept::Webs => &self.webs,
        }
    }
}

/// Everything a restore over this store would take away: the rows kept, and one
/// for each log and key record kept now. A `did:webs` has its row as soon as it
/// is stored. A key record that cannot be read has no row.
pub async fn carried(of: &TiedKeyspaces) -> Result<Vec<CarriedRow>, AppError> {
    let mut out = Vec::new();
    let mut add = |keyspace: Kept, (key, value): (String, Vec<u8>)| {
        out.push(CarriedRow {
            keyspace,
            key,
            value,
        });
    };
    for prefix in [RETIRED_PATH_PREFIX, RETIRED_MATERIAL_PREFIX] {
        for (key, value) in of.keys.prefix_iter_raw(prefix).await? {
            add(Kept::Keys, KeyTie::of_tombstone(&key, &value).row()?);
        }
    }
    // As they are: one that cannot be read must neither stop the restore nor be
    // dropped, since whoever asks for the ties is refused for as long as it is
    // there.
    for keyspace in [Kept::Keys, Kept::Webvh, Kept::Webs] {
        for (key, value) in of.of(keyspace).prefix_iter_raw(TIES_PREFIX).await? {
            add(
                keyspace,
                (String::from_utf8_lossy(&key).into_owned(), value.to_vec()),
            );
        }
    }
    for (_, raw) in of.keys.prefix_iter_raw("key:").await? {
        if let Ok(record) = serde_json::from_slice::<KeyRecord>(&raw) {
            add(Kept::Keys, KeyTie::from(&record).row()?);
        }
    }
    let mut dids = BTreeSet::new();
    for prefix in ["did:", "log:"] {
        for key in of.webvh.prefix_keys(prefix).await? {
            let key = String::from_utf8_lossy(&key).into_owned();
            dids.extend(key.strip_prefix(prefix).map(str::to_string));
        }
    }
    for did in dids {
        let record = of.webvh.get_raw(format!("did:{did}")).await?;
        let log = of.webvh.get_raw(format!("log:{did}")).await?;
        let tie = Tie::of_webvh(&did, record.as_deref(), log.as_deref());
        add(Kept::Webvh, tie.row()?);
    }
    Ok(out)
}

/// Add `rows` to what a restore brought back. Run again, it changes nothing. A
/// row's name holds the digest of its value, so of two with one name the one
/// that can be read is the true one.
pub async fn merge(into: &TiedKeyspaces, rows: &[CarriedRow]) -> Result<(), AppError> {
    for row in rows {
        let ks = into.of(row.keyspace);
        let readable = |value: &[u8]| match row.keyspace {
            Kept::Keys => serde_json::from_slice::<KeyTie>(value).is_ok(),
            Kept::Webvh | Kept::Webs => serde_json::from_slice::<Tie>(value).is_ok(),
        };
        let there = ks.get_raw(row.key.clone()).await?;
        if there.is_some_and(|there| readable(&there) || !readable(&row.value)) {
            continue;
        }
        ks.insert_raw(row.key.clone(), row.value.clone()).await?;
    }
    Ok(())
}

async fn keep_row(ks: &KeyspaceHandle, (key, value): (String, Vec<u8>)) -> Result<(), AppError> {
    if ks.get_raw(key.clone()).await?.is_some() {
        return Ok(());
    }
    ks.insert_raw(key, value).await
}

/// Every row of `ks`: those of keys in the keyspace of keys, those of DIDs in
/// the others.
async fn read_all<T: serde::de::DeserializeOwned>(ks: &KeyspaceHandle) -> Result<Vec<T>, AppError> {
    ks.prefix_iter_raw(TIES_PREFIX)
        .await?
        .iter()
        .map(|(_, value)| serde_json::from_slice(value).map_err(AppError::from))
        .collect()
}

/// One name for the spellings of an identity, wherever it is hosted: the SCID
/// of a `did:webvh` or `did:scid`, the AID of a `did:webs`; any other DID by
/// itself.
pub fn identity(did: &str) -> String {
    let did = did.trim().split(['#', '?', '/']).next().unwrap_or_default();
    let last = |rest: &str| {
        rest.rsplit(':')
            .next()
            .filter(|last| !last.is_empty())
            .map(|aid| format!("did:keri:{aid}"))
    };
    if vta_sdk::did_scid::is_scid(did) {
        vta_sdk::did_scid::identity(did)
    } else if let Some(scid) = did
        .strip_prefix(vta_sdk::did_scid::WEBVH_PREFIX)
        .and_then(|rest| rest.split(':').next())
        .filter(|scid| !scid.is_empty())
    {
        format!("{}{scid}", vta_sdk::did_scid::SCID_VH_PREFIX)
    } else {
        did.strip_prefix("did:webs:")
            .and_then(last)
            .unwrap_or_else(|| did.to_string())
    }
}

/// The row that keeps `value` under `of`.
fn row_key(of: &str, value: &[u8]) -> String {
    format!("{TIES_PREFIX}{of}:{}", digest(value))
}

fn digest(value: &[u8]) -> String {
    hex::encode(&Sha256::digest(value)[..16])
}

/// Keep `tie` in `ks`, beside the record or log it was read from.
pub async fn keep(ks: &KeyspaceHandle, tie: &Tie) -> Result<(), AppError> {
    keep_row(ks, tie.row()?).await
}

/// Every row of a DID in `ks`. One that cannot be read is an error: what it
/// would tie is not known.
pub async fn all(ks: &KeyspaceHandle) -> Result<Vec<Tie>, AppError> {
    read_all(ks).await
}

#[cfg(test)]
#[path = "ties_logs.rs"]
mod logs;

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn line(entry: Value) -> String {
        format!("{entry}\n")
    }

    /// Every entry counts, not the last alone, and a key wherever it is listed.
    #[test]
    fn a_log_states_what_each_entry_did() {
        let log = line(json!({
            "versionId": "1-Qa",
            "parameters": { "updateKeys": ["z6MkU1"], "nextKeyHashes": ["QmN"] },
            "state": {
                "id": "did:webvh:QmS:old.example",
                "alsoKnownAs": ["did:web:alias.example"],
                "verificationMethod": [{ "id": "#a", "publicKeyMultibase": "z6MkA" }],
            },
        })) + "\n"
            + &line(json!({
                "versionId": "2-Qb",
                "parameters": { "updateKeys": null },
                "state": {
                    "id": "did:webvh:QmS:new.example",
                    "authentication": [{ "id": "#b", "publicKeyJwk": { "kty": "OKP", "x": "AA" } }],
                },
            }))
            + &line(json!({ "parameters": { "deactivated": true }, "state": {} }));
        let stated = Stated::of_log(log.as_bytes());
        assert_eq!(
            stated.names.iter().collect::<Vec<_>>(),
            [
                "did:web:alias.example",
                "did:webvh:QmS:new.example",
                "did:webvh:QmS:old.example"
            ]
        );
        assert_eq!(
            stated.keys,
            [json!("z6MkA"), json!({ "kty": "OKP", "x": "AA" })]
        );
        assert!(stated.update_keys.contains("z6MkU1"));
        assert!(stated.next_key_hashes.contains("QmN"));
        assert!(!stated.unreadable);

        for broken in ["not json", "{}", r#"{"state":"x"}"#, "[]"] {
            let log = format!("{log}{broken}\n");
            let stated = Stated::of_log(log.as_bytes());
            assert!(stated.unreadable, "{broken}");
            assert_eq!(stated.keys.len(), 2, "the rest is still read");
        }
    }

    #[test]
    fn an_identity_is_one_wherever_it_is_hosted() {
        for (did, of) in [
            ("did:webvh:QmS:a.example:x", "did:scid:vh:1:QmS"),
            ("did:webvh:QmS:b.example#key-0", "did:scid:vh:1:QmS"),
            ("did:scid:vh:1:QmS?src=a.example", "did:scid:vh:1:QmS"),
            ("did:webs:a.example:dids:EAID", "did:keri:EAID"),
            ("did:keri:EAID", "did:keri:EAID"),
            ("did:key:z6MkA", "did:key:z6MkA"),
        ] {
            assert_eq!(identity(did), of, "{did}");
        }
    }

    async fn store() -> (tempfile::TempDir, TiedKeyspaces) {
        let dir = tempfile::tempdir().unwrap();
        let store = vti_common::store::Store::open(&vti_common::config::StoreConfig {
            data_dir: dir.path().into(),
        })
        .unwrap()
        .with_layouts(vta_keyspaces::layouts::LAYOUTS);
        let open = |name: &str| store.keyspace(name).unwrap();
        let of = TiedKeyspaces {
            keys: open(vta_keyspaces::KEYS),
            webvh: open(vta_keyspaces::WEBVH),
            webs: open(vta_keyspaces::WEBS),
        };
        (dir, of)
    }

    /// A restore keeps the rows of both stores, and what the one replaced said
    /// of the DIDs and keys it had.
    #[tokio::test]
    async fn a_restore_adds_what_was_known_before_it() {
        let (_a, before) = store().await;
        let (_b, restored) = store().await;
        let did = "did:webvh:QmS:now.example";
        let log = line(json!({ "state": { "id": did, "alsoKnownAs": ["did:web:late.example"] } }));
        before
            .webvh
            .insert_raw(format!("log:{did}"), log.into_bytes())
            .await
            .unwrap();
        let tie = |name: &str, context: &str| Tie {
            did: did.into(),
            context: Some(context.into()),
            stated: Stated {
                names: BTreeSet::from([name.to_string()]),
                ..Stated::default()
            },
        };
        let old = tie("did:web:old.example", "a");
        keep(&before.webvh, &old).await.unwrap();
        keep(&before.webvh, &old).await.unwrap();
        assert_eq!(all(&before.webvh).await.unwrap().len(), 1, "one row");
        let webs = Tie {
            did: "did:webs:h.example:EAID".into(),
            ..tie("did:web:h.example", "b")
        };
        keep(&before.webs, &webs).await.unwrap();
        let key = json!({
            "keyId": "k", "publicKey": "z6MkA", "keyType": "ed25519", "status": "active",
            "derivationPath": "m/26'/2'/0'", "seedId": 3, "contextId": "a", "label": "l",
            "createdAt": "2026-05-12T00:00:00Z", "updatedAt": "2026-05-12T00:00:00Z",
        });
        before.keys.insert("key:k", &key).await.unwrap();

        let theirs = tie("did:web:theirs.example", "a");
        keep(&restored.webvh, &theirs).await.unwrap();
        let rows = carried(&before).await.unwrap();
        for _ in 0..2 {
            merge(&restored, &rows).await.unwrap();
        }
        let ties = all(&restored.webvh).await.unwrap();
        assert_eq!(ties.len(), 3, "{ties:?}");
        assert!(ties.contains(&old) && ties.contains(&theirs));
        assert!(
            ties.iter()
                .any(|t| t.stated.names.contains("did:web:late.example"))
        );
        assert_eq!(all(&restored.webs).await.unwrap(), [webs]);
        let keys = all_keys(&restored.keys).await.unwrap();
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].context_id.as_deref(), Some("a"));
        assert_eq!(keys[0].seed_id, Some(3));
        assert_eq!(keys[0].derivation_path.as_deref(), Some("m/26'/2'/0'"));
    }

    /// The logs earlier versions of this VTA wrote, by kind, from the vectors of
    /// the `didwebvh-rs` crate (Apache-2.0). None of them is unreadable, which
    /// would make its DID one that may list any key.
    #[test]
    fn the_logs_of_earlier_versions_are_read() {
        for log in [
            logs::PRE_1_0,
            logs::PORTABLE_MOVE,
            logs::DEACTIVATE,
            logs::KEY_ROTATION,
            logs::PRE_ROTATION,
        ] {
            let stated = Stated::of_log(log.as_bytes());
            assert!(!stated.unreadable, "{log}");
            for line in log.lines() {
                let entry: Value = serde_json::from_str(line).unwrap();
                let id = entry["state"]["id"].as_str().unwrap();
                assert!(stated.names.contains(id), "{id}: {:?}", stated.names);
                for method in entry["state"]["verificationMethod"]
                    .as_array()
                    .into_iter()
                    .flatten()
                {
                    assert!(stated.keys.contains(&method["publicKeyMultibase"]));
                }
                for key in entry["parameters"]["updateKeys"]
                    .as_array()
                    .into_iter()
                    .flatten()
                {
                    assert!(stated.update_keys.contains(key.as_str().unwrap()));
                }
            }
        }
    }
}
