//! Sealed records: small secrets kept in the places [`SessionStore`] keeps its
//! sessions, with no knowledge of what they hold.
//!
//! [`SessionStore`](super::SessionStore) is shaped around sessions (a client
//! identity, a cached token). A [`RecordStore`] is the general form: opaque
//! bytes under a caller-chosen key, on the same backends and chosen the same
//! way (OS keyring, Azure Key Vault, a file only by explicit choice, or
//! refusal; see [`default_backend`](super::backends)). It is for a caller that
//! has secrets of its own to keep across a restart and no wish to invent a
//! store for them.
//!
//! # What protects a record
//!
//! - **Secret-store backends** (keyring, Azure) protect the record
//!   themselves, so with no seal key it is stored as it is.
//! - **The plaintext file backend**, and any custom backend that does not
//!   declare itself a secret store ([`SessionBackend::protection`]), takes a
//!   record only with a [`SealKey`] the operator supplies. With none, nothing
//!   is written: [`RecordError::SealKeyRequired`].
//! - **A sealed record** is AES-256-GCM, with a fresh random 96-bit nonce on
//!   every write (a rewrite never reuses one) and the record's storage key as
//!   associated data, so a record copied under another key does not open.
//! - **With a seal key, only sealed records are read.** A clear record found
//!   where a sealed one is expected is refused, not accepted: whoever can
//!   write the medium could otherwise downgrade a record by planting one.
//!
//! Records share a backend with sessions; their keys live under a `record:`
//! prefix so the two never meet.

use std::path::PathBuf;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::SessionBackend;
use super::backends::{FileBackend, default_backend};

const NONCE_LEN: usize = 12;
/// Domain of the associated data, so a ciphertext of this format cannot be
/// replayed into another format that shares the key.
const AAD_DOMAIN: &[u8] = b"vta-sdk/sealed-record/v1";
const KEY_PREFIX: &str = "record:";

/// How a backend protects what it holds at rest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum BackendProtection {
    /// The backend is a secret store (an OS keyring, a key vault): it protects
    /// what it holds, and a record needs no seal key there.
    SecretStore,
    /// What is written can be read by whoever can read the medium (a file, or
    /// a backend that does not say): a record is sealed, or not written.
    Plaintext,
}

/// The 256-bit key records are sealed under on a plaintext backend. Supplied
/// by the operator; never printed.
pub struct SealKey(Zeroizing<[u8; 32]>);

impl SealKey {
    /// A key from its 32 bytes.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// A key from a slice, which must be exactly 32 bytes.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, RecordError> {
        let array: [u8; 32] = bytes
            .try_into()
            .map_err(|_| RecordError::BadSealKey(bytes.len()))?;
        Ok(Self::from_bytes(array))
    }
}

/// Written by hand so the key never reaches a log.
impl std::fmt::Debug for SealKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SealKey(<redacted>)")
    }
}

/// Why a record was not stored, or could not be read.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum RecordError {
    /// The backend holds what it is given in the clear and no seal key was
    /// supplied, so nothing was written.
    #[error(
        "this store keeps records in the clear, and no seal key was supplied: nothing was written"
    )]
    SealKeyRequired,
    /// A sealed record was found and there is no seal key to open it with.
    #[error("the record is sealed and no seal key was supplied")]
    SealedWithoutKey,
    /// A seal key must be 32 bytes.
    #[error("a seal key is 32 bytes, not {0}")]
    BadSealKey(usize),
    /// The record is there but does not open: the wrong key, a record moved
    /// from another key, one altered, or a clear record where a sealed one is
    /// required.
    #[error("the record does not open")]
    Unreadable,
    /// The backend refused the write.
    #[error("the backend refused the record: {0}")]
    Backend(String),
}

/// Records on the backends [`SessionStore`](super::SessionStore) uses.
pub struct RecordStore {
    backend: Box<dyn SessionBackend>,
    seal: Option<SealKey>,
}

impl RecordStore {
    /// A store on the default backend, chosen as
    /// [`SessionStore::new`](super::SessionStore::new) chooses it (the runtime
    /// override, then the compiled features, else refusal).
    pub fn new(service_name: &str, sessions_dir: PathBuf) -> Self {
        Self::with_backend(default_backend(service_name, sessions_dir))
    }

    /// A store on the plaintext file in `dir`, at mode `0600`. An explicit
    /// choice, as `VTI_SECURE_STORE=file` is: records are written only with a
    /// seal key ([`with_seal_key`](Self::with_seal_key)).
    pub fn file(dir: PathBuf) -> Self {
        Self::with_backend(Box::new(FileBackend {
            sessions_dir: dir,
            reason: "an explicit choice of the file backend for records",
        }))
    }

    /// A store on a backend of the caller's own.
    pub fn with_backend(backend: Box<dyn SessionBackend>) -> Self {
        Self {
            backend,
            seal: None,
        }
    }

    /// Seal records under `key`. Required on a plaintext backend; on a secret
    /// store it adds a layer, and from then on only sealed records are read.
    #[must_use]
    pub fn with_seal_key(mut self, key: SealKey) -> Self {
        self.seal = Some(key);
        self
    }

    /// Whether a record can be written now: a secret store, or a seal key.
    pub fn can_keep(&self) -> bool {
        self.seal.is_some() || self.backend.protection() == BackendProtection::SecretStore
    }

    /// Store `value` under `key`, replacing what is there. Nothing is written
    /// when the backend would hold it in the clear and there is no seal key.
    pub fn put(&self, key: &str, value: &[u8]) -> Result<(), RecordError> {
        let storage_key = storage_key(key);
        let envelope = match &self.seal {
            Some(seal) => {
                let sealed = seal_bytes(seal, &storage_key, value)?;
                json!({ "v": 1, "sealed": B64.encode(sealed) })
            }
            None if self.backend.protection() == BackendProtection::SecretStore => {
                json!({ "v": 1, "clear": B64.encode(value) })
            }
            None => return Err(RecordError::SealKeyRequired),
        };
        let text = Zeroizing::new(envelope.to_string());
        self.backend
            .save(&storage_key, &text)
            .map_err(|e| RecordError::Backend(e.to_string()))
    }

    /// The record under `key`: `None` when there is none, an error when there
    /// is one that does not open (see [`RecordError::Unreadable`]).
    pub fn get(&self, key: &str) -> Result<Option<Zeroizing<Vec<u8>>>, RecordError> {
        let storage_key = storage_key(key);
        let Some(text) = self.backend.load(&storage_key) else {
            return Ok(None);
        };
        let text = Zeroizing::new(text);
        let envelope: Value = serde_json::from_str(&text).map_err(|_| RecordError::Unreadable)?;
        if envelope.get("v").and_then(Value::as_u64) != Some(1) {
            return Err(RecordError::Unreadable);
        }
        let field = |name: &str| {
            envelope
                .get(name)
                .and_then(Value::as_str)
                .and_then(|s| B64.decode(s).ok())
        };
        match (&self.seal, field("sealed"), field("clear")) {
            (Some(seal), Some(sealed), None) => {
                open_bytes(seal, &storage_key, &sealed).map(|v| Some(Zeroizing::new(v)))
            }
            // A seal key is set: a clear record is a downgrade, not a record.
            (Some(_), _, _) => Err(RecordError::Unreadable),
            (None, Some(_), _) => Err(RecordError::SealedWithoutKey),
            (None, None, Some(clear)) => Ok(Some(Zeroizing::new(clear))),
            (None, None, None) => Err(RecordError::Unreadable),
        }
    }

    /// Remove the record under `key`, if there is one.
    pub fn remove(&self, key: &str) {
        self.backend.clear(&storage_key(key));
    }
}

impl std::fmt::Debug for RecordStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecordStore")
            .field("protection", &self.backend.protection())
            .field("sealed", &self.seal.is_some())
            .finish()
    }
}

fn storage_key(key: &str) -> String {
    format!("{KEY_PREFIX}{key}")
}

/// `len(domain) ‖ domain ‖ storage key`: unambiguous whatever the key holds.
fn aad(storage_key: &str) -> Vec<u8> {
    let mut aad = Vec::with_capacity(4 + AAD_DOMAIN.len() + storage_key.len());
    aad.extend_from_slice(&(AAD_DOMAIN.len() as u32).to_be_bytes());
    aad.extend_from_slice(AAD_DOMAIN);
    aad.extend_from_slice(storage_key.as_bytes());
    aad
}

/// `nonce ‖ ciphertext ‖ tag`, with a fresh random nonce.
fn seal_bytes(seal: &SealKey, storage_key: &str, plain: &[u8]) -> Result<Vec<u8>, RecordError> {
    use aes_gcm::aead::{Aead, Payload};
    use aes_gcm::{Aes256Gcm, KeyInit, Nonce};

    let cipher = Aes256Gcm::new_from_slice(seal.0.as_ref())
        .map_err(|_| RecordError::BadSealKey(seal.0.len()))?;
    let mut nonce_bytes = [0u8; NONCE_LEN];
    getrandom::fill(&mut nonce_bytes)
        .map_err(|e| RecordError::Backend(format!("no randomness for a nonce: {e}")))?;
    let nonce: &Nonce<_> = (&nonce_bytes).into();
    let aad = aad(storage_key);
    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plain,
                aad: &aad,
            },
        )
        .map_err(|_| RecordError::Backend("sealing failed".into()))?;
    let mut out = Vec::with_capacity(NONCE_LEN + ciphertext.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

fn open_bytes(seal: &SealKey, storage_key: &str, sealed: &[u8]) -> Result<Vec<u8>, RecordError> {
    use aes_gcm::aead::{Aead, Payload};
    use aes_gcm::{Aes256Gcm, KeyInit, Nonce};

    if sealed.len() < NONCE_LEN + 16 {
        return Err(RecordError::Unreadable);
    }
    let (nonce_bytes, ciphertext) = sealed.split_at(NONCE_LEN);
    let cipher = Aes256Gcm::new_from_slice(seal.0.as_ref())
        .map_err(|_| RecordError::BadSealKey(seal.0.len()))?;
    let nonce = Nonce::try_from(nonce_bytes).map_err(|_| RecordError::Unreadable)?;
    let aad = aad(storage_key);
    cipher
        .decrypt(
            &nonce,
            Payload {
                msg: ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| RecordError::Unreadable)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::testing::InMemorySessionBackend;

    const SECRET: &str = "hcp_at_9f8e7d6c5b4a39281706f5e4d3c2b1a0";

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("vta-sdk-records-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    fn raw(dir: &std::path::Path) -> String {
        std::fs::read_to_string(dir.join("sessions.json")).unwrap_or_default()
    }

    #[test]
    fn a_sealed_record_on_the_file_backend_is_not_in_the_clear() {
        let d = dir("clear");
        let store = RecordStore::file(d.clone()).with_seal_key(SealKey::from_bytes([7; 32]));
        store.put("grant-1", SECRET.as_bytes()).unwrap();
        let text = raw(&d);
        assert!(text.contains("record:grant-1"), "the record is on disk");
        assert!(!text.contains(SECRET));
        assert!(!text.contains(&B64.encode(SECRET)));
        assert_eq!(&**store.get("grant-1").unwrap().unwrap(), SECRET.as_bytes());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn with_no_seal_key_the_file_backend_writes_nothing() {
        let d = dir("nokey");
        let store = RecordStore::file(d.clone());
        assert!(!store.can_keep());
        assert!(matches!(
            store.put("grant-1", SECRET.as_bytes()),
            Err(RecordError::SealKeyRequired)
        ));
        assert!(!d.exists() || !raw(&d).contains("record:"));
        assert!(store.get("grant-1").unwrap().is_none());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_custom_backend_that_does_not_say_is_treated_as_plaintext() {
        struct Silent;
        impl SessionBackend for Silent {
            fn load(&self, _: &str) -> Option<String> {
                None
            }
            fn save(&self, _: &str, _: &str) -> Result<(), Box<dyn std::error::Error>> {
                panic!("written in the clear")
            }
            fn clear(&self, _: &str) {}
        }
        let store = RecordStore::with_backend(Box::new(Silent));
        assert!(matches!(
            store.put("k", b"v"),
            Err(RecordError::SealKeyRequired)
        ));
    }

    #[test]
    fn two_writes_of_one_record_use_different_nonces() {
        let d = dir("nonce");
        let store = RecordStore::file(d.clone()).with_seal_key(SealKey::from_bytes([7; 32]));
        let sealed_of = |d: &std::path::Path| -> Vec<u8> {
            let map: Value = serde_json::from_str(&raw(d)).unwrap();
            let s = map["record:k"]["sealed"].as_str().unwrap();
            B64.decode(s).unwrap()
        };
        let mut nonces = Vec::new();
        let mut bodies = Vec::new();
        for _ in 0..8 {
            store.put("k", SECRET.as_bytes()).unwrap();
            let sealed = sealed_of(&d);
            nonces.push(sealed[..NONCE_LEN].to_vec());
            bodies.push(sealed[NONCE_LEN..].to_vec());
        }
        let unique = |v: &Vec<Vec<u8>>| {
            let mut v = v.clone();
            v.sort();
            v.dedup();
            v.len()
        };
        assert_eq!(unique(&nonces), nonces.len(), "a nonce was reused");
        assert_eq!(unique(&bodies), bodies.len(), "same plaintext, same bytes");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_record_moved_to_another_key_does_not_open() {
        let d = dir("moved");
        let store = RecordStore::file(d.clone()).with_seal_key(SealKey::from_bytes([7; 32]));
        store.put("a", SECRET.as_bytes()).unwrap();
        // Copy the stored envelope under another key, by hand.
        let mut map: serde_json::Map<String, Value> = serde_json::from_str(&raw(&d)).unwrap();
        let moved = map["record:a"].clone();
        map.insert("record:b".into(), moved);
        std::fs::write(d.join("sessions.json"), Value::Object(map).to_string()).unwrap();
        assert!(matches!(store.get("b"), Err(RecordError::Unreadable)));
        assert!(store.get("a").unwrap().is_some());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn the_wrong_key_does_not_open_and_no_key_says_so() {
        let d = dir("wrongkey");
        RecordStore::file(d.clone())
            .with_seal_key(SealKey::from_bytes([7; 32]))
            .put("k", b"v")
            .unwrap();
        let other = RecordStore::file(d.clone()).with_seal_key(SealKey::from_bytes([8; 32]));
        assert!(matches!(other.get("k"), Err(RecordError::Unreadable)));
        let none = RecordStore::file(d.clone());
        assert!(matches!(none.get("k"), Err(RecordError::SealedWithoutKey)));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_secret_store_keeps_a_record_without_a_seal_key() {
        let store = RecordStore::with_backend(Box::new(InMemorySessionBackend::new()));
        assert!(store.can_keep());
        store.put("k", b"v").unwrap();
        assert_eq!(&**store.get("k").unwrap().unwrap(), b"v");
        store.remove("k");
        assert!(store.get("k").unwrap().is_none());
    }

    #[test]
    fn with_a_seal_key_a_planted_clear_record_is_refused() {
        let backend = InMemorySessionBackend::new();
        backend
            .save(
                "record:k",
                &json!({ "v": 1, "clear": B64.encode("planted") }).to_string(),
            )
            .unwrap();
        let store = RecordStore::with_backend(Box::new(backend))
            .with_seal_key(SealKey::from_bytes([7; 32]));
        assert!(matches!(store.get("k"), Err(RecordError::Unreadable)));
    }

    #[test]
    fn a_record_does_not_collide_with_a_session_key() {
        let backend = InMemorySessionBackend::new();
        backend.save("k", "\"a session\"").unwrap();
        let store = RecordStore::with_backend(Box::new(backend));
        assert!(store.get("k").unwrap().is_none());
    }

    #[test]
    fn a_seal_key_is_32_bytes_and_never_printed() {
        assert!(matches!(
            SealKey::from_slice(&[0; 5]),
            Err(RecordError::BadSealKey(5))
        ));
        assert!(!format!("{:?}", SealKey::from_bytes([9; 32])).contains('9'));
    }
}
