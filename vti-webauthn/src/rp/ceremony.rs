//! Single use of a ceremony's state, enforced by the API.
//!
//! A ceremony's state (its challenge, the credentials it allows, the
//! algorithms it offered) is kept by the host between start and finish. The
//! finish functions of [`RelyingParty`](super::RelyingParty) accept it only
//! as a [`Taken`], and a [`Taken`] comes only from [`take`]: an atomic
//! read-and-delete from a [`CeremonyStore`], followed by the expiry check.
//! So a ceremony cannot be finished from a copy that is still stored, and of
//! two concurrent finishes of one ceremony exactly one gets its state.
//!
//! The state is kept inside a host record of the host's own shape (a
//! [`Parked`] envelope, or a record carrying more of the host's context); the
//! record says where its state and expiry are through [`Ceremony`],
//! [`RegistrationCeremony`], [`AuthenticationCeremony`] and
//! [`ChallengeCeremony`].

use std::future::Future;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use super::state::{PasskeyAuthentication, PasskeyRegistration};

/// Where ceremony records are kept between start and finish.
pub trait CeremonyStore {
    /// The store's own failure.
    type Error;

    /// Remove the record at `key` and return its bytes, atomically: of any
    /// number of concurrent calls for one key, across every process sharing
    /// the store, at most one returns `Some`. An implementation that reads
    /// without deleting, or reads and deletes in two steps, breaks the single
    /// use the finish functions rely on.
    fn take(&self, key: &[u8])
    -> impl Future<Output = Result<Option<Vec<u8>>, Self::Error>> + Send;
}

/// A host record holding a ceremony, as JSON.
pub trait Ceremony: DeserializeOwned {
    /// When the ceremony lapses, seconds since the Unix epoch. A record
    /// taken at or after this is refused ([`TakeError::Expired`]).
    fn expires_at(&self) -> u64;
}

/// A record holding a registration ceremony.
pub trait RegistrationCeremony: Ceremony {
    /// The relying party's state for it.
    fn registration(&self) -> &PasskeyRegistration;
}

/// A record holding an authentication ceremony.
pub trait AuthenticationCeremony: Ceremony {
    /// The relying party's state for it; `None` for a record that offered no
    /// passkey gesture (finishing one is refused).
    fn authentication(&self) -> Option<&PasskeyAuthentication>;
}

/// A record holding the challenge of an authentication over credentials the
/// host supplies at finish — one handed out before the credentials were
/// known.
pub trait ChallengeCeremony: Ceremony {
    /// The challenge the assertion must sign.
    fn challenge(&self) -> &[u8];
}

/// Why [`take`] produced no ceremony.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum TakeError<E> {
    /// There is no record at the key: never started, or already taken.
    #[error("no such ceremony")]
    NotFound,
    /// The record lapsed. It is gone all the same.
    #[error("the ceremony has expired")]
    Expired,
    /// The record does not parse as the expected ceremony. It is gone.
    #[error("the ceremony record does not parse: {0}")]
    Unreadable(serde_json::Error),
    /// The store failed.
    #[error("ceremony store: {0}")]
    Store(E),
}

/// A ceremony record removed from its store and not lapsed — the only form
/// in which its state reaches a finish. Not `Clone`: a finish consumes it.
#[derive(Debug)]
pub struct Taken<C> {
    record: C,
}

impl<C> Taken<C> {
    /// The record, for the host's own checks before it finishes.
    pub fn record(&self) -> &C {
        &self.record
    }

    /// Give up the ceremony and keep the record (for a finish the host
    /// refuses before verifying anything).
    pub fn into_record(self) -> C {
        self.record
    }

    /// Split a record holding two ceremonies taken together — a
    /// user-verification assertion beside a registration — into one taken
    /// record each. `f` moves each state into one part.
    pub fn split<A, B>(self, f: impl FnOnce(C) -> (A, B)) -> (Taken<A>, Taken<B>) {
        let (a, b) = f(self.record);
        (Taken { record: a }, Taken { record: b })
    }
}

/// What a finish returns: the record the ceremony was taken in, and the
/// verification's outcome.
#[derive(Debug)]
pub struct Finished<C, T> {
    /// The ceremony record, now spent.
    pub record: C,
    /// The outcome.
    pub result: Result<T, super::WebauthnError>,
}

/// Take the ceremony record at `key` from `store`: atomically removed, then
/// parsed and checked against its expiry.
pub async fn take<C, S>(store: &S, key: &[u8]) -> Result<Taken<C>, TakeError<S::Error>>
where
    C: Ceremony,
    S: CeremonyStore + ?Sized,
{
    let bytes = store
        .take(key)
        .await
        .map_err(TakeError::Store)?
        .ok_or(TakeError::NotFound)?;
    from_taken_bytes(&bytes)
}

fn from_taken_bytes<C: Ceremony, E>(bytes: &[u8]) -> Result<Taken<C>, TakeError<E>> {
    let record: C = serde_json::from_slice(bytes).map_err(TakeError::Unreadable)?;
    if now_secs() >= record.expires_at() {
        return Err(TakeError::Expired);
    }
    Ok(Taken { record })
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(u64::MAX)
}

/// A plain ceremony record: a state and when it lapses.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Parked<S> {
    /// Seconds since the Unix epoch.
    pub expires_at: u64,
    /// The relying party's state.
    pub state: S,
}

impl<S> Parked<S> {
    /// `state`, lapsing `ttl_secs` from now.
    pub fn new(state: S, ttl_secs: u64) -> Self {
        Self {
            expires_at: now_secs().saturating_add(ttl_secs),
            state,
        }
    }
}

impl<S: DeserializeOwned> Ceremony for Parked<S> {
    fn expires_at(&self) -> u64 {
        self.expires_at
    }
}

impl RegistrationCeremony for Parked<PasskeyRegistration> {
    fn registration(&self) -> &PasskeyRegistration {
        &self.state
    }
}

impl AuthenticationCeremony for Parked<PasskeyAuthentication> {
    fn authentication(&self) -> Option<&PasskeyAuthentication> {
        Some(&self.state)
    }
}

/// An in-process [`CeremonyStore`], for tests and fuzzing (feature
/// `test-store`). Its take is atomic within the process.
#[cfg(feature = "test-store")]
#[derive(Debug, Default)]
pub struct MemoryStore {
    rows: std::sync::Mutex<std::collections::HashMap<Vec<u8>, Vec<u8>>>,
}

#[cfg(feature = "test-store")]
impl MemoryStore {
    /// Keep `record` at `key`.
    pub fn put<C: Serialize>(&self, key: &[u8], record: &C) {
        let bytes = serde_json::to_vec(record).expect("a ceremony record serialises");
        self.rows
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(key.to_vec(), bytes);
    }

    /// [`take`] without an executor (this store never waits).
    pub fn take_now<C: Ceremony>(
        &self,
        key: &[u8],
    ) -> Result<Taken<C>, TakeError<std::convert::Infallible>> {
        let bytes = self
            .rows
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(key)
            .ok_or(TakeError::NotFound)?;
        from_taken_bytes(&bytes)
    }

    /// Park `state` for five minutes at a fresh key and take it straight
    /// back: a [`Taken`] for a test that holds the state itself.
    pub fn taken<S>(state: &S) -> Taken<Parked<S>>
    where
        S: Serialize + DeserializeOwned,
    {
        let store = Self::default();
        store.put(b"ceremony", &Parked::new(state, 300));
        store
            .take_now(b"ceremony")
            .expect("a just-parked ceremony is taken")
    }
}

#[cfg(feature = "test-store")]
impl CeremonyStore for MemoryStore {
    type Error = std::convert::Infallible;

    fn take(
        &self,
        key: &[u8],
    ) -> impl Future<Output = Result<Option<Vec<u8>>, Self::Error>> + Send {
        let row = self
            .rows
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(key);
        std::future::ready(Ok(row))
    }
}
