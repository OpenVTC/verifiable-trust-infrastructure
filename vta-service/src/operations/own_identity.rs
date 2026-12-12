//! The VTA's own identity's live secrets: where they are held while it runs,
//! and the lock that keeps a messaging connect and a rotation of its own keys
//! from crossing (VTI-KEY-122, VTI-KEY-125). Method-neutral and never
//! feature-gated: `connect_once` takes the lock in every build that has a
//! messaging session, and each own-identity rotation (`did:webs` today) takes
//! it when it removes replaced keys.

use affinidi_tdk::secrets_resolver::ThreadedSecretsResolver;

/// Serialises a messaging connect's copy of this VTA's own secrets with a
/// rotation's removal of them (#3253 review). `connect_once` holds it from
/// the copy until the new session is installed (`set_messaging`); a rotation
/// of the VTA's own keys holds it while it takes the replaced keys out of
/// every holder. So either the rotation finishes first and the copy finds
/// nothing, or the session is installed first and the rotation's
/// [`OwnSecretHolders::holders`] reaches it — the new session never
/// authenticates, encrypts or signs with a retired key.
pub static OWN_SECRETS_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Where a running VTA holds its own identity's secrets.
pub trait OwnSecretHolders: Send + Sync {
    /// Every resolver holding them now: the shared one (reply proofs, the
    /// bridge's document signer, the audit checkpoint) and the live
    /// messaging session's own copy, which `connect_once` loads from it
    /// (DIDComm, TSP). Read at the moment of use, so a session that
    /// reconnected since the request began is the one reached.
    fn holders(&self) -> Vec<ThreadedSecretsResolver>;
}

impl OwnSecretHolders for crate::server::AppState {
    fn holders(&self) -> Vec<ThreadedSecretsResolver> {
        let mut out = Vec::new();
        if let Some(shared) = &self.secrets_resolver {
            out.push((**shared).clone());
        }
        #[cfg(any(feature = "didcomm", feature = "tsp"))]
        if let Some(atm) = self.didcomm_bridge.atm() {
            out.push(atm.get_tdk().secrets_resolver().clone());
        }
        out
    }
}

impl OwnSecretHolders for Vec<ThreadedSecretsResolver> {
    fn holders(&self) -> Vec<ThreadedSecretsResolver> {
        self.clone()
    }
}
