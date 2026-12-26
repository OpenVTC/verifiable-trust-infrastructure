//! What a key bound to a role may be used for (VTI-KEY-072, VTI-KEY-110,
//! VTI-KEY-113, VTI-VTA-009; CONVENTIONS §5.5 item 1).
//!
//! A key bound to a role of a key-role identity is held as an ordinary key
//! record, so every door that signs with a stored key could reach it. The role
//! is what limits it:
//!
//! | Role | May be used for |
//! |---|---|
//! | `attestation` | an attestation artefact of its own identity, parsed as one by the attestation operation (VTI-VTA-009) — and nothing else |
//! | `update` | an entry in its own identity's verifiable history (VTI-KEY-113) — and nothing else |
//! | `operational` | the node's own operational material: the general signing doors, its own identity's messaging, and what the node signs as itself that is no attestation artefact (VTI-KEY-081, VTI-KEY-082). Never a history entry (VTI-KEY-113) and never an attestation artefact (VTI-VTA-009) |
//! | `messaging` | key agreement for its own identity's messaging only; it signs nothing |
//! | `authenticator` | nothing at a VTA: the person's authenticator holds it (VTI-KEY-154) |
//!
//! A role this build does not register, and a custodian record it cannot read,
//! may be used for nothing (VTI-KEY-074): the answer fails closed. A key with
//! no custodian record is not bound, and this module has nothing to say about
//! it.
//!
//! [`check_use`] is the rule; `vta-service`'s `key_custody::require_key_use` is
//! the door every signing path calls with the binding it reads.

use std::fmt;

use vta_sdk::specs::vta::dids::create::v1_5::IdentityKeyRole;

use crate::registry;
use crate::role_keys::RoleBinding;

/// What a door is about to do with a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyUse<'a> {
    /// A signature a caller drives: the generic oracle (`keys/sign`) and the
    /// formats built around a caller's request (`keys/sign-jws`,
    /// `keys/sign-csr`, `keys/sign-sshsig`, `keys/sign-document`,
    /// `keys/sign-http-message`), a holder's
    /// presentation, a room's credential. None of these parses its input as an
    /// attestation artefact of the key's identity, so none may use an
    /// `attestation` key (VTI-VTA-009), and none is a history entry.
    GeneralSigning,
    /// An entry in `did`'s verifiable history — a `did:webvh` log entry, a
    /// `did:webs` key event.
    HistoryEntry {
        /// The identity whose history the entry extends.
        did: &'a str,
    },
    /// `did`'s own messaging: loading its keys so the VTA can receive, decrypt
    /// and authenticate DIDComm or TSP traffic as it. A `messaging` key's one
    /// use (key agreement), and an `operational` key's own operational
    /// material; never an `attestation` or `update` key, which would then sign
    /// whatever the messaging layer asks.
    IdentityMessaging {
        /// The identity whose traffic it is.
        did: &'a str,
    },
    /// An attestation artefact of `did`, parsed as one by the operation that
    /// signs it (VTI-VTA-009): the one door is `vta/dids/attest/0.1`, which
    /// every artefact the VTA issues as a key-role identity goes through.
    AttestationArtefact {
        /// The identity the artefact is issued as.
        did: &'a str,
    },
    /// Operational material `did` signs as itself that no caller drives and
    /// that is no attestation artefact (VTI-KEY-081, VTI-KEY-082): a
    /// sealed-transfer producer assertion, which tells the bundle's one
    /// recipient which node sealed it. Only `did`'s own `operational` key
    /// serves it; never an `attestation` key (VTI-VTA-009) or an `update` key
    /// (VTI-KEY-113).
    OperationalMaterial {
        /// The identity signing it.
        did: &'a str,
    },
    /// The one entry that raises `did` from key assurance level 1 to level 2
    /// (`vta/dids/upgrade`, CONVENTIONS §3.5), signed by the level-1 head's
    /// own update key — a key no role holds. **No role serves it**: every
    /// bound key is refused it here, and `vta-service`'s general gates
    /// (`key_custody::require_key_use`, `require_bound_key_use`) refuse it to
    /// an unbound key too. Only `key_custody::require_raise_key_use` admits a
    /// key to it — unbound, the head at level 1, the head's own authority,
    /// once — and only the raise's signing door calls that.
    RaiseEntry {
        /// The identity being raised.
        did: &'a str,
    },
}

impl fmt::Display for KeyUse<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::GeneralSigning => f.write_str("general signing"),
            Self::HistoryEntry { did } => write!(f, "an entry in {did}'s history"),
            Self::IdentityMessaging { did } => write!(f, "{did}'s own messaging"),
            Self::AttestationArtefact { did } => {
                write!(f, "an attestation artefact of {did}")
            }
            Self::OperationalMaterial { did } => {
                write!(f, "{did}'s own operational material")
            }
            Self::RaiseEntry { did } => {
                write!(f, "the entry raising {did} from key assurance level 1")
            }
        }
    }
}

/// Why a bound key may not be used as asked.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum KeyUseRefusal {
    /// The role does not permit this use at all.
    #[error("a key bound to the `{role}` role of {did} may not be used for {requested}")]
    WrongRole {
        /// The key's role.
        role: String,
        /// The identity it serves.
        did: String,
        /// What was asked, as [`KeyUse`] displays it.
        requested: String,
    },
    /// The role permits this use, for its own identity only.
    #[error(
        "a key bound to the `{role}` role of {bound_did} may not be used for {requested}: it \
         serves {bound_did} alone"
    )]
    OtherIdentity {
        /// The key's role.
        role: String,
        /// The identity it serves.
        bound_did: String,
        /// What was asked, as [`KeyUse`] displays it.
        requested: String,
    },
    /// The key is on one side of a planned rotation that keeps it from use
    /// now: a `staged` successor before its switch, or a `retiring`
    /// predecessor after it (VTI-KEY-122; CONVENTIONS §10.2,
    /// [`crate::rotate::check_schedule`]).
    #[error(
        "the `{role}` key of {did} is {state} in a planned rotation that switches at \
         {switch_at}, and is not used for this"
    )]
    NotInUse {
        /// The key's role.
        role: String,
        /// The identity it serves.
        did: String,
        /// `staged` or `retiring`.
        state: &'static str,
        /// The switch, RFC 3339.
        switch_at: String,
    },
    /// The custodian record could not be read, or names a role this build
    /// does not register: the key may be used for nothing (VTI-KEY-074).
    #[error("the key is bound to an identity by a record this VTA cannot read; it is not used")]
    Unrecognised,
}

/// Whether `binding`'s key may be used for `requested`.
pub fn check_use(binding: &RoleBinding, requested: KeyUse<'_>) -> Result<(), KeyUseRefusal> {
    let Some(role) = registry::registration_by_name(&binding.role).map(|r| r.role()) else {
        return Err(KeyUseRefusal::Unrecognised);
    };
    // The custodian record step 5 reads in place of one it cannot parse names
    // no identity; nothing is permitted to a key bound to nobody in particular.
    if binding.did.is_empty() {
        return Err(KeyUseRefusal::Unrecognised);
    }
    let wrong_role = || KeyUseRefusal::WrongRole {
        role: binding.role.clone(),
        did: binding.did.clone(),
        requested: requested.to_string(),
    };
    let own = |did: &str| {
        if did == binding.did {
            Ok(())
        } else {
            Err(KeyUseRefusal::OtherIdentity {
                role: binding.role.clone(),
                bound_did: binding.did.clone(),
                requested: requested.to_string(),
            })
        }
    };
    match (role, requested) {
        (IdentityKeyRole::Attestation, KeyUse::AttestationArtefact { did }) => own(did),
        (IdentityKeyRole::Update, KeyUse::HistoryEntry { did }) => own(did),
        (IdentityKeyRole::Operational, KeyUse::GeneralSigning) => Ok(()),
        (IdentityKeyRole::Operational, KeyUse::OperationalMaterial { did }) => own(did),
        // A raise is signed by the level-1 key, which no role holds: no bound
        // key serves it, its own identity's `update` key included.
        (_, KeyUse::RaiseEntry { .. }) => Err(wrong_role()),
        (
            IdentityKeyRole::Operational | IdentityKeyRole::Messaging,
            KeyUse::IdentityMessaging { did },
        ) => own(did),
        _ => Err(wrong_role()),
    }
}

#[cfg(test)]
#[path = "key_use_tests.rs"]
mod tests;
