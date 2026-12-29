//! The authority this VTA's own level-2 identity is minted on at first boot,
//! before any principal exists to authorize it (VTI-VTA-008, VTI-KEY-196).

/// The first boot's authority to mint the VTA's own identity: `vta setup`'s,
/// or a TEE first boot's (the level-2 mint in `tee_webvh`).
///
/// The first-boot minter that takes it
/// (`operations::did_webvh::key_roles::create_own_identity`) skips the
/// step-up a network creation of a level-2 identity is held for, so it must
/// be reachable from no route, Trust Task, DIDComm or TSP handler. Its fields
/// are private, so only this module builds one, and each constructor has
/// exactly one caller: `setup()` in `setup::from_toml`, `tee_first_boot()` in
/// `tee_webvh`. The
/// `first_boot_minter_census` test pins both, and fails on any other caller.
#[derive(Debug)]
pub struct FirstBootAuthority {
    actor: &'static str,
    method: &'static str,
}

impl FirstBootAuthority {
    /// Setup's authority. Named only by `setup::from_toml`.
    #[cfg(feature = "setup")]
    pub(crate) fn setup() -> Self {
        Self {
            actor: "cli:setup",
            method: "setup",
        }
    }

    /// A TEE first boot's authority, for the enclave's own level-2 did:webvh.
    /// Named only by `tee_webvh`, which `vta-enclave`'s `main` calls before
    /// any transport is up.
    #[cfg(feature = "tee")]
    pub(crate) fn tee_first_boot() -> Self {
        Self {
            actor: "tee:first-boot",
            method: "tee-first-boot",
        }
    }

    /// A test's authority, standing in for setup's.
    #[cfg(test)]
    pub(crate) fn for_tests() -> Self {
        Self {
            actor: "cli:setup",
            method: "setup",
        }
    }

    /// Who the audit trail and the plan name as minting the identity: a
    /// sentinel in no ACL, never a caller's DID.
    pub(crate) fn actor(&self) -> &'static str {
        self.actor
    }

    /// The authentication method the minter's synthesized claims record.
    pub(crate) fn method(&self) -> &'static str {
        self.method
    }
}
