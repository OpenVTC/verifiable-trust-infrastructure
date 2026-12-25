pub mod change_role;
pub mod create;
pub mod entry;
pub mod revoke;
pub mod swap;
pub mod update;
pub mod v0_2;

/// Canonical Trust Task URI for ACL swap-key. The payload shape is
/// `vta_sdk::protocols::acl_management::swap::SwapKeyBody`.
pub const ACL_SWAP_KEY: &str = "https://trusttasks.org/spec/acl/swap-key/0.1";
pub const ACL_SWAP_KEY_RESPONSE: &str = "https://trusttasks.org/spec/acl/swap-key/0.1#response";
