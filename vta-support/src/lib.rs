//! Shared mid-layer support services for the VTA, extracted from `vta-service`
//! so the subsystem crates can depend on them without depending on the whole
//! service.
//!
//! - [`contexts`] — trust-context storage (the BIP-32 key-hierarchy roots).
//! - [`seal`] — the sealed-transfer producer-side seal helper.
//! - [`sealed_nonce_store`] — the sealed-bootstrap anti-replay nonce store.
//! - [`restore_gap`] — which hosted slots a restored store cannot account for.
//! - [`ties`] — what a DID stated and which keys were kept, once that is gone.
//! - [`restore_stage`] — how a backup import crosses the reboot that applies it.
//!
//! Each is a self-contained near-leaf: they depend only on `vti-common`,
//! `vta-config`, `vta-keyspaces`, and `vta-sdk`, never on `vta-service`.
//! `vta-service` re-exports each as `crate::<module>`, so existing
//! `crate::contexts::…` / `crate::seal::…` / `crate::sealed_nonce_store::…`
//! paths are unchanged.

// What this crate prints may hold what is in the store: see `vti_common::terminal`.
#[allow(unused_macros)]
macro_rules! println {
    ($($arg:tt)*) => { ::vti_common::terminal_println!($($arg)*) };
}
#[allow(unused_macros)]
macro_rules! print {
    ($($arg:tt)*) => { ::vti_common::terminal_print!($($arg)*) };
}
#[allow(unused_macros)]
macro_rules! eprintln {
    ($($arg:tt)*) => { ::vti_common::terminal_eprintln!($($arg)*) };
}
#[allow(unused_macros)]
macro_rules! eprint {
    ($($arg:tt)*) => { ::vti_common::terminal_eprint!($($arg)*) };
}

pub mod contexts;
pub mod did_templates;
pub mod key_counters;
pub mod restore_gap;
pub mod restore_stage;
pub mod seal;
pub mod sealed_nonce_store;
pub mod store_format;
pub mod ties;
pub mod version_time;
