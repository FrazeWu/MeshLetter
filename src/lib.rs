// Diagnostic output remains enabled for low-level lab commands. Interactive
// terminal chat suppresses it unless the user explicitly requests --debug.
mod diagnostics {
    use std::sync::atomic::{AtomicBool, Ordering};
    static ENABLED: AtomicBool = AtomicBool::new(true);
    pub(crate) fn enabled() -> bool {
        ENABLED.load(Ordering::Relaxed)
    }
    pub(crate) fn set_enabled(enabled: bool) {
        ENABLED.store(enabled, Ordering::Relaxed);
    }
}
macro_rules! diag_println {
    ($($arg:tt)*) => { if crate::diagnostics::enabled() { println!($($arg)*); } };
}
macro_rules! diag_eprintln {
    ($($arg:tt)*) => { if crate::diagnostics::enabled() { eprintln!($($arg)*); } };
}
mod attachment;
pub mod client;
pub mod delivery;
mod delivery_receipt;
mod discovery;
mod file_net;
mod file_wire;
mod friend_policy;
mod friend_request;
mod identity;
mod network;
mod offline_crypto;
mod offline_net;
mod offline_store;
mod protocol;
mod relay_net;
mod route_record;
pub mod runtime;
mod social;
mod social_net;
mod social_wire;
mod terminal;

mod cli;
pub use cli::run_cli;

pub mod vault;

pub mod device;

mod device_cli;

mod registration;

pub mod device_link;

mod device_cache;

pub mod direct_device;

mod direct_terminal;

pub mod profile_backup;
