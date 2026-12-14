//! Ubuntu/Linux software checks. Parsing and matching are plain functions
//! that compile and test everywhere; live reads of the system sit behind
//! `#[cfg(target_os = "linux")]`, and every check reports `NotApplicable`
//! elsewhere (the runner skips them anyway: their targets are Linux).

use khandaq_core::Check;

pub mod debversion;
pub mod dpkg;
mod eol;
pub(crate) mod extensions;
pub mod inventory;
pub mod osv;
mod updates;

/// The Linux checks of this crate.
pub fn checks() -> Vec<Box<dyn Check>> {
    vec![
        Box::new(inventory::LinuxInventory::new()),
        Box::new(osv::OsvVulnerabilities::new()),
        Box::new(eol::LinuxEndOfLife::new()),
        Box::new(extensions::check()),
        Box::new(updates::AptUpdates::new()),
    ]
}
