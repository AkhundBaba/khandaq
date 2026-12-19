//! Operating system checks: Defender, BitLocker, updates, accounts, hardening, persistence.
//! Ubuntu/Linux checks live in `linux/`, macOS checks in `macos/`.
//!
//! Each module keeps its decision logic in plain functions over fixed inputs
//! (unit-tested on any platform) and its live Windows reads in a thin
//! `#[cfg(windows)] mod live`.

use khandaq_core::{Action, Check};

// The Windows modules' pure helpers are only called from their live probes,
// which compile on Windows alone.
#[cfg_attr(not(windows), allow(dead_code))]
mod accounts;
#[cfg_attr(not(windows), allow(dead_code))]
mod appcontrol;
#[cfg_attr(not(windows), allow(dead_code))]
mod asr;
#[cfg_attr(not(windows), allow(dead_code))]
mod autoruns;
mod backup;
#[cfg_attr(not(windows), allow(dead_code))]
mod bitlocker;
#[cfg_attr(not(windows), allow(dead_code))]
mod browser;
#[cfg_attr(not(windows), allow(dead_code))]
mod consumer;
#[cfg_attr(not(windows), allow(dead_code))]
mod credentials;
#[cfg_attr(not(windows), allow(dead_code))]
mod crypto;
#[cfg_attr(not(windows), allow(dead_code))]
mod dc;
#[cfg_attr(not(windows), allow(dead_code))]
mod defender;
mod docker_access;
#[cfg_attr(not(windows), allow(dead_code))]
mod hardening;
#[cfg_attr(not(windows), allow(dead_code))]
mod identity;
#[cfg_attr(not(windows), allow(dead_code))]
mod legacy;
#[cfg_attr(not(windows), allow(dead_code))]
mod lifecycle;
mod linux;
#[cfg_attr(not(windows), allow(dead_code))]
mod logging;
pub mod macos;
#[cfg_attr(not(windows), allow(dead_code))]
mod office;
#[cfg_attr(not(windows), allow(dead_code))]
mod persistence;
pub mod power;
#[cfg_attr(not(windows), allow(dead_code))]
mod reboot;
pub mod runtime;
pub mod search;
mod sshkeys;
pub mod startup_items;
// Each platform's probes use part of the shared helpers; tests use all of them.
#[allow(dead_code)]
pub mod storage;
#[cfg_attr(not(windows), allow(dead_code))]
mod updates;
pub mod users;
#[cfg_attr(not(windows), allow(dead_code))]
mod util;

/// The actions this crate provides: turning one start-up item off and back on.
pub fn actions() -> Vec<Box<dyn Action>> {
    startup_items::actions()
}

/// All checks provided by this crate.
pub fn checks() -> Vec<Box<dyn Check>> {
    let mut checks: Vec<Box<dyn Check>> = vec![Box::new(reboot::RebootPending::new())];
    checks.extend(updates::checks());
    checks.extend(lifecycle::checks());
    checks.extend(legacy::checks());
    checks.extend(defender::checks());
    checks.extend(bitlocker::checks());
    checks.extend(hardening::checks());
    checks.extend(accounts::checks());
    checks.extend(identity::checks());
    checks.extend(docker_access::checks());
    checks.extend(persistence::checks());
    checks.extend(autoruns::checks());
    checks.extend(dc::checks());
    checks.extend(appcontrol::checks());
    checks.extend(office::checks());
    checks.extend(asr::checks());
    checks.extend(backup::checks());
    checks.extend(storage::checks());
    checks.extend(runtime::checks());
    checks.extend(power::checks());
    checks.extend(search::checks());
    checks.extend(consumer::checks());
    checks.extend(browser::checks());
    checks.extend(credentials::checks());
    checks.extend(logging::checks());
    checks.extend(crypto::checks());
    checks.extend(sshkeys::checks());
    checks.extend(linux::checks());
    checks.extend(macos::checks());
    checks
}

/// The parsers the fuzz targets drive (`fuzz/`), behind the `fuzzing` feature.
#[cfg(feature = "fuzzing")]
pub mod fuzzing {
    pub use crate::autoruns::lsa_extras;
    pub use crate::linux::fuzzing::*;
    pub use crate::updates::parse_installed_on;
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use khandaq_core::{Edition, OsFamily, PlatformInfo};

    fn platform(family: OsFamily, edition: Edition) -> PlatformInfo {
        PlatformInfo { family, edition, name: String::new(), version: String::new(), build: None, distro: None, wsl: false }
    }

    /// Windows and Linux checks may share an id when they mean the same
    /// thing, but each platform must see every id at most once.
    #[test]
    fn ids_are_unique_per_platform_and_prefixed() {
        let checks = super::checks();
        for c in &checks {
            assert!(c.meta().id.starts_with("os."), "{}", c.meta().id);
        }
        let platforms = [
            platform(OsFamily::Windows, Edition::Workstation),
            platform(OsFamily::Windows, Edition::Server),
            platform(OsFamily::Linux, Edition::Workstation),
            platform(OsFamily::Linux, Edition::Server),
            platform(OsFamily::MacOS, Edition::Workstation),
        ];
        for p in &platforms {
            let mut seen = HashSet::new();
            let applicable = checks.iter().filter(|c| c.meta().targets.includes(p));
            for c in applicable {
                let id = c.meta().id;
                assert!(seen.insert(id), "duplicate id {id} on {:?} {:?}", p.family, p.edition);
            }
            assert!(!seen.is_empty(), "no checks for {:?} {:?}", p.family, p.edition);
        }
    }
}
