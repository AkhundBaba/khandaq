//! Software checks: installed inventory, known-vulnerable versions, browser extensions.
//!
//! Windows checks live at the crate root; Ubuntu/Linux checks in [`linux`],
//! macOS checks in [`macos`].
//! Where a check means the same thing on both (`sw.inventory`, `sw.eol`,
//! `sw.browser.extensions`) both platforms use the same id with their own
//! targets, so ids are unique per platform, not across the crate.

use khandaq_core::Check;

pub mod breach;
mod devtools;
pub use khandaq_core::cache;
mod bloat;
pub mod drivers;
mod eol;
mod extensions;
mod http;
pub mod inventory;
pub mod kev;
pub mod linux;
pub mod macos;
mod notifications;
mod process;
mod safebrowsing;
pub mod version;
pub mod vulns;
mod winget;

pub use inventory::{InstalledApp, Origin, PackageInfo, inventory};

/// All checks provided by this crate, for every platform; the runner keeps
/// the ones whose targets include the current machine.
pub fn checks() -> Vec<Box<dyn Check>> {
    let mut checks: Vec<Box<dyn Check>> = vec![
        Box::new(inventory::Inventory::new()),
        Box::new(kev::KnownExploited::new()),
        Box::new(eol::EndOfLife::new()),
        Box::new(extensions::BrowserExtensions::new()),
        Box::new(bloat::BrowserBloat::new()),
        Box::new(safebrowsing::SafeBrowsing::new()),
        Box::new(notifications::Notifications::new()),
        Box::new(winget::WingetUpgrades::new()),
        Box::new(vulns::AppVulnerabilities::new()),
        Box::new(drivers::VulnerableDrivers::new()),
    ];
    checks.extend(devtools::checks());
    checks.extend(linux::checks());
    checks.extend(macos::checks());
    checks
}

/// Lowercase alphanumeric words, e.g. "Notepad++ (64-bit x64)" ->
/// ["notepad", "64", "bit", "x64"]. Used for loose name matching.
pub(crate) fn tokens(text: &str) -> Vec<String> {
    text.split(|c: char| !c.is_alphanumeric()).filter(|t| !t.is_empty()).map(str::to_lowercase).collect()
}

/// Whether every word of `needle` appears among `haystack`'s words.
pub(crate) fn contains_words(haystack: &[String], needle: &[String]) -> bool {
    !needle.is_empty() && needle.iter().all(|n| haystack.contains(n))
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use khandaq_core::{Edition, OsFamily, PlatformInfo};

    fn platform(family: OsFamily, edition: Edition) -> PlatformInfo {
        PlatformInfo { family, edition, name: String::new(), version: String::new(), build: None, distro: None, wsl: false }
    }

    /// Ids may repeat across platforms (same meaning, different code) but
    /// never twice on one platform.
    #[test]
    fn ids_are_unique_per_platform_and_prefixed() {
        let checks = super::checks();
        let platforms = [
            platform(OsFamily::Windows, Edition::Workstation),
            platform(OsFamily::Windows, Edition::Server),
            platform(OsFamily::Linux, Edition::Workstation),
            platform(OsFamily::Linux, Edition::Server),
            platform(OsFamily::MacOS, Edition::Workstation),
        ];
        for p in &platforms {
            let mut seen = HashSet::new();
            for c in checks.iter().filter(|c| c.meta().targets.includes(p)) {
                let id = c.meta().id;
                assert!(id.starts_with("sw."), "{id}");
                assert!(seen.insert(id), "duplicate id {id} on {:?}/{:?}", p.family, p.edition);
            }
            assert!(!seen.is_empty());
        }
        for c in &checks {
            assert!(platforms.iter().any(|p| c.meta().targets.includes(p)), "{} runs nowhere", c.meta().id);
        }
    }

    #[test]
    fn shared_ids_exist_on_both_platforms() {
        let checks = super::checks();
        let linux = platform(OsFamily::Linux, Edition::Workstation);
        let windows = platform(OsFamily::Windows, Edition::Workstation);
        let mac = platform(OsFamily::MacOS, Edition::Workstation);
        for id in ["sw.inventory", "sw.eol", "sw.browser.extensions"] {
            for p in [&linux, &windows, &mac] {
                assert!(checks.iter().any(|c| c.meta().id == id && c.meta().targets.includes(p)), "{id} missing on {:?}", p.family);
            }
        }
    }
}
