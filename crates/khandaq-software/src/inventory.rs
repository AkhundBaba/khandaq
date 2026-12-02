//! Installed program inventory, and the Windows `sw.inventory` check that
//! reports its size. On Windows the inventory comes from the Uninstall
//! registry keys; on Linux from dpkg, snap and flatpak (see [`crate::linux`]).

use std::collections::{BTreeMap, HashMap};
use std::time::Duration;

use khandaq_core::{Check, CheckContext, CheckError, CheckMeta, Domain, Finding, Severity, Status};
use serde::{Deserialize, Serialize};

/// Which package system an entry came from.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Origin {
    /// A Windows Uninstall registry key.
    #[default]
    UninstallKey,
    Dpkg,
    Snap,
    Flatpak,
    /// An app bundle's `Info.plist` on macOS.
    MacApp,
    /// A formula in Homebrew's `Cellar`.
    Homebrew,
}

impl Origin {
    pub fn as_str(self) -> &'static str {
        match self {
            Origin::UninstallKey => "uninstall-key",
            Origin::Dpkg => "dpkg",
            Origin::Snap => "snap",
            Origin::Flatpak => "flatpak",
            Origin::MacApp => "mac-app",
            Origin::Homebrew => "homebrew",
        }
    }
}

/// Package-manager details for Linux packages.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageInfo {
    /// dpkg architecture (`amd64`, `all`), snap/flatpak branch when known.
    pub arch: Option<String>,
    /// dpkg source package; the binary package name when it has no `Source:`.
    pub source_name: Option<String>,
    /// Version of the source package, which can differ from the binary's
    /// (binNMUs). Vulnerability databases key on this one.
    pub source_version: Option<String>,
}

/// One installed program or package.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledApp {
    pub name: String,
    pub version: Option<String>,
    pub publisher: Option<String>,
    /// As stored by the installer, usually `YYYYMMDD`.
    pub install_date: Option<String>,
    pub install_location: Option<String>,
    /// Hidden from "Apps & features" (`SystemComponent = 1`), e.g. MSI sub-components.
    pub system_component: bool,
    /// Where it was found, e.g. `HKLM64`, `HKLM32`, `HKCU64`, `HKU\S-1-5-21-...`,
    /// or the package system on Linux (`dpkg`, `snap`, `flatpak`).
    pub source: String,
    /// The package system, for code that must not parse `source`.
    #[serde(default)]
    pub origin: Origin,
    /// dpkg source package and architecture; `None` for Windows programs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package: Option<PackageInfo>,
}

impl InstalledApp {
    pub fn new(name: &str, version: Option<&str>, publisher: Option<&str>) -> Self {
        Self { name: name.to_string(), version: version.map(str::to_string), publisher: publisher.map(str::to_string), ..Self::default() }
    }

    /// "Name 1.2.3" for evidence and summaries.
    pub fn label(&self) -> String {
        match &self.version {
            Some(v) if !self.name.contains(v.as_str()) => format!("{} {v}", self.name),
            _ => self.name.clone(),
        }
    }
}

/// Programs registered under the HKLM and HKCU Uninstall keys (64- and 32-bit
/// views), plus the hives of other signed-in users when readable.
/// Deduplicated by name and version; Windows update entries are skipped.
///
/// On Linux: dpkg packages, snaps and flatpak apps (not deduplicated, since
/// the same name in two package systems is two installs). On macOS: app
/// bundles and Homebrew formulae.
pub fn inventory() -> Vec<InstalledApp> {
    if cfg!(target_os = "linux") {
        return platform::read_all();
    }
    dedupe(platform::read_all())
}

/// Merges entries that share a name and version (the same program is often
/// registered in several views), keeping the first and filling its gaps.
pub fn dedupe(apps: Vec<InstalledApp>) -> Vec<InstalledApp> {
    let mut index: HashMap<(String, String), usize> = HashMap::new();
    let mut out: Vec<InstalledApp> = Vec::with_capacity(apps.len());
    for app in apps {
        let name = app.name.trim();
        if name.is_empty() {
            continue;
        }
        let key = (name.to_lowercase(), app.version.as_deref().unwrap_or("").trim().to_lowercase());
        match index.get(&key) {
            Some(&i) => {
                let kept = &mut out[i];
                kept.publisher = kept.publisher.take().or(app.publisher);
                kept.install_date = kept.install_date.take().or(app.install_date);
                kept.install_location = kept.install_location.take().or(app.install_location);
                // Visible anywhere means visible.
                kept.system_component &= app.system_component;
            }
            None => {
                index.insert(key, out.len());
                out.push(InstalledApp { name: name.to_string(), ..app });
            }
        }
    }
    out.sort_by_key(|a| a.name.to_lowercase());
    out
}

#[cfg(windows)]
mod platform {
    use winreg::RegKey;
    use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, HKEY_USERS, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY};

    use super::InstalledApp;

    const UNINSTALL: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";

    pub fn read_all() -> Vec<InstalledApp> {
        let mut apps = Vec::new();
        let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        read_views(&hklm, "", "HKLM", &mut apps);
        read_views(&hkcu, "", "HKCU", &mut apps);

        // Other loaded user hives (e.g. when running as the SYSTEM service).
        let hku = RegKey::predef(HKEY_USERS);
        for sid in hku.enum_keys().flatten() {
            if sid.starts_with("S-1-5-21-") && !sid.ends_with("_Classes") {
                read_views(&hku, &format!(r"{sid}\"), &format!(r"HKU\{sid}"), &mut apps);
            }
        }
        apps
    }

    fn read_views(root: &RegKey, prefix: &str, label: &str, apps: &mut Vec<InstalledApp>) {
        for (flag, bits) in [(KEY_WOW64_64KEY, "64"), (KEY_WOW64_32KEY, "32")] {
            let Ok(uninstall) = root.open_subkey_with_flags(format!("{prefix}{UNINSTALL}"), KEY_READ | flag) else {
                continue;
            };
            for sub in uninstall.enum_keys().flatten() {
                let Ok(key) = uninstall.open_subkey_with_flags(&sub, KEY_READ | flag) else {
                    continue;
                };
                // Hotfixes and patches point at their parent product.
                if text(&key, "ParentKeyName").is_some() {
                    continue;
                }
                let Some(name) = text(&key, "DisplayName") else {
                    continue;
                };
                apps.push(InstalledApp {
                    name,
                    version: text(&key, "DisplayVersion"),
                    publisher: text(&key, "Publisher"),
                    install_date: text(&key, "InstallDate"),
                    install_location: text(&key, "InstallLocation"),
                    system_component: key.get_value::<u32, _>("SystemComponent").is_ok_and(|v| v == 1),
                    source: format!("{label}{bits}"),
                    origin: super::Origin::UninstallKey,
                    package: None,
                });
            }
        }
    }

    fn text(key: &RegKey, name: &str) -> Option<String> {
        let value = key.get_value::<String, _>(name).ok().or_else(|| key.get_value::<u32, _>(name).ok().map(|v| v.to_string()))?;
        let value = value.trim().trim_matches('"').trim();
        (!value.is_empty()).then(|| value.to_string())
    }
}

#[cfg(target_os = "linux")]
mod platform {
    pub fn read_all() -> Vec<super::InstalledApp> {
        crate::linux::inventory::read_all()
    }
}

#[cfg(target_os = "macos")]
mod platform {
    pub fn read_all() -> Vec<super::InstalledApp> {
        crate::macos::read_all()
    }
}

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
mod platform {
    pub fn read_all() -> Vec<super::InstalledApp> {
        Vec::new()
    }
}

/// `sw.inventory`: informational count of installed programs.
pub(crate) struct Inventory {
    meta: CheckMeta,
}

impl Inventory {
    pub fn new() -> Self {
        Self {
            meta: CheckMeta {
                id: "sw.inventory",
                title: "Installed software inventory",
                domain: Domain::Software,
                targets: khandaq_core::Targets::WINDOWS,
                severity: Severity::Info,
                description: "Counts programs registered in the Windows Uninstall keys; the basis for other software checks.",
                requires_admin: false,
                interval: Duration::from_secs(6 * 60 * 60),
            },
        }
    }
}

impl Check for Inventory {
    fn meta(&self) -> &CheckMeta {
        &self.meta
    }

    fn run(&self, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        if !cfg!(windows) {
            return Ok(vec![self.meta.not_applicable("Windows-only check").key("sum.common.windows_only", &[])]);
        }
        let apps = inventory();
        if apps.is_empty() {
            return Ok(vec![
                self.meta.error("No installed programs could be read from the registry").key("sum.sw.inventory.unreadable", &[]),
            ]);
        }
        let mut by_source: BTreeMap<String, usize> = BTreeMap::new();
        for app in &apps {
            *by_source.entry(app.source.clone()).or_default() += 1;
        }
        let hidden = apps.iter().filter(|a| a.system_component).count();
        let mut finding = self
            .meta
            .finding(Status::Pass, format!("{} installed programs found", apps.len()))
            .key("sum.sw.inventory.count", &[("n", &apps.len().to_string())])
            .evidence("total", apps.len())
            .evidence("hidden_components", hidden);
        for (source, count) in by_source {
            finding = finding.evidence(format!("source.{source}"), count);
        }
        Ok(vec![finding])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn app(name: &str, version: &str, source: &str) -> InstalledApp {
        InstalledApp { source: source.into(), ..InstalledApp::new(name, Some(version), None) }
    }

    #[test]
    fn dedupes_by_name_and_version_and_merges_fields() {
        let mut second = app("7-Zip 24.09 (x64)", "24.09", "HKLM32");
        second.publisher = Some("Igor Pavlov".into());
        let apps = vec![
            app("7-Zip 24.09 (x64)", "24.09", "HKLM64"),
            second,
            app("7-zip 24.09 (X64) ", "24.09", "HKCU64"),
            app("Zoom", "6.1", "HKCU64"),
            app("Zoom", "6.2", "HKCU64"),
            app("  ", "1", "HKLM64"),
        ];
        let out = dedupe(apps);
        assert_eq!(out.len(), 3);
        assert_eq!(out[0].source, "HKLM64");
        assert_eq!(out[0].publisher.as_deref(), Some("Igor Pavlov"));
    }

    #[test]
    fn label_avoids_repeating_version() {
        assert_eq!(app("7-Zip 24.09 (x64)", "24.09", "").label(), "7-Zip 24.09 (x64)");
        assert_eq!(app("Zoom Workplace", "6.2.5", "").label(), "Zoom Workplace 6.2.5");
    }
}
