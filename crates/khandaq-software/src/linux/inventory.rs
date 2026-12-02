//! Linux inventory (dpkg + snap + flatpak) and its `sw.inventory` check.

use std::collections::BTreeMap;
use std::time::Duration;

use khandaq_core::{Check, CheckContext, CheckError, CheckMeta, Domain, Finding, Severity, Status, Targets};

use crate::inventory::{InstalledApp, Origin};

/// Snaps that are platform plumbing rather than apps.
const SNAP_SYSTEM_NOTES: &[&str] = &["base", "core", "snapd", "gadget", "kernel"];

/// Parses `snap list`. Header and the "No snaps are installed yet." message
/// yield nothing; the publisher's verified mark (`✓`, `**`) is dropped.
pub fn parse_snap_list(output: &str) -> Vec<InstalledApp> {
    output
        .lines()
        .filter(|l| !l.starts_with("Name ") && !l.starts_with("No snaps"))
        .filter_map(|line| {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() < 5 {
                return None;
            }
            let notes = cols.get(5).copied().unwrap_or("-");
            let publisher = cols[4].trim_end_matches(['✓', '*', '✪']);
            Some(InstalledApp {
                name: cols[0].to_string(),
                version: Some(cols[1].to_string()),
                publisher: (publisher != "-" && !publisher.is_empty()).then(|| publisher.to_string()),
                system_component: notes.split(',').any(|n| SNAP_SYSTEM_NOTES.contains(&n)),
                source: Origin::Snap.as_str().to_string(),
                origin: Origin::Snap,
                ..InstalledApp::default()
            })
        })
        .collect()
}

/// Parses `flatpak list --app --columns=application,version` (tab-separated;
/// a header row appears only on a terminal but is skipped either way).
pub fn parse_flatpak_list(output: &str) -> Vec<InstalledApp> {
    output
        .lines()
        .filter_map(|line| {
            let mut cols = line.split('\t').map(str::trim);
            let app = cols.next().filter(|a| !a.is_empty())?;
            if app == "Application ID" || !app.contains('.') {
                return None;
            }
            let version = cols.next().filter(|v| !v.is_empty());
            Some(InstalledApp {
                name: app.to_string(),
                version: version.map(str::to_string),
                source: Origin::Flatpak.as_str().to_string(),
                origin: Origin::Flatpak,
                ..InstalledApp::default()
            })
        })
        .collect()
}

/// What could be read, plus why a source could not.
#[derive(Debug, Default)]
pub struct Collected {
    pub apps: Vec<InstalledApp>,
    pub errors: Vec<String>,
}

/// dpkg packages, then snaps, then flatpak apps.
pub fn read_all() -> Vec<InstalledApp> {
    collect().apps
}

#[cfg(target_os = "linux")]
pub fn collect() -> Collected {
    use std::process::Command;

    use super::dpkg;

    const TIMEOUT: Duration = Duration::from_secs(30);
    let mut out = Collected::default();
    match dpkg::read() {
        Ok(pkgs) => out.apps.extend(pkgs.iter().map(dpkg::DpkgPackage::to_app)),
        Err(e) => out.errors.push(e),
    }
    type Parser = fn(&str) -> Vec<InstalledApp>;
    let tools: [(&str, &[&str], Parser); 2] =
        [("snap", &["list"], parse_snap_list), ("flatpak", &["list", "--app", "--columns=application,version"], parse_flatpak_list)];
    for (program, args, parse) in tools {
        let mut command = Command::new(program);
        command.args(args).env("LC_ALL", "C.UTF-8");
        match crate::process::output(&mut command, TIMEOUT) {
            Ok(Some(text)) => out.apps.extend(parse(&text)),
            Ok(None) => {} // not installed
            Err(e) => out.errors.push(e),
        }
    }
    out
}

#[cfg(not(target_os = "linux"))]
pub fn collect() -> Collected {
    Collected::default()
}

/// `sw.inventory` on Linux: informational package counts.
pub struct LinuxInventory {
    meta: CheckMeta,
}

impl LinuxInventory {
    pub fn new() -> Self {
        Self {
            meta: CheckMeta {
                id: "sw.inventory",
                title: "Installed software inventory",
                domain: Domain::Software,
                targets: Targets::LINUX,
                severity: Severity::Info,
                description: "Counts installed dpkg packages, snaps and flatpak apps; the basis for other software checks.",
                requires_admin: false,
                interval: Duration::from_secs(6 * 60 * 60),
            },
        }
    }

    fn finding(&self, collected: &Collected) -> Finding {
        let apps = &collected.apps;
        if apps.is_empty() {
            let f = self
                .meta
                .error("No installed packages could be read from dpkg, snap or flatpak")
                .key("sum.sw.inventory.linux_unreadable", &[]);
            return collected.errors.iter().enumerate().fold(f, |f, (i, e)| f.evidence(format!("error.{i}"), e));
        }
        let mut by_origin: BTreeMap<&str, usize> = BTreeMap::new();
        let mut by_arch: BTreeMap<&str, usize> = BTreeMap::new();
        for app in apps {
            *by_origin.entry(app.origin.as_str()).or_default() += 1;
            if let Some(arch) = app.package.as_ref().and_then(|p| p.arch.as_deref()) {
                *by_arch.entry(arch).or_default() += 1;
            }
        }
        let parts: Vec<String> = by_origin.iter().map(|(o, n)| format!("{n} {o}")).collect();
        let mut f = self
            .meta
            .finding(Status::Pass, format!("{} installed packages found ({})", apps.len(), parts.join(", ")))
            .key("sum.sw.inventory.linux_count", &[("n", &apps.len().to_string()), ("sources", &parts.join(", "))])
            .evidence("total", apps.len())
            .evidence("system_snaps", apps.iter().filter(|a| a.system_component).count());
        for (origin, n) in by_origin {
            f = f.evidence(format!("source.{origin}"), n);
        }
        for (arch, n) in by_arch {
            f = f.evidence(format!("arch.{arch}"), n);
        }
        for (i, e) in collected.errors.iter().enumerate() {
            f = f.evidence(format!("error.{i}"), e);
        }
        f
    }
}

impl Default for LinuxInventory {
    fn default() -> Self {
        Self::new()
    }
}

impl Check for LinuxInventory {
    fn meta(&self) -> &CheckMeta {
        &self.meta
    }

    fn run(&self, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        if !cfg!(target_os = "linux") {
            return Ok(vec![self.meta.not_applicable("Linux-only check").key("sum.common.linux_only", &[])]);
        }
        Ok(vec![self.finding(&collect())])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::linux::dpkg;

    const SNAP_LIST: &str = "\
Name                       Version                     Rev    Tracking         Publisher      Notes
bare                       1.0                         5      latest/stable    canonical✓     base
core22                     20240111                    1122   latest/stable    canonical✓     base
firefox                    131.0.3-1                   5187   latest/stable/…  mozilla✓       -
snapd                      2.63                        21759  latest/stable    canonical**    snapd
vlc                        3.0.20-1-g2617de71b6        3777   latest/stable    videolan       -
";

    #[test]
    fn parses_snap_list() {
        let snaps = parse_snap_list(SNAP_LIST);
        assert_eq!(snaps.len(), 5);
        let firefox = &snaps[2];
        assert_eq!(
            (firefox.name.as_str(), firefox.version.as_deref(), firefox.publisher.as_deref()),
            ("firefox", Some("131.0.3-1"), Some("mozilla"))
        );
        assert_eq!(firefox.origin, Origin::Snap);
        assert!(!firefox.system_component);
        assert!(snaps[0].system_component && snaps[3].system_component);
        assert_eq!(snaps[3].publisher.as_deref(), Some("canonical"));
        assert!(parse_snap_list("No snaps are installed yet. Try 'snap install hello-world'.\n").is_empty());
    }

    #[test]
    fn parses_flatpak_list() {
        let out = "Application ID\tVersion\norg.mozilla.firefox\t131.0.3\ncom.spotify.Client\t\n\n";
        let apps = parse_flatpak_list(out);
        assert_eq!(apps.len(), 2);
        assert_eq!(apps[0].version.as_deref(), Some("131.0.3"));
        assert_eq!(apps[1].version, None);
        assert_eq!(apps[1].origin, Origin::Flatpak);
    }

    #[test]
    fn inventory_finding_counts_sources() {
        let mut apps: Vec<InstalledApp> =
            dpkg::parse_status(include_str!("../../tests/fixtures/dpkg_status")).iter().map(dpkg::DpkgPackage::to_app).collect();
        apps.extend(parse_snap_list(SNAP_LIST));
        let check = LinuxInventory::new();
        let f = check.finding(&Collected { apps, errors: vec!["flatpak: boom".into()] });
        assert_eq!(f.status, Status::Pass);
        assert_eq!(f.evidence["source.dpkg"], "8");
        assert_eq!(f.evidence["source.snap"], "5");
        assert_eq!(f.evidence["arch.all"], "1");
        assert!(f.summary.starts_with("13 installed packages found (8 dpkg, 5 snap)"), "{}", f.summary);

        let empty = check.finding(&Collected::default());
        assert_eq!(empty.status, Status::Error);
    }
}
