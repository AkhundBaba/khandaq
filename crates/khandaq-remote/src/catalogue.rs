//! The detection catalogue: which apps we look for and how to recognise them.
//!
//! Built from three embedded JSON files under `data/`:
//! - `lolrmm.json`, generated from the LOLRMM project (Apache-2.0);
//! - `echap.json`, stalkerware C2 domains from Echap (CC BY 4.0);
//! - `curated.json`, our own rules: employee monitoring and stalkerware
//!   desktop apps, Linux packages and units, built-in tools.
//!
//! Entries with the same name (ignoring case) are merged, so curated rules
//! extend the generated ones. All patterns are lowercase globs where `*`
//! matches any run of characters.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};

const LOLRMM: &str = include_str!("../data/lolrmm.json");
const ECHAP: &str = include_str!("../data/echap.json");
const CURATED: &str = include_str!("../data/curated.json");

/// What kind of watching or control an app allows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    /// Remote monitoring and management agents (TeamViewer, Atera, ScreenConnect).
    Rmm,
    /// Remote desktop and screen-sharing servers (VNC, RustDesk, xrdp).
    RemoteDesktop,
    /// Tunnels that expose the machine to the internet (ngrok, cloudflared).
    Tunnel,
    /// Workplace monitoring that records screens, apps and keystrokes.
    EmployeeMonitoring,
    /// Apps sold to secretly watch a person.
    Stalkerware,
}

impl Category {
    /// Employee monitoring and stalkerware: built to watch the person at the keyboard.
    pub fn watches_user(self) -> bool {
        matches!(self, Self::EmployeeMonitoring | Self::Stalkerware)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Rmm => "remote management",
            Self::RemoteDesktop => "remote desktop",
            Self::Tunnel => "tunnel",
            Self::EmployeeMonitoring => "employee monitoring",
            Self::Stalkerware => "stalkerware",
        }
    }
}

/// Which incoming-session log format an app writes, if we can read it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionLog {
    Teamviewer,
    Anydesk,
    Rustdesk,
}

/// One entry as written in a data file; every field optional so files can extend each other.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
struct RawTool {
    name: String,
    category: Option<Category>,
    vendor: Option<String>,
    display_names: Vec<String>,
    executables: Vec<String>,
    services: Vec<String>,
    units: Vec<String>,
    packages: Vec<String>,
    install_paths: Vec<String>,
    ports: Vec<u16>,
    domains: Vec<String>,
    builtin: Option<bool>,
    session_log: Option<SessionLog>,
    source: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RawFile {
    tools: Vec<RawTool>,
}

/// A catalogue app with normalised (lowercase, `/`-separated) patterns.
#[derive(Debug, Clone, PartialEq)]
pub struct App {
    pub name: String,
    pub category: Category,
    pub vendor: String,
    /// Globs over installed-program display names.
    pub display_names: Vec<String>,
    /// Globs over process image names (`anydesk.exe` also matches Linux `anydesk`).
    pub executables: Vec<String>,
    /// Globs over Windows service names and display names.
    pub services: Vec<String>,
    /// Globs over systemd unit names without `.service`.
    pub units: Vec<String>,
    /// Globs over dpkg, snap and flatpak package names.
    pub packages: Vec<String>,
    /// Path prefixes (globs) of install folders and binaries.
    pub install_paths: Vec<String>,
    pub ports: Vec<u16>,
    /// Globs over DNS names it talks to.
    pub domains: Vec<String>,
    /// Ships with the OS (Quick Assist, GNOME Remote Desktop): only reported while active.
    pub builtin: bool,
    pub session_log: Option<SessionLog>,
    pub source: String,
}

impl App {
    pub fn matches_display_name(&self, name: &str) -> bool {
        let name = name.trim().to_lowercase();
        !name.is_empty() && self.display_names.iter().any(|p| glob(p, &name))
    }

    pub fn matches_executable(&self, image: &str) -> bool {
        let image = image.to_lowercase();
        !image.is_empty()
            && self.executables.iter().any(|p| glob(p, &image) || p.strip_suffix(".exe").is_some_and(|stem| glob(stem, &image)))
    }

    pub fn matches_path(&self, path: &str) -> bool {
        let path = normalise_path(path);
        !path.is_empty() && self.install_paths.iter().any(|p| path_glob(p, &path))
    }

    /// Process or service binary: by file name or by install folder.
    pub fn matches_binary(&self, path: &str) -> bool {
        let file = path.rsplit(['\\', '/']).next().unwrap_or(path);
        self.matches_executable(file) || self.matches_path(path)
    }

    pub fn matches_service(&self, name: &str, display_name: &str) -> bool {
        let name = name.to_lowercase();
        let display = display_name.to_lowercase();
        self.services.iter().any(|p| glob(p, &name) || (!display.is_empty() && glob(p, &display)))
    }

    pub fn matches_unit(&self, unit: &str) -> bool {
        let unit = unit.to_lowercase();
        let unit = unit.strip_suffix(".service").unwrap_or(&unit);
        self.units.iter().any(|p| glob(p, unit))
    }

    pub fn matches_package(&self, package: &str) -> bool {
        let package = package.to_lowercase();
        self.packages.iter().any(|p| glob(p, &package))
    }

    pub fn matches_domain(&self, domain: &str) -> bool {
        let domain = domain.trim_end_matches('.').to_lowercase();
        self.domains.iter().any(|p| glob(p, &domain))
    }
}

#[derive(Debug, Clone)]
pub struct Catalogue {
    pub apps: Vec<App>,
}

impl Catalogue {
    /// Merges data files in order; later files extend earlier entries with the same name.
    pub fn from_sources(sources: &[&str]) -> Result<Self, serde_json::Error> {
        let mut merged: Vec<RawTool> = Vec::new();
        let mut index: BTreeMap<String, usize> = BTreeMap::new();
        for source in sources {
            let file: RawFile = serde_json::from_str(source)?;
            for tool in file.tools {
                let key = tool.name.trim().to_lowercase();
                match index.get(&key) {
                    Some(&i) => extend(&mut merged[i], tool),
                    None => {
                        index.insert(key, merged.len());
                        merged.push(tool);
                    }
                }
            }
        }
        Ok(Self { apps: merged.into_iter().map(finish).collect() })
    }

    pub fn get(&self, name: &str) -> Option<&App> {
        self.apps.iter().find(|a| a.name.eq_ignore_ascii_case(name))
    }
}

/// The embedded catalogue, parsed once.
pub fn catalogue() -> &'static Catalogue {
    static CATALOGUE: OnceLock<Catalogue> = OnceLock::new();
    CATALOGUE.get_or_init(|| Catalogue::from_sources(&[LOLRMM, ECHAP, CURATED]).expect("embedded catalogue is valid JSON"))
}

fn extend(into: &mut RawTool, from: RawTool) {
    into.category = from.category.or(into.category);
    into.vendor = from.vendor.filter(|v| !v.is_empty()).or(into.vendor.take());
    into.builtin = from.builtin.or(into.builtin);
    into.session_log = from.session_log.or(into.session_log);
    into.source = into.source.take().filter(|s| !s.is_empty()).or(from.source);
    into.display_names.extend(from.display_names);
    into.executables.extend(from.executables);
    into.services.extend(from.services);
    into.units.extend(from.units);
    into.packages.extend(from.packages);
    into.install_paths.extend(from.install_paths);
    into.ports.extend(from.ports);
    into.domains.extend(from.domains);
}

fn finish(raw: RawTool) -> App {
    let lower = |v: Vec<String>| dedupe(v.into_iter().map(|s| s.trim().to_lowercase()).filter(|s| !s.is_empty()).collect());
    let mut display_names = lower(raw.display_names);
    // Plain names also match "Name 15.2" or "Name Host"; short ones only exactly.
    for name in display_names.clone() {
        if !name.contains('*') && name.len() >= 6 {
            display_names.push(format!("{name} *"));
        }
    }
    let mut ports = raw.ports;
    ports.sort_unstable();
    ports.dedup();
    App {
        name: raw.name.trim().to_string(),
        category: raw.category.unwrap_or(Category::RemoteDesktop),
        vendor: raw.vendor.unwrap_or_default(),
        display_names,
        executables: lower(raw.executables),
        services: lower(raw.services),
        units: lower(raw.units),
        packages: lower(raw.packages),
        install_paths: dedupe(raw.install_paths.iter().map(|p| normalise_path(p)).filter(|p| p.len() > 3).collect()),
        ports,
        domains: lower(raw.domains),
        builtin: raw.builtin.unwrap_or(false),
        session_log: raw.session_log,
        source: raw.source.unwrap_or_default(),
    }
}

fn dedupe(items: Vec<String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::with_capacity(items.len());
    for item in items {
        if !out.contains(&item) {
            out.push(item);
        }
    }
    out
}

/// Lowercase with `/` separators and no surrounding quotes or trailing separator.
pub fn normalise_path(path: &str) -> String {
    let path = path.trim().trim_matches('"').replace('\\', "/").to_lowercase();
    path.trim_end_matches('/').to_string()
}

/// `pattern` names the path itself or a folder containing it.
fn path_glob(pattern: &str, path: &str) -> bool {
    glob(pattern, path) || glob(&format!("{pattern}/*"), path)
}

/// Wildcard match where `*` matches any run of characters (including none).
pub fn glob(pattern: &str, text: &str) -> bool {
    let (p, t) = (pattern.as_bytes(), text.as_bytes());
    let (mut pi, mut ti) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while ti < t.len() {
        if pi < p.len() && p[pi] == b'*' {
            star = Some((pi, ti));
            pi += 1;
        } else if pi < p.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if let Some((sp, st)) = star {
            pi = sp + 1;
            ti = st + 1;
            star = Some((sp, st + 1));
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|&c| c == b'*')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn glob_basics() {
        assert!(glob("anydesk*", "anydesk.exe"));
        assert!(glob("*.teamviewer.com", "router15.teamviewer.com"));
        assert!(!glob("*.teamviewer.com", "teamviewer.com.evil.net"));
        assert!(glob("screenconnect client (*)", "screenconnect client (a1b2c3)"));
        assert!(glob("a*b*c", "aXXbYYc"));
        assert!(!glob("a*b*c", "aXXbYY"));
        assert!(glob("", ""));
        assert!(!glob("", "x"));
    }

    #[test]
    fn embedded_catalogue_loads_and_merges() {
        let cat = catalogue();
        assert!(cat.apps.len() > 300, "{} apps", cat.apps.len());

        // LOLRMM entry extended by curated rules.
        let tv = cat.get("TeamViewer").unwrap();
        assert_eq!(tv.category, Category::Rmm);
        assert!(tv.matches_executable("TeamViewer_Service.exe"));
        assert!(tv.matches_unit("teamviewerd.service"));
        assert!(tv.matches_package("teamviewer"));
        assert!(tv.ports.contains(&5938));
        assert_eq!(tv.session_log, Some(SessionLog::Teamviewer));
        assert!(tv.source.contains("LOLRMM"));

        // Curated category overrides LOLRMM's.
        assert_eq!(cat.get("Net Monitor for Employees").unwrap().category, Category::EmployeeMonitoring);
        assert_eq!(cat.get("Teramind").unwrap().category, Category::EmployeeMonitoring);

        // Echap C2 domains merged into the curated stalkerware entry.
        let flexi = cat.get("FlexiSpy").unwrap();
        assert_eq!(flexi.category, Category::Stalkerware);
        assert!(flexi.matches_domain("api.flexispy.com"));
        assert!(flexi.matches_domain("push.mobilefonex.com"));
        assert!(flexi.matches_display_name("FlexiSPY PC"));

        // Every app the brief names is covered.
        for name in [
            "Net Monitor for Employees",
            "ActivTrak",
            "Teramind",
            "Hubstaff",
            "KickIdler",
            "Veriato",
            "InterGuard",
            "Controlio",
            "Spyrix",
            "Refog",
            "mSpy",
            "FlexiSpy",
            "Insightful (Workpuls)",
        ] {
            let app = cat.get(name).unwrap_or_else(|| panic!("{name} missing"));
            assert!(app.category.watches_user(), "{name}");
        }

        // Excluded client-only tools are not in the list.
        assert!(cat.get("PuTTY").is_none());
        assert!(cat.get("WinSCP").is_none());
    }

    #[test]
    fn no_generic_patterns() {
        // Patterns that would match every machine.
        for app in &catalogue().apps {
            for p in app.executables.iter().chain(&app.display_names).chain(&app.services).chain(&app.packages) {
                assert!(p.trim_matches('*').len() >= 2, "{}: {p:?}", app.name);
            }
            for exe in ["svchost.exe", "explorer.exe", "dwm.exe", "msiexec.exe", "mstsc.exe", "chrome.exe"] {
                assert!(!app.matches_executable(exe), "{} matches {exe}", app.name);
            }
            for path in [
                r"C:\Windows\explorer.exe",
                r"C:\Windows\SysWOW64\winhlp.exe",
                r"C:\Program Files\Common Files\microsoft shared\x.exe",
                r"C:\Users\example3\AppData\Local\Temp\x.exe",
                "/usr/bin/bash",
                "/usr/lib/systemd/systemd",
            ] {
                assert!(!app.matches_path(path), "{} matches {path}", app.name);
            }
            for svc in ["EventLog", "Schedule", "TermService", "WinRM", "wuauserv"] {
                assert!(!app.matches_service(svc, ""), "{} matches {svc}", app.name);
            }
        }
    }

    #[test]
    fn short_names_match_exactly() {
        let vnc = catalogue().get("VNC").unwrap();
        assert!(vnc.matches_display_name("VNC"));
        assert!(!vnc.matches_display_name("VNC Viewer 7.1"));
        let anydesk = catalogue().get("AnyDesk").unwrap();
        assert!(anydesk.matches_display_name("AnyDesk"));
        assert!(anydesk.matches_display_name("AnyDesk 9.0.1"));
    }

    #[test]
    fn paths_match_as_prefixes() {
        let tv = catalogue().get("TeamViewer").unwrap();
        assert!(tv.matches_path(r"C:\Program Files\TeamViewer\TeamViewer_Service.exe"));
        assert!(tv.matches_path(r"c:\program files\teamviewer"));
        assert!(!tv.matches_path(r"C:\Program Files\TeamViewerX\x.exe"));
        let nm = catalogue().get("Net Monitor for Employees").unwrap();
        assert!(nm.matches_path(r"C:\Program Files (x86)\EduIQ\Net Monitor for Employees Pro Agent\agent.exe"));
    }
}
