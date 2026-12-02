//! Matching a [`Snapshot`] against the [`Catalogue`], and how serious each match is.
//!
//! An app is detected when any signal matches: an installed program or
//! package, a service or unit, a running process, an autostart entry, or a
//! non-browser process talking to one of its domains. All matching signals
//! are kept so the finding can say *why* we think the app is there.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::IpAddr;

use khandaq_core::{Severity, Status};

use crate::catalogue::{App, Catalogue, Category};
use crate::snapshot::{Autostart, Installed, Process, Service, ServiceKind, Snapshot, StartType};

/// Processes whose traffic says nothing about the app: visiting
/// teamviewer.com in a browser does not mean TeamViewer is installed.
const BROWSERS: &[&str] = &[
    "chrome",
    "chromium",
    "chromium-browse",
    "msedge",
    "msedgewebview2",
    "firefox",
    "firefox-esr",
    "firefox-bin",
    "brave",
    "opera",
    "vivaldi",
    "vivaldi-bin",
    "iexplore",
    "safari",
    "isolated web co",
    "web content",
    "socket process",
    "thunderbird",
    "outlook",
    "olk",
    "teams",
    "ms-teams",
];

pub fn is_browser(process_name: &str) -> bool {
    let name = process_name.to_lowercase();
    let stem = name.strip_suffix(".exe").unwrap_or(&name);
    BROWSERS.contains(&stem)
}

/// An established connection we attribute to an app.
#[derive(Debug, Clone, PartialEq)]
pub struct RemoteConn {
    pub addr: IpAddr,
    pub port: u16,
    /// Catalogue domain the address came from, when matched through DNS.
    pub domain: Option<String>,
    pub pid: Option<u32>,
}

/// One app found on the machine, with every signal that matched.
#[derive(Debug, Clone)]
pub struct Detection<'a> {
    pub app: &'a App,
    pub installed: Vec<Installed>,
    pub services: Vec<Service>,
    pub processes: Vec<Process>,
    pub autostart: Vec<Autostart>,
    /// Ports it listens on (not loopback-only).
    pub listening: Vec<u16>,
    pub connections: Vec<RemoteConn>,
}

impl Detection<'_> {
    pub fn running(&self) -> bool {
        !self.processes.is_empty() || self.services.iter().any(|s| s.running)
    }

    pub fn starts_at_boot(&self) -> bool {
        self.services.iter().any(|s| s.start == StartType::Auto) || !self.autostart.is_empty()
    }

    pub fn listening(&self) -> bool {
        !self.listening.is_empty()
    }

    pub fn version(&self) -> Option<&str> {
        self.installed.iter().find_map(|i| i.version.as_deref()).filter(|v| !v.is_empty())
    }

    /// Severity and status per the board: watching apps that run are High;
    /// remote tools that run, start at boot or listen are Medium; anything
    /// merely installed is Low.
    pub fn assess(&self) -> (Severity, Status) {
        assess(self.app.category, self.running(), self.starts_at_boot(), self.listening())
    }

    /// Services we could stop and disable.
    pub fn controllable_services(&self) -> impl Iterator<Item = &Service> {
        self.services.iter().filter(|s| s.start != StartType::Disabled || s.running)
    }

    fn signature(&self) -> String {
        let mut parts: Vec<String> = Vec::new();
        parts.extend(self.installed.iter().map(|i| format!("i:{}", i.key)));
        parts.extend(self.services.iter().map(|s| format!("s:{}", s.name)));
        parts.extend(self.processes.iter().map(|p| format!("p:{}", p.pid)));
        parts.extend(self.autostart.iter().map(|a| format!("a:{}:{}", a.location, a.name)));
        parts.sort();
        parts.join("|")
    }
}

pub fn assess(category: Category, running: bool, starts_at_boot: bool, listening: bool) -> (Severity, Status) {
    if category.watches_user() {
        if running {
            (Severity::High, Status::Fail)
        } else if starts_at_boot {
            (Severity::Medium, Status::Warn)
        } else {
            (Severity::Low, Status::Warn)
        }
    } else if running || starts_at_boot || listening {
        (Severity::Medium, Status::Warn)
    } else {
        (Severity::Low, Status::Warn)
    }
}

/// Matches every catalogue app against the snapshot.
pub fn detect<'a>(catalogue: &'a Catalogue, snap: &Snapshot) -> Vec<Detection<'a>> {
    let processes_by_pid: HashMap<u32, &Process> = snap.processes.iter().map(|p| (p.pid, p)).collect();
    let mut out: Vec<Detection<'a>> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    for app in &catalogue.apps {
        let Some(det) = detect_app_with(app, snap, &processes_by_pid) else { continue };
        // Rebranded tools share binaries; report the same evidence once.
        if seen.insert(det.signature()) {
            out.push(det);
        }
    }
    out
}

/// Matches one app against the snapshot; `None` when nothing of it is found.
pub fn detect_app<'a>(app: &'a App, snap: &Snapshot) -> Option<Detection<'a>> {
    let processes_by_pid: HashMap<u32, &Process> = snap.processes.iter().map(|p| (p.pid, p)).collect();
    detect_app_with(app, snap, &processes_by_pid)
}

fn detect_app_with<'a>(app: &'a App, snap: &Snapshot, processes_by_pid: &HashMap<u32, &Process>) -> Option<Detection<'a>> {
    {
        let installed: Vec<Installed> = snap.installed.iter().filter(|i| installed_matches(app, i)).cloned().collect();
        let services: Vec<Service> = snap.services.iter().filter(|s| service_matches(app, s)).cloned().collect();
        let mut processes: Vec<Process> = snap
            .processes
            .iter()
            .filter(|p| app.matches_executable(&p.name) || p.exe.as_deref().is_some_and(|e| app.matches_binary(e)))
            .cloned()
            .collect();
        let autostart: Vec<Autostart> =
            snap.autostart.iter().filter(|a| app.matches_binary(a.program()) || app.matches_display_name(&a.name)).cloned().collect();

        // Addresses of this app's domains seen in the DNS cache.
        let mut domain_addrs: HashMap<IpAddr, &str> = HashMap::new();
        if !app.domains.is_empty() {
            for r in snap.resolved.iter().filter(|r| app.matches_domain(&r.name)) {
                for addr in &r.addrs {
                    domain_addrs.insert(*addr, &r.name);
                }
            }
        }

        let mut pids: HashSet<u32> = processes.iter().map(|p| p.pid).collect();
        let mut connections = Vec::new();
        for c in &snap.connections {
            let Some(addr) = c.remote() else { continue };
            let owned = c.pid.is_some_and(|pid| pids.contains(&pid));
            let domain = domain_addrs.get(&addr).map(|d| d.to_string());
            // Domain or port matches only count for a known, non-browser process.
            let owner = c.pid.and_then(|pid| processes_by_pid.get(&pid));
            let by_network = owner.is_some_and(|p| !is_browser(&p.name)) && (domain.is_some() || app.ports.contains(&c.remote_port));
            if owned || by_network {
                connections.push(RemoteConn { addr, port: c.remote_port, domain, pid: c.pid });
                if let Some(p) = owner.filter(|p| !pids.contains(&p.pid)) {
                    pids.insert(p.pid);
                    processes.push((*p).clone());
                }
            }
        }

        let detected_otherwise = !installed.is_empty() || !services.is_empty() || !processes.is_empty();
        let listening: BTreeSet<u16> = snap
            .connections
            .iter()
            .filter(|c| c.is_external_listener())
            .filter(|c| match c.pid {
                Some(pid) => pids.contains(&pid),
                // Unknown owner: only on the app's own port, and only if we found it otherwise.
                None => detected_otherwise && app.ports.contains(&c.local_port),
            })
            .map(|c| c.local_port)
            .collect();

        let det = Detection { app, installed, services, processes, autostart, listening: listening.into_iter().collect(), connections };
        let found = !det.installed.is_empty() || !det.services.is_empty() || !det.processes.is_empty() || !det.autostart.is_empty();
        // Built-in tools (Quick Assist, GNOME Remote Desktop) matter only while in use.
        if !found || (app.builtin && !(det.running() || det.listening())) {
            return None;
        }
        Some(det)
    }
}

fn installed_matches(app: &App, i: &Installed) -> bool {
    use crate::snapshot::InstallSource;
    match i.source {
        InstallSource::Registry => {
            app.matches_display_name(&i.name)
                || i.location.as_deref().is_some_and(|l| app.matches_path(l))
                || i.uninstall.as_deref().is_some_and(|u| {
                    let program = crate::snapshot::command_program(u);
                    // MsiExec says nothing about which app it removes.
                    !program.to_ascii_lowercase().contains("msiexec") && app.matches_path(program)
                })
        }
        InstallSource::Dpkg | InstallSource::Snap | InstallSource::Flatpak => {
            app.matches_package(&i.name) || i.location.as_deref().is_some_and(|l| app.matches_path(l))
        }
    }
}

fn service_matches(app: &App, s: &Service) -> bool {
    let by_name = match s.kind {
        ServiceKind::Windows => app.matches_service(&s.name, &s.display_name),
        ServiceKind::Systemd => app.matches_unit(&s.name),
    };
    by_name
        || s.image_path.as_deref().is_some_and(|p| {
            let program = crate::snapshot::command_program(p);
            // svchost-hosted services share one binary.
            !program.to_ascii_lowercase().ends_with("svchost.exe") && app.matches_binary(program)
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalogue::catalogue;

    #[test]
    fn severity_mapping() {
        use Category::*;
        // Watching apps: running is High whatever else.
        assert_eq!(assess(EmployeeMonitoring, true, false, false), (Severity::High, Status::Fail));
        assert_eq!(assess(Stalkerware, true, true, true), (Severity::High, Status::Fail));
        assert_eq!(assess(EmployeeMonitoring, false, true, false), (Severity::Medium, Status::Warn));
        assert_eq!(assess(Stalkerware, false, false, false), (Severity::Low, Status::Warn));
        // Remote tools: running, at start-up or listening is Medium; installed only is Low.
        for cat in [Rmm, RemoteDesktop, Tunnel] {
            assert_eq!(assess(cat, true, true, false), (Severity::Medium, Status::Warn));
            assert_eq!(assess(cat, false, true, false), (Severity::Medium, Status::Warn));
            assert_eq!(assess(cat, false, false, true), (Severity::Medium, Status::Warn));
            assert_eq!(assess(cat, true, false, false), (Severity::Medium, Status::Warn));
            assert_eq!(assess(cat, false, false, false), (Severity::Low, Status::Warn));
        }
    }

    #[test]
    fn browsers_are_recognised() {
        assert!(is_browser("chrome.exe"));
        assert!(is_browser("MSEdge.exe"));
        assert!(is_browser("firefox"));
        assert!(!is_browser("anydesk.exe"));
    }

    fn snapshot(json: &str) -> Snapshot {
        serde_json::from_str(json).unwrap()
    }

    fn find<'a>(dets: &'a [Detection<'a>], name: &str) -> Option<&'a Detection<'a>> {
        dets.iter().find(|d| d.app.name == name)
    }

    #[test]
    fn windows_fixture() {
        let snap = snapshot(include_str!("../tests/fixtures/windows.json"));
        let dets = detect(catalogue(), &snap);
        let names: Vec<&str> = dets.iter().map(|d| d.app.name.as_str()).collect();

        // Net Monitor: service + process under its install folder, connection to its server.
        let nm = find(&dets, "Net Monitor for Employees").unwrap_or_else(|| panic!("{names:?}"));
        assert!(nm.running() && nm.starts_at_boot());
        assert_eq!(nm.assess(), (Severity::High, Status::Fail));

        // TeamViewer: installed, auto service running, listening on 5938, session to its router.
        let tv = find(&dets, "TeamViewer").unwrap();
        assert_eq!(tv.version(), Some("15.60.3"));
        assert_eq!(tv.listening, vec![5938]);
        assert_eq!(tv.connections.len(), 1);
        assert_eq!(tv.connections[0].domain.as_deref(), Some("router15.teamviewer.com"));
        assert_eq!(tv.assess(), (Severity::Medium, Status::Warn));

        // AnyDesk: installed, no service, not running.
        let ad = find(&dets, "AnyDesk").unwrap();
        assert!(!ad.running() && !ad.starts_at_boot() && !ad.listening());
        assert_eq!(ad.assess(), (Severity::Low, Status::Warn));

        // Quick Assist ships with Windows and is not running: not reported.
        assert!(find(&dets, "Quick Assist").is_none(), "{names:?}");

        // A browser on teamviewer.com is not a detection; nothing else matches.
        assert_eq!(dets.len(), 3, "{names:?}");
    }

    #[test]
    fn renamed_agent_found_by_domain() {
        let snap = snapshot(include_str!("../tests/fixtures/windows-renamed.json"));
        let dets = detect(catalogue(), &snap);
        let ad = find(&dets, "ActivTrak").expect("found by DNS + connection");
        assert_eq!(ad.processes.len(), 1);
        assert_eq!(ad.processes[0].name, "winhlp.exe");
        assert_eq!(ad.assess(), (Severity::High, Status::Fail));
        // The browser that talked to the same address is not blamed.
        assert_eq!(ad.connections.len(), 1);
    }

    #[test]
    fn linux_fixture() {
        let snap = snapshot(include_str!("../tests/fixtures/linux.json"));
        let dets = detect(catalogue(), &snap);
        let names: Vec<&str> = dets.iter().map(|d| d.app.name.as_str()).collect();

        let rd = find(&dets, "RustDesk").unwrap_or_else(|| panic!("{names:?}"));
        assert!(rd.running() && rd.starts_at_boot());
        assert_eq!(rd.listening, vec![21118]);
        assert_eq!(rd.assess(), (Severity::Medium, Status::Warn));

        let xrdp = find(&dets, "XRDP").unwrap();
        assert!(!xrdp.running());
        assert_eq!(xrdp.assess(), (Severity::Low, Status::Warn));

        let hub = find(&dets, "Hubstaff").unwrap();
        assert_eq!(hub.assess(), (Severity::High, Status::Fail));

        // GNOME Remote Desktop unit exists but is inactive: built-in, so quiet.
        assert!(find(&dets, "GNOME Remote Desktop").is_none());
        assert_eq!(dets.len(), 3, "{names:?}");
    }
}
