//! `sw.remote.started`: tells the user when a catalogue app starts, or opens
//! a new connection to one of its servers or ports.
//!
//! Polls every 10 s: the process list (sysinfo, image paths read once per
//! process) and the TCP table. Only processes new since the last poll are
//! matched, so a quiet machine costs a table read and a set difference.
//! Whatever is already running when the monitor starts is the baseline; the
//! installed check reports it.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::time::{Duration, Instant};

use khandaq_core::{CheckContext, CheckError, Domain, EventSink, Finding, Monitor, MonitorMeta, Severity, Status, StopToken, Targets};

use crate::catalogue::{App, Catalogue, catalogue};
use crate::checks::SUBJECT;
use crate::detect::is_browser;
use crate::procs::ProcessTable;
use crate::snapshot::{Connection, Process, Resolved};

const POLL: Duration = Duration::from_secs(10);
const DNS_REFRESH: Duration = Duration::from_secs(60);

pub struct Started {
    meta: MonitorMeta,
}

impl Started {
    pub fn new() -> Self {
        Self {
            meta: MonitorMeta {
                id: "sw.remote.started",
                title: "Remote access app started",
                domain: Domain::Software,
                targets: Targets::ALL,
                description: "Notices when a remote-access, RMM, monitoring or stalkerware app starts, or connects to \
                              its servers.",
                requires_admin: false,
            },
        }
    }
}

impl Default for Started {
    fn default() -> Self {
        Self::new()
    }
}

/// What changed between two polls.
#[derive(Debug, Default)]
pub struct Watch {
    /// Matched pid -> app name, for processes still alive.
    apps_by_pid: HashMap<u32, String>,
    known_pids: HashSet<u32>,
    /// (app, remote address) pairs already reported or in the baseline.
    known_conns: HashSet<(String, IpAddr)>,
    primed: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Event {
    Started { app: String, process: Process },
    Connected { app: String, process: Process, addr: IpAddr, port: u16, domain: Option<String> },
}

impl Watch {
    /// Feeds one poll; returns events (none on the first, baseline poll).
    pub fn poll(&mut self, cat: &Catalogue, processes: &[Process], connections: &[Connection], resolved: &[Resolved]) -> Vec<Event> {
        let mut events = Vec::new();
        let by_pid: HashMap<u32, &Process> = processes.iter().map(|p| (p.pid, p)).collect();
        self.apps_by_pid.retain(|pid, _| by_pid.contains_key(pid));

        let mut started: HashSet<String> = HashSet::new();
        for p in processes.iter().filter(|p| !self.known_pids.contains(&p.pid)) {
            if let Some(app) = match_process(cat, p) {
                self.apps_by_pid.insert(p.pid, app.name.clone());
                if self.primed {
                    started.insert(app.name.clone());
                    events.push(Event::Started { app: app.name.clone(), process: p.clone() });
                }
            }
        }
        self.known_pids = by_pid.keys().copied().collect();

        let addr_domain: HashMap<IpAddr, &str> = resolved.iter().flat_map(|r| r.addrs.iter().map(move |a| (*a, r.name.as_str()))).collect();
        for c in connections {
            let (Some(addr), Some(pid)) = (c.remote(), c.pid) else { continue };
            let Some(process) = by_pid.get(&pid) else { continue };
            let domain = addr_domain.get(&addr).copied();
            let app: Option<&App> = match self.apps_by_pid.get(&pid) {
                Some(name) => cat.get(name),
                None if is_browser(&process.name) => None,
                None => cat.apps.iter().find(|a| domain.is_some_and(|d| a.matches_domain(d)) || a.ports.contains(&c.remote_port)),
            };
            let Some(app) = app else { continue };
            if self.known_conns.insert((app.name.clone(), addr)) && self.primed && !started.contains(&app.name) {
                events.push(Event::Connected {
                    app: app.name.clone(),
                    process: (*process).clone(),
                    addr,
                    port: c.remote_port,
                    domain: domain.map(String::from),
                });
            }
        }
        self.primed = true;
        events
    }
}

fn match_process<'a>(cat: &'a Catalogue, p: &Process) -> Option<&'a App> {
    cat.apps.iter().find(|a| a.matches_executable(&p.name) || p.exe.as_deref().is_some_and(|e| a.matches_binary(e)))
}

pub fn to_finding(meta: &MonitorMeta, cat: &Catalogue, event: &Event) -> Finding {
    let (app_name, process) = match event {
        Event::Started { app, process } | Event::Connected { app, process, .. } => (app, process),
    };
    let app = cat.get(app_name);
    let watches = app.is_some_and(|a| a.category.watches_user());
    let (severity, status) = if watches { (Severity::High, Status::Fail) } else { (Severity::Medium, Status::Warn) };
    let summary = match event {
        Event::Started { .. } if watches => format!("{app_name} started and can see your screen"),
        Event::Started { .. } => format!("{app_name} started: someone elsewhere could see and control this computer"),
        Event::Connected { domain: Some(d), .. } => format!("{app_name} connected to {d}"),
        Event::Connected { addr, port, .. } => format!("{app_name} connected to {addr}:{port}"),
    };
    let peer = match event {
        Event::Connected { domain: Some(d), .. } => d.clone(),
        Event::Connected { addr, port, .. } => format!("{addr}:{port}"),
        Event::Started { .. } => String::new(),
    };
    let (key, args): (_, Vec<(&str, &str)>) = match event {
        Event::Started { .. } if watches => ("sum.ra.started_watching", vec![("app", app_name.as_str())]),
        Event::Started { .. } => ("sum.ra.started", vec![("app", app_name.as_str())]),
        Event::Connected { .. } => ("sum.ra.connected", vec![("app", app_name.as_str()), ("peer", peer.as_str())]),
    };
    let mut f = meta
        .event(severity, status, summary)
        .key(key, &args)
        .evidence(SUBJECT, app_name)
        .evidence("process", format!("{} (pid {})", process.name, process.pid))
        .remediation(if watches {
            "If you did not expect this app, it may be watching what you do. Check the Remote access page."
        } else {
            "If you are not expecting a remote session, disconnect from the internet and check the Remote access page."
        });
    if let Some(app) = app {
        f = f.evidence("category", app.category.as_str());
    }
    if let Some(exe) = &process.exe {
        f = f.evidence("path", exe);
    }
    if let Event::Connected { addr, port, domain, .. } = event {
        f = f.evidence("remote", format!("{addr}:{port}"));
        if let Some(d) = domain {
            f = f.evidence("domain", d);
        }
    }
    f
}

impl Monitor for Started {
    fn meta(&self) -> &MonitorMeta {
        &self.meta
    }

    fn run(&self, _ctx: &CheckContext, sink: &dyn EventSink, stop: &StopToken) -> Result<(), CheckError> {
        let cat = catalogue();
        let mut table = ProcessTable::new();
        let mut watch = Watch::default();
        let mut resolved: Vec<Resolved> = Vec::new();
        let mut dns_at: Option<Instant> = None;
        loop {
            if dns_at.is_none_or(|t| t.elapsed() >= DNS_REFRESH) {
                resolved = resolve(cat);
                dns_at = Some(Instant::now());
            }
            let processes = table.snapshot();
            let connections = connections(cat, &watch, &processes);
            for event in watch.poll(cat, &processes, &connections, &resolved) {
                sink.emit(to_finding(&self.meta, cat, &event));
            }
            if stop.wait(POLL) {
                return Ok(());
            }
        }
    }
}

#[cfg(windows)]
fn resolve(cat: &Catalogue) -> Vec<Resolved> {
    crate::win::resolved(cat)
}

#[cfg(not(windows))]
fn resolve(_cat: &Catalogue) -> Vec<Resolved> {
    Vec::new()
}

#[cfg(windows)]
fn connections(_cat: &Catalogue, _watch: &Watch, _processes: &[Process]) -> Vec<Connection> {
    crate::win::connections()
}

#[cfg(target_os = "linux")]
fn connections(cat: &Catalogue, watch: &Watch, processes: &[Process]) -> Vec<Connection> {
    // Mapping sockets to pids walks /proc/*/fd; limit it to matched
    // processes and to connections on catalogue ports.
    let ports: HashSet<u16> = cat.apps.iter().flat_map(|a| a.ports.iter().copied()).collect();
    let mut pids: HashSet<u32> = watch.apps_by_pid.keys().copied().collect();
    // Processes new this poll may be catalogue apps too.
    pids.extend(processes.iter().filter(|p| !watch.known_pids.contains(&p.pid)).map(|p| p.pid));
    crate::linux::connections_for(&pids, &ports)
}

#[cfg(not(any(windows, target_os = "linux")))]
fn connections(_cat: &Catalogue, _watch: &Watch, _processes: &[Process]) -> Vec<Connection> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::snapshot::ConnState;

    fn proc(pid: u32, name: &str, exe: &str) -> Process {
        Process { pid, name: name.into(), exe: Some(exe.into()), signer: None }
    }

    fn conn(pid: u32, remote: &str, port: u16) -> Connection {
        Connection {
            local_addr: "10.0.0.2".parse().unwrap(),
            local_port: 50000,
            remote_addr: Some(remote.parse().unwrap()),
            remote_port: port,
            state: ConnState::Established,
            pid: Some(pid),
        }
    }

    #[test]
    fn baseline_then_new_process_and_connection() {
        let cat = catalogue();
        let mut w = Watch::default();
        let tv = proc(10, "TeamViewer_Service.exe", r"C:\Program Files\TeamViewer\TeamViewer_Service.exe");
        let base = vec![proc(1, "explorer.exe", r"C:\Windows\explorer.exe"), tv.clone()];
        // Baseline: nothing reported even though TeamViewer runs.
        assert!(w.poll(cat, &base, &[conn(10, "217.146.28.10", 443)], &[]).is_empty());
        // Same state again: still quiet.
        assert!(w.poll(cat, &base, &[conn(10, "217.146.28.10", 443)], &[]).is_empty());

        // AnyDesk starts.
        let mut now = base.clone();
        now.push(proc(20, "AnyDesk.exe", r"C:\Program Files (x86)\AnyDesk\AnyDesk.exe"));
        let ev = w.poll(cat, &now, &[], &[]);
        assert_eq!(ev.len(), 1);
        assert!(matches!(&ev[0], Event::Started { app, .. } if app == "AnyDesk"));

        // TeamViewer opens a session to a new address.
        let ev = w.poll(cat, &now, &[conn(10, "217.146.28.99", 443)], &[]);
        assert!(matches!(&ev[0], Event::Connected { app, .. } if app == "TeamViewer"));

        // A browser to a catalogue domain is ignored; an unknown process is not.
        now.push(proc(30, "chrome.exe", r"C:\chrome.exe"));
        now.push(proc(31, "updsvc.exe", r"C:\ProgramData\x\updsvc.exe"));
        let resolved = vec![Resolved { name: "api.activtrak.com".into(), addrs: vec!["34.120.10.7".parse().unwrap()] }];
        let ev = w.poll(cat, &now, &[conn(30, "34.120.10.7", 443), conn(31, "34.120.10.7", 443)], &resolved);
        assert_eq!(ev.len(), 1, "{ev:?}");
        let f = to_finding(&Started::new().meta, cat, &ev[0]);
        assert_eq!(f.summary, "ActivTrak connected to api.activtrak.com");
        assert_eq!((f.severity, f.status), (Severity::High, Status::Fail));
        assert_eq!(f.evidence[SUBJECT], "ActivTrak");
    }
}
