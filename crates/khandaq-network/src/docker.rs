//! `net.docker.tcp`: the Docker daemon accepting commands over TCP without
//! client certificates. Whoever reaches that port controls Docker, and so the
//! machine (a container can mount the whole disk).
//!
//! Sources: `daemon.json` `hosts`/`tlsverify`, `-H`/`--host` in the systemd
//! unit and its drop-ins or `/etc/default/docker`, Docker Desktop's "Expose
//! daemon on tcp://localhost:2375 without TLS" setting, and a listener on
//! port 2375 from the same socket list as `net.ports.listening`.

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use khandaq_core::safe::userfile::{self, Owner};
use khandaq_core::{Check, CheckContext, CheckError, CheckMeta, Domain, Finding, Severity, Targets};
use serde_json::Value;

use crate::ports::{Listener, Proto, Scope, bind_scope};

/// Docker's unencrypted API port.
const PLAIN_PORT: u16 = 2375;
const MAX_CONFIG: u64 = 1024 * 1024;

/// Daemon hosts from one source, and whether client certificates are required.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct DaemonConfig {
    pub hosts: Vec<String>,
    pub tlsverify: bool,
}

/// `hosts` and `tlsverify` from `daemon.json`.
pub fn from_daemon_json(v: &Value) -> DaemonConfig {
    let hosts = match &v["hosts"] {
        Value::Array(a) => a.iter().filter_map(|h| h.as_str().map(str::to_string)).collect(),
        Value::String(s) => vec![s.clone()],
        _ => Vec::new(),
    };
    DaemonConfig { hosts, tlsverify: v["tlsverify"].as_bool() == Some(true) }
}

/// `-H`/`--host` and `--tlsverify` from dockerd command lines (systemd
/// `ExecStart=`, `DOCKER_OPTS=` in `/etc/default/docker`). Comments skipped.
pub fn from_command_lines(text: &str) -> DaemonConfig {
    let mut out = DaemonConfig::default();
    for line in text.lines().map(str::trim).filter(|l| !l.starts_with('#') && !l.starts_with(';')) {
        let mut words = line.split(|c: char| c.is_whitespace() || c == '"' || c == '\'').filter(|w| !w.is_empty()).peekable();
        while let Some(w) = words.next() {
            // `ExecStart=/usr/bin/dockerd`, `DOCKER_OPTS=-H` and the like.
            let w = w
                .rsplit_once('=')
                .filter(|(k, _)| k.chars().all(|c| c.is_ascii_uppercase() || c == '_') || *k == "ExecStart")
                .map_or(w, |(_, v)| v);
            match w {
                "-H" | "--host" => {
                    if let Some(h) = words.next() {
                        out.hosts.push(h.to_string());
                    }
                }
                "--tlsverify" | "--tlsverify=true" => out.tlsverify = true,
                _ => {
                    if let Some(h) = w.strip_prefix("-H=").or_else(|| w.strip_prefix("--host=")) {
                        out.hosts.push(h.to_string());
                    }
                }
            }
        }
    }
    out
}

/// Docker Desktop's "expose daemon on tcp://localhost:2375 without TLS".
pub fn desktop_exposes(settings: &Value) -> bool {
    settings["exposeDockerAPIOnTCP2375"].as_bool() == Some(true)
}

/// Whether a `tcp://` host is bound to loopback only; `None` for non-TCP hosts.
pub fn tcp_loopback(host: &str) -> Option<bool> {
    let rest = host.strip_prefix("tcp://")?;
    let hostport = rest.split('/').next().unwrap_or("");
    let h = if let Some(v6) = hostport.strip_prefix('[') {
        v6.split(']').next().unwrap_or("")
    } else {
        hostport.rsplit_once(':').map_or(hostport, |(h, _)| h)
    };
    Some(h.eq_ignore_ascii_case("localhost") || h.parse::<IpAddr>().is_ok_and(|a| a.is_loopback()))
}

/// What was found, from one place.
#[derive(Debug, Clone, PartialEq)]
pub enum Source {
    Daemon { place: String, config: DaemonConfig },
    Desktop { user: String, place: String },
}

pub fn assess(meta: &CheckMeta, sources: &[Source], listeners: &[Listener]) -> Vec<Finding> {
    let mut out = Vec::new();
    for s in sources {
        match s {
            Source::Daemon { place, config } if !config.tlsverify => {
                for host in &config.hosts {
                    let Some(local) = tcp_loopback(host) else { continue };
                    let (f, sev) = if local {
                        (
                            meta.warn(format!("Docker accepts commands on {host} without client certificates ({place})"))
                                .key("sum.net.docker.tcp.local", &[("endpoint", host), ("where", place)]),
                            Severity::Medium,
                        )
                    } else {
                        (
                            meta.fail(format!("Docker accepts commands from the network on {host} without client certificates ({place})"))
                                .key("sum.net.docker.tcp.open", &[("endpoint", host), ("where", place)]),
                            Severity::High,
                        )
                    };
                    out.push(finish(f.evidence("endpoint", host).evidence("where", place), sev));
                }
            }
            Source::Daemon { .. } => {}
            Source::Desktop { user, place } => {
                let f = meta
                    .warn(format!("{user}: Docker Desktop exposes the daemon on tcp://localhost:2375 without TLS"))
                    .key("sum.net.docker.tcp.desktop", &[("user", user)])
                    .evidence("user", user)
                    .evidence("where", place);
                out.push(finish(f, Severity::Medium));
            }
        }
    }
    for l in listeners.iter().filter(|l| l.proto == Proto::Tcp && l.port == PLAIN_PORT) {
        let addr = l.addr.to_string();
        let local = bind_scope(l.addr) == Scope::Loopback;
        let f = if local {
            meta.warn(format!("{} listens on Docker's unencrypted port {addr}:2375", l.process))
                .key("sum.net.docker.tcp.listening_local", &[("process", &l.process), ("addr", &addr)])
        } else {
            meta.fail(format!("{} listens on Docker's unencrypted port {addr}:2375, reachable from the network", l.process))
                .key("sum.net.docker.tcp.listening", &[("process", &l.process), ("addr", &addr)])
        };
        out.push(finish(
            f.evidence("process", &l.process).evidence("addr", &addr).evidence("pid", l.pid),
            if local { Severity::Medium } else { Severity::High },
        ));
    }
    if out.is_empty() {
        out.push(if sources.is_empty() {
            meta.not_applicable("No Docker daemon configuration found").key("sum.net.docker.tcp.none", &[])
        } else {
            meta.pass("Docker does not accept commands over TCP without client certificates").key("sum.net.docker.tcp.ok", &[])
        });
    }
    out
}

fn finish(mut f: Finding, sev: Severity) -> Finding {
    f.severity = sev;
    f.remediation("Remove the tcp:// host (use the local socket or pipe), or require client certificates with tlsverify; in Docker Desktop turn off \"Expose daemon on tcp://localhost:2375 without TLS\".")
}

// ---- probe ---------------------------------------------------------------

fn read_json(path: &Path, owner: &Owner) -> Option<Value> {
    serde_json::from_str(&userfile::read_text(path, owner, MAX_CONFIG)?).ok()
}

fn probe() -> Vec<Source> {
    let mut out = Vec::new();
    let mut daemon_json = |path: &Path, owner: &Owner| {
        if let Some(v) = read_json(path, owner) {
            out.push(Source::Daemon { place: path.display().to_string(), config: from_daemon_json(&v) });
        }
    };
    if cfg!(windows) {
        if let Some(pd) = std::env::var_os("ProgramData") {
            daemon_json(&PathBuf::from(pd).join(r"docker\config\daemon.json"), &Owner::Machine);
        }
    } else {
        daemon_json(Path::new("/etc/docker/daemon.json"), &Owner::Machine);
    }
    let homes = userfile::homes();
    // Docker Desktop's engine settings (Windows and macOS).
    if !cfg!(target_os = "linux") {
        for h in &homes {
            daemon_json(&h.path.join(".docker/daemon.json"), &h.owner);
        }
    }
    if cfg!(target_os = "linux") {
        let mut units: Vec<PathBuf> = [
            "/etc/systemd/system/docker.service",
            "/lib/systemd/system/docker.service",
            "/usr/lib/systemd/system/docker.service",
            "/etc/default/docker",
            "/etc/sysconfig/docker",
        ]
        .iter()
        .map(PathBuf::from)
        .collect();
        // path-ok: /etc, root's.
        if let Ok(rd) = std::fs::read_dir("/etc/systemd/system/docker.service.d") {
            units.extend(rd.flatten().map(|e| e.path()).filter(|p| p.extension().is_some_and(|e| e == "conf")));
        }
        for p in units {
            if let Some(text) = userfile::read_text(&p, &Owner::Machine, MAX_CONFIG) {
                out.push(Source::Daemon { place: p.display().to_string(), config: from_command_lines(&text) });
            }
        }
    }
    let desktop: &[&str] = if cfg!(windows) {
        &[r"AppData\Roaming\Docker\settings-store.json", r"AppData\Roaming\Docker\settings.json"]
    } else if cfg!(target_os = "macos") {
        &["Library/Group Containers/group.com.docker/settings-store.json", "Library/Group Containers/group.com.docker/settings.json"]
    } else {
        &[".docker/desktop/settings-store.json", ".docker/desktop/settings.json"]
    };
    for h in &homes {
        for rel in desktop {
            let path = h.path.join(rel);
            if let Some(v) = read_json(&path, &h.owner) {
                if desktop_exposes(&v) {
                    out.push(Source::Desktop { user: h.name.clone(), place: path.display().to_string() });
                } else {
                    out.push(Source::Daemon { place: path.display().to_string(), config: DaemonConfig::default() });
                }
                break;
            }
        }
    }
    out
}

pub struct DockerTcp {
    meta: CheckMeta,
}

impl DockerTcp {
    pub fn new() -> Self {
        Self {
            meta: CheckMeta {
                id: "net.docker.tcp",
                title: "Docker daemon open on TCP",
                domain: Domain::Network,
                targets: Targets::EVERYWHERE,
                severity: Severity::High,
                description: "A Docker daemon that takes commands over TCP without client certificates gives anyone who reaches the port full control of the machine.",
                requires_admin: false,
                interval: Duration::from_secs(60 * 60),
            },
        }
    }
}

impl Check for DockerTcp {
    fn meta(&self) -> &CheckMeta {
        &self.meta
    }

    fn run(&self, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        Ok(assess(&self.meta, &probe(), &crate::listening_sockets(&self.meta).unwrap_or_default()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use khandaq_core::Status;
    use serde_json::json;

    #[test]
    fn reads_daemon_json() {
        let c = from_daemon_json(&json!({"hosts": ["unix:///var/run/docker.sock", "tcp://0.0.0.0:2375"], "tlsverify": false}));
        assert_eq!(c, DaemonConfig { hosts: vec!["unix:///var/run/docker.sock".into(), "tcp://0.0.0.0:2375".into()], tlsverify: false });
        assert!(from_daemon_json(&json!({"hosts": ["tcp://0.0.0.0:2376"], "tlsverify": true})).tlsverify);
    }

    #[test]
    fn reads_command_lines() {
        let unit = "[Service]\nExecStart=\nExecStart=/usr/bin/dockerd -H fd:// -H tcp://0.0.0.0:2375 --containerd=/run/containerd/containerd.sock\n# ExecStart=/usr/bin/dockerd --host=tcp://10.0.0.1:2376\n";
        assert_eq!(from_command_lines(unit), DaemonConfig { hosts: vec!["fd://".into(), "tcp://0.0.0.0:2375".into()], tlsverify: false });
        let opts = "DOCKER_OPTS=\"--host=tcp://127.0.0.1:2376 --tlsverify\"\n";
        assert_eq!(from_command_lines(opts), DaemonConfig { hosts: vec!["tcp://127.0.0.1:2376".into()], tlsverify: true });
        assert_eq!(from_command_lines("DOCKER_OPTS=\"-H=tcp://192.0.2.4:2375\"").hosts, ["tcp://192.0.2.4:2375"]);
    }

    #[test]
    fn classifies_hosts() {
        assert_eq!(tcp_loopback("tcp://127.0.0.1:2375"), Some(true));
        assert_eq!(tcp_loopback("tcp://localhost:2375"), Some(true));
        assert_eq!(tcp_loopback("tcp://[::1]:2375"), Some(true));
        assert_eq!(tcp_loopback("tcp://0.0.0.0:2375"), Some(false));
        assert_eq!(tcp_loopback("tcp://:2375"), Some(false));
        assert_eq!(tcp_loopback("unix:///var/run/docker.sock"), None);
        assert!(desktop_exposes(&json!({"exposeDockerAPIOnTCP2375": true})));
        assert!(!desktop_exposes(&json!({"exposeDockerAPIOnTCP2375": false})));
    }

    #[test]
    fn findings() {
        let meta = DockerTcp::new().meta;
        let daemon = |hosts: &[&str], tlsverify| Source::Daemon {
            place: "daemon.json".into(),
            config: DaemonConfig { hosts: hosts.iter().map(|h| h.to_string()).collect(), tlsverify },
        };
        let out = assess(&meta, &[daemon(&["unix:///var/run/docker.sock", "tcp://0.0.0.0:2375", "tcp://127.0.0.1:2375"], false)], &[]);
        let got: Vec<(Status, Severity)> = out.iter().map(|f| (f.status, f.severity)).collect();
        assert_eq!(got, [(Status::Fail, Severity::High), (Status::Warn, Severity::Medium)]);
        assert_eq!(assess(&meta, &[daemon(&["tcp://0.0.0.0:2376"], true)], &[])[0].status, Status::Pass);
        let out = assess(&meta, &[Source::Desktop { user: "alice".into(), place: "settings-store.json".into() }], &[]);
        assert_eq!((out[0].status, out[0].severity), (Status::Warn, Severity::Medium));
        let l = |addr: &str, port| Listener { proto: Proto::Tcp, addr: addr.parse().unwrap(), port, pid: 7, process: "dockerd".into() };
        let out = assess(&meta, &[], &[l("0.0.0.0", 2375), l("127.0.0.1", 2375), l("0.0.0.0", 8080)]);
        let got: Vec<(Status, Severity)> = out.iter().map(|f| (f.status, f.severity)).collect();
        assert_eq!(got, [(Status::Fail, Severity::High), (Status::Warn, Severity::Medium)]);
        assert_eq!(assess(&meta, &[], &[])[0].status, Status::NotApplicable);
    }
}
