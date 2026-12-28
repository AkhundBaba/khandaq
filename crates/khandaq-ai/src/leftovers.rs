//! `os.health.leftovers`: processes still running that nobody needs, and
//! processes using far more than their share. Report only.
//!
//! - **Orphaned dev servers**: a `node`/`python`/`ruby`/`java`... process
//!   listening on a port whose terminal or AI agent is gone (no parent, a
//!   reused parent id, or adopted by init / `systemd --user` / launchd and,
//!   on Linux, not started as a service). Build daemons that detach on purpose
//!   and stop when idle (Gradle, Kotlin) are not leftovers.
//! - **Orphaned and duplicate MCP servers**: a command line naming MCP that
//!   outlived its agent, or the same server command running more than once in
//!   one agent session (each session starts its own copy, which is normal; only
//!   the first process of a copy counts, not the runtime it starts).
//! - **Runaway processes**: memory (resident, commit on Windows, swap on
//!   Linux) or average CPU since start above the data thresholds.
//!
//! The operating system's, security products' and Al-Khandaq's own processes
//! are never listed (Al-Khandaq reports its own use in `os.health.footprint`);
//! AI agents themselves appear only as runaway, never as leftovers. Command
//! lines are matched, never shown: they can hold keys. Names, runtimes and
//! thresholds are data (`khandaq-os` `data/runtime.json`, this crate's
//! catalogue for agents).

use std::collections::{BTreeMap, HashMap};
use std::time::Duration;

use khandaq_core::{Check, CheckContext, CheckError, CheckMeta, Domain, Finding, Severity, Targets};
use khandaq_os::runtime::{LeftoverRules, MB, Protected, size};

use crate::catalogue::Network;
use crate::net::{Proc, agent_ancestor, agent_name, stem};

pub const ID: &str = "os.health.leftovers";

/// What a process uses.
#[derive(Debug, Clone, Default)]
pub struct Usage {
    /// Resident memory, bytes.
    pub rss: u64,
    /// Windows: private bytes (its share of the commit charge).
    pub commit: Option<u64>,
    /// Linux: swapped-out bytes (`VmSwap`).
    pub swap: Option<u64>,
    /// CPU time since start, milliseconds.
    pub cpu_ms: u64,
    /// Linux: the last line of `/proc/<pid>/cgroup`.
    pub cgroup: Option<String>,
}

/// Whether the process that started `pid` is gone.
pub fn orphaned(procs: &HashMap<u32, Proc>, pid: u32, cgroup: Option<&str>, adopters: &[String]) -> bool {
    let Some(p) = procs.get(&pid) else { return false };
    let Some(parent) = p.parent.and_then(|pp| procs.get(&pp)) else { return true };
    if parent.start > p.start {
        // The parent id was reused after the real parent exited.
        return true;
    }
    if adopters.contains(&stem(&parent.name)) {
        // Adopted, unless systemd started it on purpose: a service, or an app the desktop
        // launched (`app-*.scope`). A terminal's own scope (`vte-spawn-*`, `session-N`) does not count.
        let last = cgroup.map(|c| c.trim_end().rsplit('/').next().unwrap_or_default()).unwrap_or_default();
        return !(last.ends_with(".service") || (last.starts_with("app-") && last.ends_with(".scope")));
    }
    false
}

/// Script files a runtime runs; a word with one of these endings is a target, not a value.
const SCRIPT_EXT: &[&str] = &[".js", ".mjs", ".cjs", ".ts", ".mts", ".py", ".rb", ".jar", ".php", ".pl", ".exs"];

/// Whether a command-line word is safe to show: a script file or a package name
/// (`@scope/name`, `name@1.2`). Anything else may be a key, so it is never shown.
fn shows_as_target(w: &str) -> bool {
    // `:` marks a URL or host:port, where `user:secret@host` hides a password.
    if w.starts_with('-') || w.contains(['=', ':']) {
        return false;
    }
    let scoped = w.starts_with('@') && w[1..].contains('/') && !w[1..].contains('@');
    let package_chars = |s: &str| !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '/' | '-'));
    let versioned = w.rsplit_once('@').is_some_and(|(n, v)| {
        let name = n.strip_prefix('@').unwrap_or(n);
        package_chars(name)
            && v.starts_with(|c: char| c.is_ascii_digit())
            && v.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '+' | '-'))
    });
    scoped || versioned || SCRIPT_EXT.iter().any(|e| w.ends_with(e))
}

/// `node server.js`, `npx server-filesystem`: the program and the script or package it runs,
/// never any other argument (a flag's value or a bare word may be a key).
pub fn label(p: &Proc) -> String {
    let mut words = p.cmd.split(' ');
    let program = words.next().filter(|w| !w.is_empty()).map(str::to_string).unwrap_or_else(|| stem(&p.name));
    let target = words.find(|w| shows_as_target(w)).map(|w| w.trim_end_matches('/').rsplit('/').next().unwrap_or(w));
    let out = match target {
        Some(t) if !t.is_empty() => format!("{program} {t}"),
        _ => program,
    };
    out.chars().take(60).collect()
}

/// Resident memory of `root` and everything it started (a few levels down).
fn tree_rss(procs: &HashMap<u32, Proc>, usage: &HashMap<u32, Usage>, root: u32) -> u64 {
    let under = |mut pid: u32| {
        for _ in 0..8 {
            if pid == root {
                return true;
            }
            match procs.get(&pid).and_then(|p| p.parent) {
                Some(pp) if pp != pid => pid = pp,
                _ => return false,
            }
        }
        false
    };
    procs.keys().filter(|pid| under(**pid)).map(|pid| usage.get(pid).map_or(0, |u| u.rss)).sum()
}

fn mcp_like(p: &Proc, rules: &LeftoverRules) -> bool {
    rules.mcp_words.iter().any(|w| p.cmd.contains(w.as_str()))
}

/// A JVM whose main class is a build daemon; the class is a word of its own on the command line.
fn build_daemon(p: &Proc, rules: &LeftoverRules) -> bool {
    p.cmd.split(' ').any(|w| rules.daemons.iter().any(|d| w.eq_ignore_ascii_case(d)))
}

#[allow(clippy::too_many_arguments)] // Every input is a separate measurement; a struct would only rename them.
pub fn assess(
    meta: &CheckMeta,
    procs: &HashMap<u32, Proc>,
    usage: &HashMap<u32, Usage>,
    ports: &HashMap<u32, Vec<u16>>,
    net: &Network,
    rules: &LeftoverRules,
    protected: &Protected,
    now: u64,
) -> Vec<Finding> {
    let mut out = Vec::new();
    let mut pids: Vec<u32> = procs.keys().copied().collect();
    pids.sort_unstable();
    let quiet = |p: &Proc| protected.process(&stem(&p.name)) || protected.own(&p.cmd);
    let is_agent = |p: &Proc| agent_name(&p.name, &p.cmd, net).is_some();
    let cg = |pid: u32| usage.get(&pid).and_then(|u| u.cgroup.as_deref());
    // An agent's own command line names MCP too (`--mcp-config`); it is the client, not a server.
    let mcp = |p: &Proc| mcp_like(p, rules) && !is_agent(p);

    // Orphans.
    for &pid in &pids {
        let p = &procs[&pid];
        if quiet(p) || is_agent(p) || agent_ancestor(procs, pid, net).is_some() || !orphaned(procs, pid, cg(pid), &rules.adopters) {
            continue;
        }
        let name = label(p);
        let pid_s = pid.to_string();
        let mem = size(usage.get(&pid).map_or(0, |u| u.rss));
        let f = match ports.get(&pid) {
            Some(listen) if rules.dev_runtimes.contains(&stem(&p.name)) && !build_daemon(p, rules) => {
                let list = listen.iter().map(u16::to_string).collect::<Vec<_>>().join(", ");
                meta.warn(format!(
                    "{name} (process {pid}) is still listening on port {list}, but the terminal or agent that started it is gone"
                ))
                .key("sum.os.health.leftovers.orphan_server", &[("name", &name), ("pid", &pid_s), ("ports", &list)])
                .evidence("ports", &list)
            }
            _ if mcp(p) => meta
                .warn(format!("The MCP server {name} (process {pid}) is still running, but the agent that started it is gone"))
                .key("sum.os.health.leftovers.orphan_mcp", &[("name", &name), ("pid", &pid_s)]),
            _ => continue,
        };
        out.push(with_low(f).evidence("subject", &name).evidence("pid", pid).evidence("memory", mem));
    }

    // The same MCP server command more than once in a session: count the first process of each copy only.
    let roots: Vec<u32> = pids
        .iter()
        .copied()
        .filter(|pid| {
            let p = &procs[pid];
            mcp(p) && !quiet(p) && !p.parent.and_then(|pp| procs.get(&pp)).is_some_and(mcp)
        })
        .collect();
    let session = |pid: u32| {
        let agent = agent_ancestor(procs, pid, net)?;
        procs.iter().find(|(_, p)| std::ptr::eq(*p, agent)).map(|(id, _)| *id)
    };
    let mut groups: BTreeMap<(&str, Option<u32>), Vec<u32>> = BTreeMap::new();
    for pid in &roots {
        groups.entry((procs[pid].cmd.as_str(), session(*pid))).or_default().push(*pid);
    }
    for (_, copies) in groups.into_iter().filter(|(_, v)| v.len() > 1) {
        let name = label(&procs[&copies[0]]);
        let n = copies.len().to_string();
        let mem = size(copies.iter().map(|pid| tree_rss(procs, usage, *pid)).sum());
        let list = copies.iter().map(u32::to_string).collect::<Vec<_>>().join(", ");
        out.push(
            with_low(
                meta.warn(format!("The MCP server {name} is running {n} times ({mem} together)"))
                    .key("sum.os.health.leftovers.duplicate_mcp", &[("name", &name), ("copies", &n), ("memory", &mem)]),
            )
            .evidence("subject", &name)
            .evidence("pids", list),
        );
    }

    // Runaway use.
    for &pid in &pids {
        let p = &procs[&pid];
        let Some(u) = usage.get(&pid) else { continue };
        if quiet(p) {
            continue;
        }
        let name = label(p);
        let pid_s = pid.to_string();
        let age = now.saturating_sub(p.start);
        let cpu = if p.start > 0 && age > 0 { u.cpu_ms / 10 / age } else { 0 };
        let f = if u.rss >= rules.rss_warn_mb * MB {
            let s = size(u.rss);
            meta.warn(format!("{name} (process {pid}) is using {s} of memory"))
                .key("sum.os.health.leftovers.memory", &[("name", &name), ("pid", &pid_s), ("size", &s)])
        } else if let Some(c) = u.commit.filter(|c| *c >= rules.commit_warn_mb * MB) {
            let s = size(c);
            meta.warn(format!("{name} (process {pid}) has reserved {s} of the commit limit"))
                .key("sum.os.health.leftovers.commit", &[("name", &name), ("pid", &pid_s), ("size", &s)])
        } else if let Some(sw) = u.swap.filter(|s| *s >= rules.swap_warn_mb * MB) {
            let s = size(sw);
            meta.warn(format!("{name} (process {pid}) has {s} in swap"))
                .key("sum.os.health.leftovers.swap", &[("name", &name), ("pid", &pid_s), ("size", &s)])
        } else if age >= rules.cpu_min_age_mins * 60 && cpu >= rules.cpu_warn_percent {
            let (pc, mins) = (cpu.to_string(), (age / 60).to_string());
            meta.warn(format!("{name} (process {pid}) has used {pc}% of a processor core on average for {mins} minutes"))
                .key("sum.os.health.leftovers.cpu", &[("name", &name), ("pid", &pid_s), ("percent", &pc), ("minutes", &mins)])
        } else {
            continue;
        };
        let mut f = with_low(f).evidence("subject", format!("{name} (runaway)")).evidence("pid", pid).evidence("memory", size(u.rss));
        if let Some(c) = u.commit {
            f = f.evidence("commit", size(c));
        }
        if let Some(s) = u.swap {
            f = f.evidence("swap", size(s));
        }
        if is_agent(p) {
            f = f.evidence("ai_agent", "yes: close the session in the agent itself");
        }
        out.push(f.evidence("cpu_average_percent", cpu));
    }

    if out.is_empty() {
        out.push(with_severity(meta.pass("No leftover or runaway processes").key("sum.os.health.leftovers.ok", &[]), Severity::Info));
    }
    out
}

fn with_severity(mut f: Finding, s: Severity) -> Finding {
    f.severity = s;
    f
}

fn with_low(f: Finding) -> Finding {
    with_severity(f, Severity::Low)
}

/// Every process with what it uses (sysinfo, plus `/proc` for swap and cgroup on Linux).
fn gather() -> (HashMap<u32, Proc>, HashMap<u32, Usage>) {
    use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};
    let Ok(mut sys) = System::new() else { return Default::default() };
    let what = ProcessRefreshKind::nothing().with_exe(UpdateKind::Always).with_cmd(UpdateKind::Always).with_memory().with_cpu();
    sys.refresh_processes_specifics(ProcessesToUpdate::All, true, what);
    let mut procs = HashMap::new();
    let mut usage = HashMap::new();
    for (pid, p) in sys.processes() {
        let args: Vec<String> = p.cmd().iter().map(|a| a.to_string_lossy().into_owned()).collect();
        let name = p.name().to_string_lossy().into_owned();
        let cmd = if args.is_empty() { stem(&name) } else { crate::net::command_line(&args) };
        let exe = p.exe().map(|e| e.to_string_lossy().into_owned()).filter(|e| !e.is_empty());
        let id = pid.as_u32();
        procs.insert(id, Proc { name, exe, cmd, parent: p.parent().map(|q| q.as_u32()), start: p.start_time() });
        #[cfg(target_os = "linux")]
        let (swap, cgroup) = {
            let status = std::fs::read_to_string(format!("/proc/{id}/status")).unwrap_or_default();
            let swap =
                status.lines().find_map(|l| l.strip_prefix("VmSwap:")).and_then(|v| v.split_whitespace().next()?.parse::<u64>().ok());
            let cgroup = std::fs::read_to_string(format!("/proc/{id}/cgroup")).ok().and_then(|t| t.lines().last().map(str::to_string));
            (swap.map(|kb| kb * 1024), cgroup)
        };
        #[cfg(not(target_os = "linux"))]
        let (swap, cgroup) = (None, None);
        // On Windows sysinfo's "virtual memory" is the private bytes, the process's share of the commit charge.
        let commit = cfg!(windows).then(|| p.virtual_memory());
        usage.insert(id, Usage { rss: p.memory(), commit, swap, cpu_ms: p.accumulated_cpu_time(), cgroup });
    }
    (procs, usage)
}

pub struct Leftovers {
    meta: CheckMeta,
}

impl Leftovers {
    pub fn new() -> Self {
        Self {
            meta: CheckMeta {
                id: ID,
                title: "Leftover and runaway processes",
                domain: Domain::Os,
                targets: Targets::EVERYWHERE,
                severity: Severity::Low,
                description: "Dev servers and MCP servers still running after the terminal or AI agent that started them is gone, \
                              the same MCP server running more than once, and processes using a great deal of memory or CPU. \
                              Report only; system, security and Al-Khandaq processes are left out.",
                requires_admin: false,
                interval: Duration::from_secs(30 * 60),
            },
        }
    }
}

impl Default for Leftovers {
    fn default() -> Self {
        Self::new()
    }
}

impl Check for Leftovers {
    fn meta(&self) -> &CheckMeta {
        &self.meta
    }

    fn run(&self, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let (procs, usage) = gather();
        let mut ports: HashMap<u32, Vec<u16>> = HashMap::new();
        // Without the socket list the dev-server rule has nothing to go on; the rest still runs.
        for l in khandaq_network::listening_sockets(&self.meta).unwrap_or_default() {
            if l.proto == khandaq_network::Proto::Tcp {
                ports.entry(l.pid).or_default().push(l.port);
            }
        }
        for v in ports.values_mut() {
            v.sort_unstable();
            v.dedup();
        }
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
        let rules = khandaq_os::runtime::rules();
        let net = &crate::scan::catalogue().network;
        // On macOS launchd is every app's and every brew service's parent: adoption says nothing there.
        let mut leftovers = rules.leftovers.clone();
        if cfg!(target_os = "macos") {
            leftovers.adopters.clear();
        }
        Ok(assess(&self.meta, &procs, &usage, &ports, net, &leftovers, &rules.protected, now))
    }
}

#[cfg(test)]
mod tests {
    use khandaq_core::Status;

    use super::*;
    use crate::catalogue::choose;

    const NOW: u64 = 1_000_000;

    fn p(name: &str, cmd: &str, parent: Option<u32>, start: u64) -> Proc {
        Proc { name: name.into(), exe: None, cmd: cmd.into(), parent, start }
    }

    fn run(procs: &[(u32, Proc)], usage: &[(u32, Usage)], ports: &[(u32, Vec<u16>)]) -> Vec<Finding> {
        let procs: HashMap<u32, Proc> = procs.iter().cloned().collect();
        let usage: HashMap<u32, Usage> = usage.iter().cloned().collect();
        let ports: HashMap<u32, Vec<u16>> = ports.iter().cloned().collect();
        let r = khandaq_os::runtime::rules();
        let cat = choose(None);
        assess(&Leftovers::new().meta, &procs, &usage, &ports, &cat.network, &r.leftovers, &r.protected, NOW)
    }

    fn keys(f: &[Finding]) -> Vec<&str> {
        f.iter().map(|x| x.summary_key.as_ref().unwrap().key.as_str()).collect()
    }

    fn adopters() -> Vec<String> {
        khandaq_os::runtime::rules().leftovers.adopters.clone()
    }

    #[test]
    fn orphan_rules() {
        let procs: HashMap<u32, Proc> = [
            (1, p("systemd", "systemd", None, 10)),
            (50, p("bash", "bash", Some(1), 100)),
            (60, p("node", "node server.js", Some(50), 200)),
            (70, p("node", "node gone.js", Some(999), 200)),
            (80, p("node", "node reused.js", Some(90), 200)),
            (90, p("bash", "bash", Some(1), 300)),
            (95, p("node", "node adopted.js", Some(1), 200)),
        ]
        .into_iter()
        .collect();
        let a = adopters();
        assert!(!orphaned(&procs, 60, None, &a), "its terminal is alive");
        assert!(orphaned(&procs, 70, None, &a), "its parent is gone");
        assert!(orphaned(&procs, 80, None, &a), "the parent id belongs to a newer process");
        assert!(orphaned(&procs, 95, Some("0::/user.slice/user-1000.slice/session-2.scope"), &a), "adopted by init from a session");
        assert!(!orphaned(&procs, 95, Some("0::/system.slice/webapp.service"), &a), "a service systemd started on purpose");
        let desktop_app = "0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-gnome-jetbrains-idea-4242.scope";
        assert!(!orphaned(&procs, 95, Some(desktop_app), &a), "an app started from the desktop");
        let terminal = "0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-org.gnome.Terminal.slice/vte-spawn-1a2b.scope";
        assert!(orphaned(&procs, 95, Some(terminal), &a), "left behind by a closed terminal tab");
        assert!(!orphaned(&procs, 95, None, &[]), "with no adopters (macOS) adoption is not a signal");
    }

    #[test]
    fn an_orphaned_dev_server_is_reported_without_its_arguments() {
        let f = run(
            &[
                (1, p("systemd", "systemd", None, 10)),
                (50, p("zsh", "zsh", Some(1), 100)),
                (60, p("node", "node /home/dev/app/server.js --token=s3cr3t", Some(50), 200)),
                (70, p("node", "node /home/dev/old/vite.js --port 5173", Some(4242), 200)),
                (71, p("python3", "python3 worker.py", Some(4242), 200)),
            ],
            &[(70, Usage { rss: 300 * MB, ..Usage::default() })],
            &[(60, vec![3000]), (70, vec![5173])],
        );
        assert_eq!(
            keys(&f),
            ["sum.os.health.leftovers.orphan_server"],
            "a live terminal's server and a non-listening script are left alone"
        );
        assert_eq!(f[0].status, Status::Warn);
        assert_eq!(f[0].evidence["ports"], "5173");
        assert_eq!(f[0].evidence["subject"], "node vite.js");
        assert!(f.iter().all(|x| !x.summary.contains("--port") && !format!("{:?}", x.evidence).contains("s3cr3t")));
    }

    #[test]
    fn mcp_servers_left_behind_or_started_twice() {
        let f = run(
            &[
                (10, p("claude", "claude --mcp-config /home/dev/.mcp.json", Some(5), 100)),
                (5, p("bash", "bash", None, 50)),
                // Two copies in one session: npx and the node it starts; only npx counts.
                (11, p("npx", "npx @modelcontextprotocol/server-filesystem /home/dev", Some(10), 200)),
                (12, p("node", "node /cache/server-filesystem/dist/index.js /home/dev mcp", Some(11), 201)),
                (13, p("npx", "npx @modelcontextprotocol/server-filesystem /home/dev", Some(10), 300)),
                (14, p("node", "node /cache/server-filesystem/dist/index.js /home/dev mcp", Some(13), 301)),
                // An agent-less leftover.
                (20, p("uvx", "uvx mcp-server-fetch", Some(777), 200)),
            ],
            &[
                (11, Usage { rss: 20 * MB, ..Usage::default() }),
                (12, Usage { rss: 30 * MB, ..Usage::default() }),
                (13, Usage { rss: 25 * MB, ..Usage::default() }),
                (14, Usage { rss: 35 * MB, ..Usage::default() }),
            ],
            &[],
        );
        assert_eq!(keys(&f), ["sum.os.health.leftovers.orphan_mcp", "sum.os.health.leftovers.duplicate_mcp"]);
        assert_eq!(f[0].evidence["subject"], "uvx", "a bare word is never shown: it could be a key");
        let dup = &f[1];
        assert_eq!(dup.summary_key.as_ref().unwrap().args["copies"], "2");
        assert_eq!(
            (dup.evidence["pids"].as_str(), dup.summary_key.as_ref().unwrap().args["memory"].as_str()),
            ("11, 13", "110 MB"),
            "each copy with the runtime it started"
        );
    }

    #[test]
    fn one_mcp_server_per_session_is_normal() {
        let f = run(
            &[
                (10, p("claude", "claude", None, 100)),
                (11, p("claude", "claude", None, 100)),
                (20, p("notes", "notes mcp serve", Some(10), 200)),
                (21, p("notes", "notes mcp serve", Some(11), 200)),
            ],
            &[],
            &[],
        );
        assert_eq!(keys(&f), ["sum.os.health.leftovers.ok"]);
    }

    #[test]
    fn build_daemons_detach_on_purpose() {
        let java = |main: &str| p("java", &format!("java -xmx2g {main} 9.1"), Some(4242), 200);
        let gradle = run(&[(70, java("org.gradle.launcher.daemon.bootstrap.gradledaemon"))], &[], &[(70, vec![40000])]);
        assert_eq!(keys(&gradle), ["sum.os.health.leftovers.ok"]);
        let other = run(&[(70, java("com.example.gradledaemon"))], &[], &[(70, vec![40000])]);
        assert_eq!(keys(&other), ["sum.os.health.leftovers.orphan_server"], "a similar name is not enough");
    }

    #[test]
    fn runaway_thresholds_and_protected_processes() {
        let r = &khandaq_os::runtime::rules().leftovers;
        let mins = r.cpu_min_age_mins * 60;
        let busy = |pct: u64, age: u64| Usage { cpu_ms: pct * 10 * age, ..Usage::default() };
        let f = run(
            &[
                (1, p("bigapp", "bigapp", None, 10)),
                (2, p("leaky", "leaky", None, 10)),
                (3, p("spinner", "spinner", None, NOW - mins)),
                (4, p("brief", "brief", None, NOW - mins / 2)),
                (5, p("calm", "calm", None, 10)),
                (6, p("svchost.exe", "svchost -k netsvcs", None, 10)),
                (7, p("MsMpEng.exe", "msmpeng", None, 10)),
                (8, p("khandaq-agent", "khandaq-agent", None, 10)),
                (9, p("swappy", "swappy", None, 10)),
            ],
            &[
                (1, Usage { rss: r.rss_warn_mb * MB, ..Usage::default() }),
                (2, Usage { commit: Some(r.commit_warn_mb * MB), ..Usage::default() }),
                (3, busy(r.cpu_warn_percent, mins)),
                (4, busy(100, mins / 2)),
                (5, busy(r.cpu_warn_percent - 1, NOW - 10)),
                (6, Usage { rss: 64 << 30, ..Usage::default() }),
                (7, Usage { rss: 64 << 30, ..Usage::default() }),
                (8, Usage { rss: 64 << 30, ..Usage::default() }),
                (9, Usage { swap: Some(r.swap_warn_mb * MB), ..Usage::default() }),
            ],
            &[],
        );
        assert_eq!(
            keys(&f),
            [
                "sum.os.health.leftovers.memory",
                "sum.os.health.leftovers.commit",
                "sum.os.health.leftovers.cpu",
                "sum.os.health.leftovers.swap"
            ],
            "too new to judge CPU, below thresholds, system, security and our own processes are not listed"
        );
        assert!(f.iter().all(|x| x.fix.is_none()), "report only");
    }

    #[test]
    fn nothing_found_is_a_pass() {
        let f = run(&[(1, p("bash", "bash", None, 10))], &[(1, Usage { rss: MB, ..Usage::default() })], &[]);
        assert_eq!((keys(&f), f[0].status), (vec!["sum.os.health.leftovers.ok"], Status::Pass));
        assert_eq!(label(&p("python3", "python3 -m http.server 8000", None, 1)), "python3");
    }

    /// A key on the command line never reaches a summary or evidence.
    #[test]
    fn labels_never_show_flag_values_or_bare_words() {
        let l = |cmd: &str| label(&p("x", cmd, None, 1));
        assert_eq!(l("my-mcp --api-key sk-live-123"), "my-mcp");
        assert_eq!(l("my-mcp --token=sk-live-123"), "my-mcp");
        assert_eq!(l("my-mcp -k sk-live-123"), "my-mcp");
        assert_eq!(l("my-mcp API_KEY=sk-live-123 serve"), "my-mcp");
        assert_eq!(l("server ghp_abcdef123"), "server");
        assert_eq!(l("node --key abc/def.js.secret /srv/app/server.js"), "node server.js");
        assert_eq!(l("npx -y @modelcontextprotocol/server-filesystem /home/dev"), "npx server-filesystem");
        assert_eq!(l("npx some-mcp@1.2.0 --token sk-1"), "npx some-mcp@1.2.0");
        assert_eq!(l("npx @scope/server@2.0.1-beta.1"), "npx server@2.0.1-beta.1");
        assert_eq!(l("uvx mcp-server-redis redis://:s3cret@127.0.0.1:6379"), "uvx");
        assert_eq!(l("node https://u:tok@192.168.1.10"), "node");
        assert_eq!(l("node p4ss!@1host"), "node", "a name with other characters is not a package");
        let f = run(
            &[
                (70, p("node", "node /srv/old/vite.js --api-key sk-live-123", Some(4242), 200)),
                (71, p("uvx", "uvx mcp-server-redis redis://:s3cret@127.0.0.1:6379", Some(4242), 200)),
                (72, p("node", "node https://u:tok@192.168.1.10", Some(4242), 200)),
            ],
            &[],
            &[(70, vec![5173]), (72, vec![8080])],
        );
        assert_eq!(f.len(), 3, "two orphaned servers and an orphaned MCP server are reported");
        for x in &f {
            let all = format!("{} {:?} {:?}", x.summary, x.evidence, x.summary_key);
            assert!(!all.contains("sk-live") && !all.contains("s3cret") && !all.contains("tok@"), "{all}");
        }
    }
}
