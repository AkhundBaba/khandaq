//! `sw.ai.changes`: tells the user when a new AI tool is installed, an MCP
//! server is added, an agent's approval or sandbox safety setting is turned
//! off (bypass / "yolo" modes, auto-approve, broad allow lists), or a tunnel
//! starts.
//!
//! Reuses the checks' own readers (`scan::tools`, `scan::docs`,
//! `mcp::servers`, the catalogue's setting rules, the tunnel matcher), so
//! each change is reported once. What is there when the monitor starts is the
//! baseline; the checks report it. A file item is reported the first time it
//! is seen since then (a config file unreadable for one poll does not make
//! everything in it new again); a tunnel is one process, by pid and start
//! time, with the agent it had when first seen.
//! Files are read every 5 minutes, processes every 30 seconds.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::time::{Duration, Instant};

use khandaq_core::{CheckContext, CheckError, Domain, EventSink, Finding, Monitor, MonitorMeta, Severity, Status, StopToken, Targets};

use crate::catalogue::{Case, Catalogue, Network};
use crate::net::{Proc, agent_ancestor, tunnel_name};
use crate::scan::{self, Doc, Found};

const FILES_EVERY: Duration = Duration::from_secs(5 * 60);
const PROCS_EVERY: Duration = Duration::from_secs(30);

/// One thing whose appearance is reported.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Item {
    Tool { name: String, user: String },
    Mcp { tool: String, user: String, server: String, file: String },
    Unsafe { tool: String, user: String, setting: String, file: String },
    Tunnel { pid: u32, start: u64, tunnel: String, agent: Option<String> },
}

/// Installed tools, enabled MCP servers and unsafe settings, from the checks' readers.
pub fn file_items(cat: &Catalogue, found: &[Found], docs: &[Doc]) -> BTreeSet<Item> {
    let mut out: BTreeSet<Item> = found.iter().map(|f| Item::Tool { name: f.name.clone(), user: f.user.clone() }).collect();
    for doc in docs {
        let file = doc.path.display().to_string();
        for (_, s) in crate::mcp::servers(doc, &cat.patterns).into_iter().filter(|(_, s)| !s.disabled) {
            out.insert(Item::Mcp { tool: doc.tool_name.clone(), user: doc.user.clone(), server: s.name, file: file.clone() });
        }
        let Some(tool) = cat.tool(&doc.tool) else { continue };
        let unsafe_rules = tool.rules.iter().filter(|r| matches!(r.case, Case::Bypass | Case::AutoApprove | Case::BroadAllow));
        for rule in unsafe_rules.filter(|r| !crate::config::rule_hits(&doc.value, r).is_empty()) {
            out.insert(Item::Unsafe { tool: doc.tool_name.clone(), user: doc.user.clone(), setting: rule.key.clone(), file: file.clone() });
        }
    }
    out
}

/// Running tunnels, each with its start time (a reused pid is a new tunnel) and agent parent.
pub fn tunnel_items(procs: &HashMap<u32, Proc>, net: &Network, tunnel: &dyn Fn(&Proc) -> Option<String>) -> BTreeSet<Item> {
    procs
        .iter()
        .filter_map(|(pid, p)| {
            let t = tunnel(p)?;
            Some(Item::Tunnel { pid: *pid, start: p.start, tunnel: t, agent: agent_ancestor(procs, *pid, net).map(|a| a.name.clone()) })
        })
        .collect()
}

/// What has been seen; `None` until the baseline is taken.
#[derive(Debug, Default)]
pub struct Watch {
    /// Every file item seen since the monitor started.
    files: Option<BTreeSet<Item>>,
    /// Running tunnels by (pid, start), as first seen.
    tunnels: Option<BTreeMap<(u32, u64), Item>>,
}

impl Watch {
    pub fn files(&mut self, now: BTreeSet<Item>) -> Vec<Item> {
        match &mut self.files {
            None => {
                self.files = Some(now);
                Vec::new()
            }
            Some(seen) => now.into_iter().filter(|i| seen.insert(i.clone())).collect(),
        }
    }

    pub fn tunnels(&mut self, now: BTreeSet<Item>) -> Vec<Item> {
        let baseline = self.tunnels.is_none();
        let mut prev = self.tunnels.take().unwrap_or_default();
        let (mut next, mut new) = (BTreeMap::new(), Vec::new());
        for item in now {
            let Item::Tunnel { pid, start, .. } = item else { continue };
            let kept = prev.remove(&(pid, start)).unwrap_or_else(|| {
                if !baseline {
                    new.push(item.clone());
                }
                item
            });
            next.insert((pid, start), kept);
        }
        self.tunnels = Some(next);
        new
    }
}

pub fn to_finding(meta: &MonitorMeta, item: &Item) -> Finding {
    let f = match item {
        Item::Tool { name, user } => meta
            .event(Severity::Low, Status::Warn, format!("{name} was installed for {user}"))
            .key("sum.sw.ai.changes.tool", &[("tool", name), ("user", user)]),
        Item::Mcp { tool, user, server, file } => meta
            .event(Severity::Medium, Status::Warn, format!("{tool} ({user}): MCP server {server} was added"))
            .key("sum.sw.ai.changes.mcp", &[("tool", tool), ("user", user), ("server", server)])
            .evidence("server", server)
            .evidence("file", file),
        Item::Unsafe { tool, user, setting, file } => meta
            .event(Severity::High, Status::Fail, format!("{tool} ({user}): the safety setting {setting} was turned off"))
            .key("sum.sw.ai.changes.unsafe", &[("tool", tool), ("user", user), ("setting", setting)])
            .evidence("setting", setting)
            .evidence("file", file),
        Item::Tunnel { tunnel, agent: Some(agent), .. } => meta
            .event(Severity::High, Status::Fail, format!("The AI agent {agent} started the tunnel {tunnel}"))
            .key("sum.sw.ai.changes.tunnel_agent", &[("tunnel", tunnel), ("agent", agent)])
            .evidence("agent", agent),
        Item::Tunnel { tunnel, agent: None, .. } => meta
            .event(Severity::Medium, Status::Warn, format!("The tunnel {tunnel} started"))
            .key("sum.sw.ai.changes.tunnel", &[("tunnel", tunnel)]),
    };
    match item {
        Item::Tool { name, .. } => f.evidence("tool", name),
        Item::Tunnel { pid, tunnel, .. } => f.evidence("tunnel", tunnel).evidence("pid", pid),
        _ => f,
    }
}

pub struct AiChanges {
    meta: MonitorMeta,
}

impl AiChanges {
    pub fn new() -> Self {
        Self {
            meta: MonitorMeta {
                id: "sw.ai.changes",
                title: "AI agent changes",
                domain: Domain::Software,
                targets: Targets::EVERYWHERE,
                description: "Notices when an AI tool is installed, an MCP server is added, an agent's safety setting is turned off, \
                              or a tunnel starts.",
                requires_admin: false,
            },
        }
    }
}

impl Default for AiChanges {
    fn default() -> Self {
        Self::new()
    }
}

impl Monitor for AiChanges {
    fn meta(&self) -> &MonitorMeta {
        &self.meta
    }

    fn run(&self, _ctx: &CheckContext, sink: &dyn EventSink, stop: &StopToken) -> Result<(), CheckError> {
        let cat = scan::catalogue();
        let net = &cat.network;
        let mut watch = Watch::default();
        let mut files_at: Option<Instant> = None;
        loop {
            if files_at.is_none_or(|t| t.elapsed() >= FILES_EVERY) {
                let users = scan::users();
                let (docs, _) = scan::docs(cat, &users);
                for item in watch.files(file_items(cat, &scan::tools(cat, &users), &docs)) {
                    sink.emit(to_finding(&self.meta, &item));
                }
                files_at = Some(Instant::now());
            }
            for item in watch.tunnels(tunnel_items(&crate::net::processes(), net, &|p| tunnel_name(p, net))) {
                sink.emit(to_finding(&self.meta, &item));
            }
            if stop.wait(PROCS_EVERY) {
                return Ok(());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use serde_json::json;

    use super::*;
    use crate::catalogue::choose;

    fn found(name: &str) -> Found {
        Found { tool: name.into(), name: name.into(), user: "alex".into(), version: None, path: PathBuf::from("/x") }
    }

    fn doc(value: serde_json::Value) -> Doc {
        crate::config::tests::doc("claude-code", value)
    }

    fn proc(name: &str, cmd: &str, parent: Option<u32>, start: u64) -> Proc {
        Proc { name: name.into(), exe: None, cmd: cmd.into(), parent, start }
    }

    #[test]
    fn first_poll_is_the_baseline_and_each_change_is_reported_once() {
        let cat = choose(None);
        let mut w = Watch::default();
        let quiet = doc(json!({}));
        assert!(w.files(file_items(&cat, &[found("Aider")], std::slice::from_ref(&quiet))).is_empty(), "baseline");
        assert!(w.files(file_items(&cat, &[found("Aider")], std::slice::from_ref(&quiet))).is_empty(), "nothing new");

        let changed = doc(json!({
            "permissions": {"defaultMode": "bypassPermissions"},
            "mcpServers": {"fs": {"command": "npx", "args": ["-y", "some-server@1.0.0"]}}
        }));
        let new = w.files(file_items(&cat, &[found("Aider"), found("Goose")], std::slice::from_ref(&changed)));
        let kinds: Vec<&str> = new
            .iter()
            .map(|i| match i {
                Item::Tool { .. } => "tool",
                Item::Mcp { .. } => "mcp",
                Item::Unsafe { .. } => "unsafe",
                Item::Tunnel { .. } => "tunnel",
            })
            .collect();
        assert_eq!(kinds, vec!["tool", "mcp", "unsafe"], "{new:?}");
        assert!(w.files(file_items(&cat, &[found("Aider"), found("Goose")], std::slice::from_ref(&changed))).is_empty(), "no repeats");
        let f = to_finding(&AiChanges::new().meta, &new[2]);
        assert_eq!((f.severity, f.status), (Severity::High, Status::Fail));
        // The config file could not be read for one poll: what it holds is not new when it comes back.
        assert!(w.files(file_items(&cat, &[found("Aider"), found("Goose")], &[])).is_empty());
        assert!(w.files(file_items(&cat, &[found("Aider"), found("Goose")], std::slice::from_ref(&changed))).is_empty(), "no flap");
    }

    #[test]
    fn a_tunnel_start_names_its_agent_and_a_reused_pid_is_a_new_start() {
        let cat = choose(None);
        let net = &cat.network;
        let tunnel = |p: &Proc| p.cmd.starts_with("ngrok").then(|| "ngrok".to_string());
        let mut w = Watch::default();
        let mut procs: HashMap<u32, Proc> = [(1, proc("claude", "claude", None, 100))].into();
        assert!(w.tunnels(tunnel_items(&procs, net, &tunnel)).is_empty(), "baseline");
        procs.insert(2, proc("ngrok", "ngrok http 3000", Some(1), 200));
        let new = w.tunnels(tunnel_items(&procs, net, &tunnel));
        assert_eq!(new, vec![Item::Tunnel { pid: 2, start: 200, tunnel: "ngrok".into(), agent: Some("claude".into()) }]);
        assert!(w.tunnels(tunnel_items(&procs, net, &tunnel)).is_empty(), "still running: no repeat");
        // The agent exits; the tunnel it started is the same tunnel, not a new one without an agent.
        procs.remove(&1);
        assert!(w.tunnels(tunnel_items(&procs, net, &tunnel)).is_empty(), "the agent leaving is no new tunnel");
        // The tunnel exits and pid 2 is reused by a new one whose recorded parent pid now belongs to a later process.
        procs.insert(1, proc("explorer", "explorer", None, 300));
        procs.insert(2, proc("ngrok", "ngrok tcp 22", Some(1), 250));
        let new = w.tunnels(tunnel_items(&procs, net, &tunnel));
        assert_eq!(new, vec![Item::Tunnel { pid: 2, start: 250, tunnel: "ngrok".into(), agent: None }]);
        let f = to_finding(&AiChanges::new().meta, &new[0]);
        assert_eq!((f.severity, f.status), (Severity::Medium, Status::Warn));
    }
}
