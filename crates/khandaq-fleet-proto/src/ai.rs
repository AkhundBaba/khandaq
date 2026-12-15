//! The AI tool inventory a machine reports to the fleet ("which AI tools
//! run where").
//!
//! [`inventory`] reads it from the report's `sw.ai.*` and `net.ai.*`
//! findings: names, versions, ports, setting names and counts only. Paths,
//! user names, config contents, commands and secret names never enter it.
//! [`scrub`] then strips the same findings in the upload itself: their
//! evidence is dropped and the user name in the summary becomes `<user>`.
//! The fleet has no setting that would send more.

use std::collections::{BTreeMap, BTreeSet};

use khandaq_core::{Finding, Report, Status};
use serde::{Deserialize, Serialize};

/// At most this many entries per machine; the rest are counted in `dropped`.
pub const MAX_ITEMS: usize = 2_000;
const MAX_TEXT: usize = 120;
const USER_PLACEHOLDER: &str = "<user>";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AiKind {
    /// An installed agent or model runner; `detail` is the name and version as found.
    Tool,
    /// A configured MCP server; `detail` is the agent that starts it.
    McpServer,
    /// An AI editor extension; `detail` is the editor.
    Extension,
    /// A local AI server reachable from the network; `detail` is the case and port.
    Exposed,
    /// A risky setting (bypass, auto-approve, base URL, tunnel...); `name`
    /// is the tool, `detail` the case (`sw.ai.config.bypass`).
    Setting,
    /// Outside the organisation's approved list (`sw.ai.approved`).
    Unapproved,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiItem {
    pub kind: AiKind,
    pub name: String,
    #[serde(default)]
    pub detail: String,
    /// How many user profiles on the machine have it (never who).
    pub users: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiInventory {
    #[serde(default)]
    pub items: Vec<AiItem>,
    /// Entries left out over [`MAX_ITEMS`].
    #[serde(default)]
    pub dropped: u32,
}

impl AiInventory {
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }
}

/// Whether a finding belongs to the AI checks or monitor.
pub fn is_ai(check_id: &str) -> bool {
    check_id.starts_with("sw.ai.") || check_id.starts_with("net.ai.") || check_id == "os.storage.ai"
}

/// The AI inventory in `report`.
pub fn inventory(report: &Report) -> AiInventory {
    let mut seen: BTreeMap<(AiKind, String, String), BTreeSet<String>> = BTreeMap::new();
    for f in report.findings().filter(|f| is_ai(&f.check_id)) {
        let Some(msg) = &f.summary_key else { continue };
        let case = msg.key.strip_prefix("sum.").unwrap_or(&msg.key);
        let arg = |k: &str| msg.args.get(k).map(String::as_str).unwrap_or("");
        let user = arg("user").to_string();
        let mut add = |kind: AiKind, name: &str, detail: &str| {
            if let (Some(name), Some(detail)) = (clean(name), clean(detail))
                && !name.is_empty()
            {
                seen.entry((kind, name, detail)).or_default().insert(user.clone());
            }
        };
        match case {
            "sw.ai.tools.user" => {
                for (tool, label) in &f.evidence {
                    add(AiKind::Tool, tool, without_path(label));
                }
            }
            "sw.ai.mcp.listed" => {
                for k in f.evidence.keys() {
                    // "<scope>: <server>"; the scope may be a project folder name, so it stays home.
                    add(AiKind::McpServer, k.split_once(": ").map_or(k.as_str(), |(_, s)| s), arg("tool"));
                }
            }
            "sw.ai.extensions.listed" => {
                for k in f.evidence.keys() {
                    if let Some(id) = k.strip_prefix("extension: ") {
                        add(AiKind::Extension, id, arg("editor"));
                    }
                }
            }
            "sw.ai.approved.tool" => add(AiKind::Unapproved, arg("tool"), ""),
            "sw.ai.approved.mcp" => add(AiKind::Unapproved, arg("server"), arg("tool")),
            _ if case.starts_with("net.ai.servers.") && f.status != Status::Pass => {
                add(AiKind::Exposed, arg("server"), &format!("{}:{}", &case["net.ai.servers.".len()..], arg("port")))
            }
            _ if case.starts_with("net.ai.openclaw.exposed") => {
                add(AiKind::Exposed, arg("tool"), &format!("{}:{}", &case["net.ai.openclaw.".len()..], arg("bind")))
            }
            _ if problem(f) => {
                let name = ["server", "extension", "tunnel", "tool", "agent"].iter().map(|k| arg(k)).find(|v| !v.is_empty()).unwrap_or("");
                add(AiKind::Setting, if name.is_empty() { f.check_id.as_str() } else { name }, case);
            }
            _ => {}
        }
    }
    let mut items: Vec<AiItem> = seen
        .into_iter()
        .map(|((kind, name, detail), users)| AiItem { kind, name, detail, users: u32::try_from(users.len()).unwrap_or(u32::MAX) })
        .collect();
    let dropped = items.len().saturating_sub(MAX_ITEMS);
    items.truncate(MAX_ITEMS);
    AiInventory { items, dropped: u32::try_from(dropped).unwrap_or(u32::MAX) }
}

fn problem(f: &Finding) -> bool {
    matches!(f.status, Status::Warn | Status::Fail)
}

/// `"Claude Code 2.1.161 (C:\Users\x\...)"` → `"Claude Code 2.1.161"`.
/// Names may carry their own brackets (`"GitHub Copilot (VS Code)"`), so the
/// cut is at the first `" ("` that opens a path.
fn without_path(label: &str) -> &str {
    let mut from = 0;
    while let Some(i) = label[from..].find(" (").map(|i| from + i) {
        let rest = &label[i + 2..];
        let b = rest.as_bytes();
        if rest.starts_with(['/', '\\', '~']) || (b.len() > 2 && b[0].is_ascii_alphabetic() && b[1] == b':') {
            return &label[..i];
        }
        from = i + 2;
    }
    label
}

/// Text fit to leave the machine: no control characters, bounded, and
/// `None` when it still looks like a path (better to drop an entry than to
/// send a user name).
fn clean(text: &str) -> Option<String> {
    let t: String = text.chars().filter(|c| !c.is_control()).take(MAX_TEXT).collect();
    let t = t.trim();
    let lower = t.to_ascii_lowercase();
    let pathlike = t.contains('\\')
        || t.starts_with(['/', '~'])
        || ["/home/", "/users/", "/root/", "/var/"].iter().any(|m| lower.contains(m))
        || (t.len() > 2 && t.as_bytes()[1] == b':' && t.as_bytes()[0].is_ascii_alphabetic());
    (!pathlike).then(|| t.to_string())
}

/// Strips an AI finding for the upload: no evidence (paths, redacted
/// commands, file names), and the user name replaced in every text.
pub fn scrub(f: &mut Finding) {
    if !is_ai(&f.check_id) {
        return;
    }
    f.evidence.clear();
    let users: Vec<String> = f
        .summary_key
        .iter()
        .flat_map(|m| m.args.iter())
        .filter(|(k, v)| k.as_str() == "user" && !v.is_empty())
        .map(|(_, v)| v.clone())
        .collect();
    if let Some(m) = &mut f.summary_key {
        for (k, v) in m.args.iter_mut() {
            if k == "user" {
                *v = USER_PLACEHOLDER.into();
            } else if let Some(c) = clean(v) {
                *v = c;
            } else {
                *v = String::new();
            }
        }
    }
    for u in &users {
        f.summary = f.summary.replace(u.as_str(), USER_PLACEHOLDER);
        if let Some(r) = &mut f.remediation {
            *r = r.replace(u.as_str(), USER_PLACEHOLDER);
        }
    }
    if clean(&f.summary).is_none() {
        // A path is still in the English text: the key and its arguments carry the meaning.
        f.summary = f.check_id.clone();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use khandaq_core::{CheckRun, Domain, PlatformInfo, Severity};

    fn finding(check: &str, status: Status, key: &str, args: &[(&str, &str)], evidence: &[(&str, &str)]) -> Finding {
        let mut f = Finding::new(check, Domain::Software, Severity::Info, status, "x");
        f = f.key(key, args);
        for (k, v) in evidence {
            f = f.evidence(*k, *v);
        }
        f
    }

    fn report(findings: Vec<Finding>) -> Report {
        Report {
            started_at: khandaq_time::UtcTimestamp::now(),
            duration_ms: 1,
            elevated: true,
            platform: PlatformInfo::detect(),
            score: khandaq_core::score::compute(&findings),
            runs: vec![CheckRun { check_id: "sw.ai".into(), title: "AI".into(), duration_ms: 1, findings }],
        }
    }

    fn sample() -> Report {
        report(vec![
            finding(
                "sw.ai.tools",
                Status::Pass,
                "sum.sw.ai.tools.user",
                &[("user", "alice"), ("n", "2")],
                &[
                    ("claude-code", r"Claude Code 2.1.161 (C:\Users\alice\.claude)"),
                    ("copilot-vscode", "GitHub Copilot (VS Code) 1.2 (/home/alice/.vscode/extensions)"),
                ],
            ),
            finding(
                "sw.ai.tools",
                Status::Pass,
                "sum.sw.ai.tools.user",
                &[("user", "bob"), ("n", "1")],
                &[("claude-code", "Claude Code 2.1.161 (/Users/bob/.claude)")],
            ),
            finding(
                "sw.ai.mcp",
                Status::Pass,
                "sum.sw.ai.mcp.listed",
                &[("tool", "Claude Code"), ("user", "alice"), ("n", "2")],
                &[
                    ("user: github", "npx -y @modelcontextprotocol/server-github TOKEN=***"),
                    ("secret-project: files", r"C:\Users\alice\bin\srv.exe"),
                ],
            ),
            finding(
                "sw.ai.config",
                Status::Warn,
                "sum.sw.ai.config.bypass",
                &[("tool", "Codex"), ("user", "alice")],
                &[("file", "/home/alice/.codex/config.toml"), ("value", "danger-full-access")],
            ),
            finding(
                "sw.ai.mcp",
                Status::Warn,
                "sum.sw.ai.mcp.inline_secret",
                &[("server", "github"), ("tool", "Claude Code"), ("user", "alice")],
                &[("detail", "GITHUB_TOKEN"), ("file", r"C:\Users\alice\.claude.json")],
            ),
            finding(
                "net.ai.servers",
                Status::Warn,
                "sum.net.ai.servers.open_noauth",
                &[("server", "Ollama"), ("port", "11434")],
                &[("addresses", "0.0.0.0")],
            ),
            finding("sw.ai.approved", Status::Warn, "sum.sw.ai.approved.tool", &[("tool", "Aider"), ("user", "bob")], &[("tool", "aider")]),
            finding(
                "sw.ai.extensions",
                Status::Pass,
                "sum.sw.ai.extensions.listed",
                &[("editor", "VS Code"), ("user", "alice"), ("n", "1")],
                &[("folder", "/home/alice/.vscode"), ("extension: github.copilot", "GitHub Copilot 1.0")],
            ),
        ])
    }

    #[test]
    fn inventory_has_names_versions_and_counts_only() {
        let inv = inventory(&sample());
        let find = |k: AiKind, n: &str| inv.items.iter().find(|i| i.kind == k && i.name == n).unwrap_or_else(|| panic!("{k:?} {n}"));
        let claude = find(AiKind::Tool, "claude-code");
        assert_eq!((claude.detail.as_str(), claude.users), ("Claude Code 2.1.161", 2));
        assert_eq!(find(AiKind::Tool, "copilot-vscode").detail, "GitHub Copilot (VS Code) 1.2");
        assert_eq!(find(AiKind::McpServer, "github").detail, "Claude Code");
        assert_eq!(find(AiKind::McpServer, "files").users, 1);
        assert_eq!(find(AiKind::Setting, "Codex").detail, "sw.ai.config.bypass");
        assert_eq!(find(AiKind::Setting, "github").detail, "sw.ai.mcp.inline_secret");
        assert_eq!(find(AiKind::Exposed, "Ollama").detail, "open_noauth:11434");
        assert_eq!(find(AiKind::Unapproved, "Aider").users, 1);
        assert_eq!(find(AiKind::Extension, "github.copilot").detail, "VS Code");
        let wire = serde_json::to_string(&inv).unwrap();
        for leak in [
            "alice",
            "bob",
            "Users",
            "home",
            "secret-project",
            "TOKEN",
            "GITHUB_TOKEN",
            "danger-full-access",
            "npx",
            "srv.exe",
            ".claude",
            "0.0.0.0",
        ] {
            assert!(!wire.contains(leak), "{leak} leaked: {wire}");
        }
    }

    #[test]
    fn scrub_leaves_no_paths_users_or_secrets() {
        let mut r = sample();
        let mut other = finding("os.storage.free_space", Status::Pass, "sum.os.storage.free_space", &[], &[("C:", "10 GB")]);
        for f in r.runs.iter_mut().flat_map(|r| r.findings.iter_mut()) {
            f.summary = format!("{} for alice in C:\\Users\\alice", f.check_id);
            scrub(f);
        }
        scrub(&mut other);
        assert_eq!(other.evidence.len(), 1, "other checks are untouched");
        let wire = serde_json::to_string(&r).unwrap();
        for leak in ["alice", "bob", "Users", "home", "TOKEN", "danger-full-access", "npx", ".claude"] {
            assert!(!wire.contains(leak), "{leak} leaked");
        }
        let f = r.findings().next().unwrap();
        assert!(f.evidence.is_empty());
        assert_eq!(f.summary_key.as_ref().unwrap().args["user"], "<user>");
    }

    #[test]
    fn labels_lose_only_the_path() {
        assert_eq!(without_path(r"Aider (C:\Program Files (x86)\aider)"), "Aider");
        assert_eq!(without_path("Ollama 0.5 (~/.ollama)"), "Ollama 0.5");
        assert_eq!(without_path("Amazon Q (Kiro)"), "Amazon Q (Kiro)");
        assert_eq!(clean(r"\\server\share"), None);
        assert_eq!(clean("D:x"), None);
        assert_eq!(clean("open:11434").as_deref(), Some("open:11434"));
    }
}
