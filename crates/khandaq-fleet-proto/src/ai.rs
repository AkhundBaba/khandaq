//! The AI tool inventory a machine reports to the fleet ("which AI tools
//! run where").
//!
//! [`inventory`] reads it from the report's `sw.ai.*` and `net.ai.*`
//! findings: names, versions, ports, setting names and counts only. Paths,
//! user names, config contents, commands and secret names never enter it.
//! [`scrub`] then rebuilds the same findings in the upload from an
//! allow-list: ids, status, severity and the summary key with only
//! name-like arguments. Evidence, English text, fixes and references stay
//! home. The fleet has no setting that would send more.

use std::collections::{BTreeMap, BTreeSet};

use khandaq_core::{Finding, Message, Report, Status};
use serde::{Deserialize, Serialize};

/// At most this many entries per machine; the rest are counted in `dropped`.
pub const MAX_ITEMS: usize = 2_000;
/// Longest name or detail, in bytes; the server trims to the same.
pub const MAX_TEXT: usize = 120;
/// Summary arguments that may leave the machine: tool, server and setting
/// names, counts and sizes. Everything else (`file`, `host`, `bind`,
/// `folder`, `path`, `value`...) is blanked, so a new argument stays home
/// until someone adds it here.
const SENDABLE_ARGS: &[&str] =
    &["tool", "server", "editor", "extension", "tunnel", "agent", "port", "n", "size", "total", "reclaimable", "event", "setting", "var"];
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
    /// A kind from a newer agent; the server skips it.
    #[serde(other)]
    Other,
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
            // The case id is ours, not data from the machine (and it would look like a host name).
            let ours = |t: &str| if t == case || t == f.check_id { Some(t.to_string()) } else { clean(t) };
            if let (Some(name), Some(detail)) = (ours(name), ours(detail))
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
            // The catalogue id, as Tool entries use, so the fleet groups them together.
            "sw.ai.approved.tool" => add(AiKind::Unapproved, f.evidence.get("tool").map_or(arg("tool"), String::as_str), ""),
            "sw.ai.approved.mcp" => add(AiKind::Unapproved, arg("server"), arg("tool")),
            _ if case.starts_with("net.ai.servers.") && f.status != Status::Pass => {
                add(AiKind::Exposed, arg("server"), &format!("{}:{}", &case["net.ai.servers.".len()..], arg("port")))
            }
            _ if case.starts_with("net.ai.openclaw.exposed") => add(AiKind::Exposed, arg("tool"), &case["net.ai.openclaw.".len()..]),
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

/// `text` cut to at most `max` bytes on a character boundary.
pub fn truncate(text: &str, max: usize) -> &str {
    let mut end = text.len().min(max);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// Text fit to leave the machine: no control characters, at most
/// [`MAX_TEXT`] bytes, and `None` when it still looks like a path or a file
/// or host name (better to drop an entry than to send a user name).
fn clean(text: &str) -> Option<String> {
    let t: String = text.chars().filter(|c| !c.is_control()).collect();
    let t = truncate(t.trim(), MAX_TEXT).trim();
    let lower = t.to_ascii_lowercase();
    let pathlike = t.contains('\\')
        || t.starts_with(['/', '~'])
        || ["/home/", "/users/", "/root/", "/var/"].iter().any(|m| lower.contains(m))
        || (t.len() > 2 && t.as_bytes()[1] == b':' && t.as_bytes()[0].is_ascii_alphabetic());
    (!pathlike && !model_file(&lower) && !hostname(&lower)).then(|| t.to_string())
}

/// A model file name (`llama-3-8b.Q4_K_M.gguf`) says what someone works on.
fn model_file(lower: &str) -> bool {
    [".gguf", ".ggml", ".safetensors", ".pt", ".pth", ".ckpt", ".bin", ".onnx", ".pkl", ".pickle", ".h5", ".keras", ".tflite", ".mlmodel"]
        .iter()
        .any(|e| lower.ends_with(e))
}

/// An internal host name (`gpu01.corp.local`, `build.lan`) or an address.
/// Tool names and versions have spaces, `@` or dots only between digits.
fn hostname(lower: &str) -> bool {
    if lower.contains(' ') || lower.contains("://") {
        return lower.contains("://");
    }
    let host = lower.rsplit_once(':').filter(|(_, p)| p.bytes().all(|b| b.is_ascii_digit())).map_or(lower, |(h, _)| h);
    let labels: Vec<&str> = host.split('.').collect();
    labels.len() >= 2
        && labels.iter().all(|l| !l.is_empty() && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
        && ((labels.len() == 4 && labels.iter().all(|l| l.bytes().all(|b| b.is_ascii_digit())))
            || [".local", ".lan", ".internal", ".corp", ".home", ".intranet", ".localdomain", ".arpa"].iter().any(|s| host.ends_with(s))
            || (labels.len() >= 3 && labels.last().is_some_and(|t| t.bytes().all(|b| b.is_ascii_alphabetic()))))
}

/// Rebuilds an AI finding for the upload from the fields that may leave
/// the machine. The English summary becomes the check id (the key carries
/// the meaning); evidence, remediation, remedy, fix and references go.
///
/// A behaviour detection under an AI agent (`av.behaviour` with the agent in
/// its evidence) keeps only the rule id and the agent name: its command
/// lines, process tree, paths and rule fields stay home.
pub fn scrub(f: &mut Finding) {
    if f.check_id == "av.behaviour" && f.evidence.contains_key("ev.agent") {
        let keep = |k: &str| f.evidence.get(k).and_then(|v| clean(v)).unwrap_or_default();
        let evidence = [("rule".to_string(), keep("rule")), ("agent".to_string(), keep("ev.agent"))].into();
        *f = Finding {
            check_id: std::mem::take(&mut f.check_id),
            domain: f.domain,
            severity: f.severity,
            status: f.status,
            summary: String::new(),
            summary_key: None,
            evidence,
            remediation: None,
            remedy: None,
            fix: None,
            references: Vec::new(),
            observed_at: f.observed_at,
            watched: Vec::new(),
        };
        f.summary = f.check_id.clone();
        return;
    }
    if !is_ai(&f.check_id) {
        return;
    }
    let summary_key = f.summary_key.take().map(|m| Message {
        args: m
            .args
            .into_iter()
            .map(|(k, v)| {
                let v = match k.as_str() {
                    "user" => USER_PLACEHOLDER.to_string(),
                    k if SENDABLE_ARGS.contains(&k) => clean(&v).unwrap_or_default(),
                    _ => String::new(),
                };
                (k, v)
            })
            .collect(),
        key: m.key,
    });
    *f = Finding {
        check_id: std::mem::take(&mut f.check_id),
        domain: f.domain,
        severity: f.severity,
        status: f.status,
        summary: String::new(),
        summary_key,
        evidence: Default::default(),
        remediation: None,
        remedy: None,
        fix: None,
        references: Vec::new(),
        observed_at: f.observed_at,
        watched: Vec::new(),
    };
    f.summary = f.check_id.clone();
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
                    ("vscode-copilot", "GitHub Copilot (VS Code) 1.2 (/home/alice/.vscode/extensions)"),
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
            finding("sw.ai.rules", Status::Warn, "sum.sw.ai.rules.hidden", &[("file", "CLAUDE.md"), ("user", "alice"), ("n", "1")], &[]),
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
        assert_eq!(find(AiKind::Tool, "vscode-copilot").detail, "GitHub Copilot (VS Code) 1.2");
        assert_eq!(find(AiKind::McpServer, "github").detail, "Claude Code");
        assert_eq!(find(AiKind::McpServer, "files").users, 1);
        assert_eq!(find(AiKind::Setting, "Codex").detail, "sw.ai.config.bypass");
        assert_eq!(find(AiKind::Setting, "github").detail, "sw.ai.mcp.inline_secret");
        assert_eq!(find(AiKind::Exposed, "Ollama").detail, "open_noauth:11434");
        assert_eq!(find(AiKind::Unapproved, "aider").users, 1);
        assert_eq!(find(AiKind::Extension, "github.copilot").detail, "VS Code");
        assert_eq!(find(AiKind::Setting, "sw.ai.rules").detail, "sw.ai.rules.hidden");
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
    fn scrub_sends_only_allowed_fields() {
        let mut f = finding(
            "os.storage.ai",
            Status::Warn,
            "sum.os.storage.ai.worktrees",
            &[("size", "3 GB"), ("list", "/home/alice/src/secret-project/.claude/worktrees/x")],
            &[("worktrees", "/home/alice/src/secret-project")],
        );
        f.summary = "3 GB in finished worktrees: /home/alice/src/secret-project".into();
        f.remediation = Some(r"Run git worktree remove C:\Users\Alice Smith\src\payroll (alice)".into());
        f.references = vec!["file:///home/alice/notes.md".into()];
        let mut models = finding(
            "sw.ai.models",
            Status::Warn,
            "sum.sw.ai.models.dangerous",
            &[("file", "llama-payroll.Q4.gguf"), ("user", "Alice Smith")],
            &[],
        );
        let mut env = finding(
            "net.ai.env",
            Status::Warn,
            "sum.net.ai.env.host",
            &[
                ("var", "OLLAMA_HOST"),
                ("host", "gpu01.corp.local"),
                ("user", "alice"),
                ("tool", "gpu01.corp.local:11434"),
                ("server", "weights.safetensors"),
            ],
            &[],
        );
        for f in [&mut f, &mut models, &mut env] {
            scrub(f);
        }
        let wire = serde_json::to_string(&[&f, &models, &env]).unwrap();
        for leak in [
            "alice",
            "Alice",
            "home",
            "Users",
            "secret-project",
            "payroll",
            "worktree remove",
            "notes.md",
            "gguf",
            "safetensors",
            "gpu01",
            "corp",
        ] {
            assert!(!wire.contains(leak), "{leak} leaked: {wire}");
        }
        assert_eq!((f.summary.as_str(), f.remediation.is_none(), f.references.is_empty()), ("os.storage.ai", true, true));
        let args = &f.summary_key.as_ref().unwrap().args;
        assert_eq!((args["size"].as_str(), args["list"].as_str()), ("3 GB", ""));
        let args = &env.summary_key.as_ref().unwrap().args;
        assert_eq!((args["var"].as_str(), args["user"].as_str(), args["host"].as_str()), ("OLLAMA_HOST", "<user>", ""));
    }

    #[test]
    fn behaviour_detections_under_an_agent_keep_only_rule_and_agent() {
        let mut f = Finding::new(
            "av.behaviour",
            Domain::Software,
            Severity::High,
            Status::Fail,
            "cat (process 42) read /home/alice/.ssh/id_ed25519",
        )
        .key("sum.av.behaviour.detected", &[("process", "cat"), ("pid", "42"), ("title", "AI agent reads keys"), ("state", "alerted")])
        .evidence("rule", "7d1c6f8e-3a52-4f0b-9b8e-2a6a0d6f1201")
        .evidence("path", "/home/alice/bin/cat")
        .evidence("tree", "claude (100) > bash -c 'cat ~/.ssh/id_ed25519' (42)")
        .evidence("ev.CommandLine", "cat /home/alice/.ssh/id_ed25519")
        .evidence("ev.agent", "claude")
        .evidence("ev.agent_pid", "100")
        .remediation("Check what /home/alice asked the agent to do");
        let mut other = Finding::new("av.behaviour", Domain::Software, Severity::High, Status::Fail, "x").evidence("path", "/opt/x");
        scrub(&mut f);
        scrub(&mut other);
        assert_eq!(other.evidence.len(), 1, "detections without an agent are not this module's");
        let wire = serde_json::to_string(&f).unwrap();
        for leak in ["alice", "home", "ssh", "cat", "bash", "agent_pid", "process"] {
            assert!(!wire.contains(leak), "{leak} leaked: {wire}");
        }
        assert_eq!((f.severity, f.status, f.summary.as_str()), (Severity::High, Status::Fail, "av.behaviour"));
        assert_eq!(f.evidence.len(), 2);
        assert_eq!((f.evidence["rule"].as_str(), f.evidence["agent"].as_str()), ("7d1c6f8e-3a52-4f0b-9b8e-2a6a0d6f1201", "claude"));
    }

    #[test]
    fn text_is_capped_in_bytes_on_a_character_boundary() {
        let long = "漢".repeat(120);
        let c = clean(&long).unwrap();
        assert!(c.len() <= MAX_TEXT && c.len() > MAX_TEXT - 3, "{}", c.len());
        assert_eq!(truncate("ab漢", 3), "ab");
    }

    #[test]
    fn hosts_and_model_files_are_not_names() {
        for bad in
            ["gpu01.corp.local", "10.0.0.5", "10.0.0.5:11434", "build.example.com", "http://ai.internal", "model.gguf", "w.safetensors"]
        {
            assert_eq!(clean(bad), None, "{bad}");
        }
        for good in [
            "github.copilot",
            "Claude Code 2.1.161",
            "1.2.3",
            "1.2.3-beta",
            "@modelcontextprotocol/server-github",
            "OLLAMA_HOST",
            "open_noauth:11434",
        ] {
            assert_eq!(clean(good).as_deref(), Some(good), "{good}");
        }
    }

    #[test]
    fn unknown_kinds_from_newer_agents_still_parse() {
        let inv: AiInventory = serde_json::from_str(r#"{"items":[{"kind":"robot","name":"x","users":1}]}"#).unwrap();
        assert_eq!(inv.items[0].kind, AiKind::Other);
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
