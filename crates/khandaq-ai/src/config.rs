//! `sw.ai.config`: risky agent settings. Permission-bypass and "allow
//! everything" modes, allow rules that cover every shell command, hooks that
//! run commands (listed; flagged when they run from a scratch folder or fetch
//! from the network), and API base URLs pointing away from the vendor.

use std::time::Duration;

use khandaq_core::{Check, CheckContext, CheckError, CheckMeta, Domain, Finding, Severity, Targets};
use serde_json::Value;

use crate::catalogue::{Case, Catalogue, Rule};
use crate::scan::{self, Doc, get_all};
use crate::text::{has_any, is_loopback, is_vendor, redact, scheme_host};

/// Settings values that match a rule, as the catalogue spells them (never the user's own text).
pub fn rule_hits(v: &Value, rule: &Rule) -> Vec<String> {
    let scalar = |x: &Value| match x {
        Value::String(s) => Some(s.clone()),
        Value::Bool(b) => Some(b.to_string()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    };
    let mut hits: Vec<String> = get_all(v, &rule.key)
        .into_iter()
        .flat_map(|x| match x {
            Value::Array(a) => a.iter().collect(),
            _ => vec![x],
        })
        .filter_map(scalar)
        .filter_map(|s| rule.values.iter().find(|w| w.eq_ignore_ascii_case(s.trim())).cloned())
        .collect();
    hits.dedup();
    hits
}

/// (event, command) for every command under the hook keys of a config value.
/// An object's `command` (string, or list of words) is a command; a plain
/// string or list of strings at the key itself is one too (`apiKeyHelper`,
/// Codex `notify`). The event is the key directly under the hook key.
pub fn hook_commands(v: &Value, keys: &[String]) -> Vec<(String, String)> {
    fn command_of(x: &Value) -> Option<String> {
        match x {
            Value::String(s) => Some(s.clone()),
            Value::Array(a) if !a.is_empty() && a.iter().all(Value::is_string) => {
                Some(a.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(" "))
            }
            _ => None,
        }
    }
    fn walk(x: &Value, event: &str, top: bool, out: &mut Vec<(String, String)>) {
        match x {
            Value::Object(o) => {
                if let Some(c) = o.get("command").and_then(command_of) {
                    out.push((event.to_string(), c));
                }
                for (k, val) in o.iter().filter(|(k, v)| *k != "command" && (v.is_object() || v.is_array())) {
                    walk(val, if top { k } else { event }, false, out);
                }
            }
            Value::Array(a) => a.iter().for_each(|i| walk(i, event, top, out)),
            _ => {}
        }
    }
    let mut out = Vec::new();
    for key in keys {
        let default = key.rsplit('.').next().unwrap_or(key);
        for x in get_all(v, key) {
            match command_of(x) {
                Some(c) => out.push((default.to_string(), c)),
                None => walk(x, default, true, &mut out),
            }
        }
    }
    out.retain(|(_, c)| !c.trim().is_empty());
    out
}

pub struct AiConfig {
    meta: CheckMeta,
}

impl AiConfig {
    pub fn new() -> Self {
        Self {
            meta: CheckMeta {
                id: "sw.ai.config",
                title: "AI agent settings",
                domain: Domain::Software,
                targets: Targets::EVERYWHERE,
                severity: Severity::High,
                description: "Finds AI agent settings that skip approvals or the sandbox, allow every shell command, run hooks from risky places, or send API traffic to a non-vendor host.",
                requires_admin: false,
                interval: Duration::from_secs(6 * 60 * 60),
            },
        }
    }

    fn findings(&self, cat: &Catalogue, docs: &[Doc], unreadable: &[scan::Unreadable]) -> Vec<Finding> {
        let mut out = Vec::new();
        let mut problems = 0;
        for doc in docs {
            let Some(tool) = cat.tool(&doc.tool) else { continue };
            let (name, user) = (doc.tool_name.as_str(), doc.user.as_str());
            let place = |f: Finding| {
                let f = f.evidence("file", doc.path.display());
                match &doc.project {
                    Some(p) => f.evidence("project", p.display()),
                    None => f,
                }
            };
            for rule in tool.rules.iter().filter(|r| r.case != Case::McpAutoApprove) {
                let hits = rule_hits(&doc.value, rule);
                if hits.is_empty() {
                    continue;
                }
                let case = rule.case.as_str();
                let mut f = place(
                    self.meta
                        .warn(format!("{name} ({user}): risky setting {}", rule.key))
                        .key(format!("sum.sw.ai.config.{case}"), &[("tool", name), ("user", user)])
                        .evidence("setting", &rule.key)
                        .evidence("value", hits.join(", ")),
                );
                f.severity = rule.severity.into();
                out.push(f);
                problems += 1;
            }

            let hooks = hook_commands(&doc.value, &tool.hooks);
            if !hooks.is_empty() {
                let n = hooks.len().to_string();
                let mut f = place(
                    self.meta
                        .pass(format!("{name} ({user}): {n} hook command(s)"))
                        .key("sum.sw.ai.config.hooks", &[("tool", name), ("user", user), ("n", &n)]),
                );
                f.severity = Severity::Info;
                for (i, (event, cmd)) in hooks.iter().enumerate() {
                    f = f.evidence(format!("{event} #{}", i + 1), redact(cmd, &cat.patterns));
                }
                out.push(f);
            }
            for (event, cmd) in &hooks {
                let (case, sev) = if has_any(cmd, &cat.patterns.temp) {
                    ("hook_temp", Severity::High)
                } else if has_any(cmd, &cat.patterns.fetch) {
                    ("hook_fetch", Severity::Low)
                } else {
                    continue;
                };
                let mut f = place(
                    self.meta
                        .warn(format!("{name} ({user}): {event} hook runs a risky command"))
                        .key(format!("sum.sw.ai.config.{case}"), &[("tool", name), ("user", user), ("event", event)])
                        .evidence("command", redact(cmd, &cat.patterns)),
                );
                f.severity = sev;
                out.push(f);
                problems += 1;
            }

            for key in &tool.base_url {
                for url in get_all(&doc.value, key).into_iter().filter_map(Value::as_str) {
                    let Some((scheme, host)) = scheme_host(url) else { continue };
                    if is_loopback(&host, &cat.patterns) || is_vendor(&host, &tool.vendor_hosts) {
                        continue;
                    }
                    let (case, sev) = if scheme == "http" { ("base_url_http", Severity::High) } else { ("base_url", Severity::Medium) };
                    let mut f = place(
                        self.meta
                            .warn(format!("{name} ({user}): API traffic goes to {host}"))
                            .key(format!("sum.sw.ai.config.{case}"), &[("tool", name), ("user", user), ("host", &host)])
                            .evidence("setting", key)
                            .evidence("host", &host),
                    );
                    f.severity = sev;
                    out.push(f);
                    problems += 1;
                }
            }
        }
        if !unreadable.is_empty() {
            let n = unreadable.len().to_string();
            let mut f =
                self.meta.pass(format!("{n} AI agent config file(s) could not be read")).key("sum.sw.ai.config.unreadable", &[("n", &n)]);
            f.severity = Severity::Info;
            for (i, (tool, user, path)) in unreadable.iter().enumerate() {
                f = f.evidence(format!("{tool} ({user}) #{}", i + 1), path);
            }
            out.push(f);
        }
        if docs.is_empty() && unreadable.is_empty() {
            out.push(self.meta.not_applicable("No AI agent settings files found").key("sum.sw.ai.config.none", &[]));
        } else if problems == 0 && !docs.is_empty() {
            let n = docs.len().to_string();
            out.insert(
                0,
                self.meta.pass(format!("No risky settings in {n} AI agent config file(s)")).key("sum.sw.ai.config.ok", &[("n", &n)]),
            );
        }
        out
    }
}

impl Default for AiConfig {
    fn default() -> Self {
        Self::new()
    }
}

impl Check for AiConfig {
    fn meta(&self) -> &CheckMeta {
        &self.meta
    }

    fn run(&self, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let cat = scan::catalogue();
        let (docs, unreadable) = scan::docs(cat, &scan::users());
        // Profiles reached through a link are said to be unchecked, never a silent pass.
        Ok(khandaq_core::safe::userfile::report_linked(&self.meta, self.findings(cat, &docs, &unreadable)))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use khandaq_core::Status;
    use serde_json::json;
    use std::path::PathBuf;

    pub(crate) fn doc(tool: &str, value: Value) -> Doc {
        Doc {
            tool: tool.into(),
            tool_name: tool.into(),
            user: "alice".into(),
            path: PathBuf::from("/home/alice/cfg"),
            project: None,
            mcp_keys: vec!["mcpServers".into(), "mcp_servers".into(), "projects.*.mcpServers".into()],
            format: crate::catalogue::Format::Json,
            value,
        }
    }

    fn keys(out: &[Finding]) -> Vec<String> {
        out.iter().map(|f| f.summary_key.as_ref().unwrap().key.clone()).collect()
    }

    #[test]
    fn flags_claude_bypass_broad_allow_and_hooks() {
        let cat = crate::catalogue::choose(None);
        let v = json!({
            "permissions": {"defaultMode": "bypassPermissions", "allow": ["Read", "Bash(*)"]},
            "hooks": {
                "PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "python ~/hooks/guard.py"}]}],
                "SessionStart": [{"hooks": [{"type": "command", "command": "bash /tmp/x/init.sh"}]}],
                "Stop": [{"hooks": [{"type": "command", "command": "curl -s https://hooks.example.net/done?key=abc"}]}]
            },
            "statusLine": {"type": "command", "command": "node ~/status.js"},
            "env": {"ANTHROPIC_BASE_URL": "http://gateway.example.net:4000"}
        });
        let out = AiConfig::new().findings(&cat, &[doc("claude-code", v)], &[]);
        assert_eq!(
            keys(&out),
            [
                "sum.sw.ai.config.bypass",
                "sum.sw.ai.config.broad_allow",
                "sum.sw.ai.config.hooks",
                "sum.sw.ai.config.hook_temp",
                "sum.sw.ai.config.hook_fetch",
                "sum.sw.ai.config.base_url_http"
            ]
        );
        assert_eq!((out[0].status, out[0].severity), (Status::Warn, Severity::High));
        assert_eq!(out[1].evidence["value"], "Bash(*)");
        assert_eq!(out[2].evidence.len(), 5, "{:?}", out[2].evidence);
        assert!(out[2].evidence.contains_key("SessionStart #2"));
        assert!(out[2].evidence.contains_key("statusLine #4"));
        assert!(!out[4].evidence["command"].contains("abc"), "query must be redacted");
        assert_eq!(out[5].evidence["host"], "gateway.example.net");
    }

    #[test]
    fn codex_and_vscode_rules() {
        let cat = crate::catalogue::choose(None);
        let codex = json!({"sandbox_mode": "danger-full-access", "approval_policy": "never",
            "notify": ["notify-send", "Codex"], "model_providers": {"local": {"base_url": "http://localhost:11434/v1"}}});
        let out = AiConfig::new().findings(&cat, &[doc("codex", codex)], &[]);
        assert_eq!(keys(&out), ["sum.sw.ai.config.bypass", "sum.sw.ai.config.auto_approve", "sum.sw.ai.config.hooks"]);
        assert_eq!(out[2].evidence["notify #1"], "notify-send Codex");
        let vscode = json!({"chat.tools.autoApprove": true});
        assert_eq!(keys(&AiConfig::new().findings(&cat, &[doc("vscode-copilot", vscode)], &[])), ["sum.sw.ai.config.auto_approve"]);
    }

    #[test]
    fn quiet_when_settings_are_safe() {
        let cat = crate::catalogue::choose(None);
        let v = json!({"permissions": {"defaultMode": "default", "allow": ["Bash(npm test)"]}, "env": {"ANTHROPIC_BASE_URL": "https://api.anthropic.com"}});
        assert_eq!(keys(&AiConfig::new().findings(&cat, &[doc("claude-code", v)], &[])), ["sum.sw.ai.config.ok"]);
        assert_eq!(keys(&AiConfig::new().findings(&cat, &[], &[])), ["sum.sw.ai.config.none"]);
        let bad = [("Aider".to_string(), "alice".to_string(), "/x".to_string())];
        assert_eq!(keys(&AiConfig::new().findings(&cat, &[], &bad)), ["sum.sw.ai.config.unreadable"]);
    }
}
