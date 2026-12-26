//! `sw.ai.mcp`: MCP servers configured for AI agents, from every user-level
//! config file in the catalogue and the project files of projects the agent
//! itself lists (Claude Code's `~/.claude.json`, Codex's trusted projects).
//! Other project folders are not searched.
//!
//! Flags unpinned packages started through a package runner, servers started
//! from a scratch folder, remote servers over plain http, servers whose tools
//! run without asking, every project server approved up front, secrets written
//! inline (reported by variable name only), and known-bad servers.

use std::path::Path;
use std::time::Duration;

use khandaq_core::{Check, CheckContext, CheckError, CheckMeta, Domain, Finding, Severity, Status, Targets};
use serde_json::Value;

use crate::catalogue::{Case, Catalogue, Patterns};
use crate::config::{hook_commands, rule_hits};
use crate::scan::{self, Doc, get_all};
use crate::text::{has_any, is_loopback, redact, scheme_host, secret_name, secret_value};

/// One configured server. Holds names only for env and headers, never values.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Server {
    pub name: String,
    pub command: String,
    pub args: Vec<String>,
    pub url: Option<String>,
    /// Env, header and argument names that hold a literal secret.
    pub inline_secrets: Vec<String>,
    pub auto_approve: bool,
    pub disabled: bool,
}

fn strings(v: Option<&Value>) -> Vec<String> {
    v.and_then(Value::as_array).into_iter().flatten().filter_map(|x| x.as_str().map(str::to_string)).collect()
}

/// Reads one server entry. `command` may be a list (OpenCode); the key names
/// come from the catalogue's `[patterns.mcp]`.
pub fn server(name: &str, v: &Value, p: &Patterns) -> Server {
    let k = &p.mcp;
    let first = |keys: &[String]| keys.iter().find_map(|key| v.get(key.as_str()));
    let mut s = Server { name: name.to_string(), ..Default::default() };
    match first(&k.command) {
        Some(Value::String(c)) => s.command = c.clone(),
        Some(list @ Value::Array(_)) => {
            let mut words = strings(Some(list));
            if !words.is_empty() {
                s.command = words.remove(0);
                s.args = words;
            }
        }
        _ => {}
    }
    s.args.extend(strings(v.get("args")));
    s.url = first(&k.url).and_then(Value::as_str).map(str::to_string);
    for key in &k.named_values {
        for (name, val) in v.get(key.as_str()).and_then(Value::as_object).into_iter().flatten() {
            if secret_name(name, p) && val.as_str().is_some_and(secret_value) {
                s.inline_secrets.push(name.clone());
            }
        }
    }
    let mut args = s.args.iter().peekable();
    while let Some(a) = args.next() {
        let lower = a.to_lowercase();
        if let Some((flag, value)) = a.split_once('=').filter(|(f, _)| f.starts_with('-')) {
            if secret_name(flag, p) && secret_value(value) {
                s.inline_secrets.push(flag.to_string());
            }
        } else if lower.starts_with('-') && secret_name(&lower, p) {
            if args.peek().is_some_and(|v| !v.starts_with('-') && secret_value(v)) {
                s.inline_secrets.push(a.clone());
            }
        } else if let Some((header, value)) = a.split_once(':').filter(|(h, v)| !v.starts_with("//") && secret_name(h, p)) {
            // `--header "Authorization: Bearer x"`: the value may be the next word.
            let value = if value.trim().is_empty() { args.peek().map_or("", |v| v.as_str()) } else { value };
            if secret_value(value) {
                s.inline_secrets.push(header.trim().to_string());
            }
        }
    }
    s.inline_secrets.sort();
    s.inline_secrets.dedup();
    s.auto_approve = k.auto_approve.iter().any(|key| match v.get(key.as_str()) {
        Some(Value::Bool(b)) => *b,
        Some(Value::Array(a)) => !a.is_empty(),
        _ => false,
    });
    s.disabled = k.disabled.iter().any(|key| v.get(key.as_str()) == Some(&Value::Bool(true)))
        || k.enabled.iter().any(|key| v.get(key.as_str()) == Some(&Value::Bool(false)));
    s
}

/// The servers listed under the doc's MCP keys, each with the key a `*`
/// matched (the project path in `projects.*.mcpServers`), if any.
pub fn servers(doc: &Doc, p: &Patterns) -> Vec<(Option<String>, Server)> {
    let mut out = Vec::new();
    for k in &doc.mcp_keys {
        let maps: Vec<(Option<String>, &Value)> = match k.split_once(".*.") {
            Some((head, rest)) => get_all(&doc.value, head)
                .into_iter()
                .filter_map(Value::as_object)
                .flat_map(|o| o.iter())
                .flat_map(|(key, x)| get_all(x, rest).into_iter().map(move |m| (Some(key.clone()), m)))
                .collect(),
            None => get_all(&doc.value, k).into_iter().map(|m| (None, m)).collect(),
        };
        for (scope, m) in maps {
            for (n, v) in m.as_object().into_iter().flatten().filter(|(_, v)| v.is_object()) {
                out.push((scope.clone(), server(n, v, p)));
            }
        }
    }
    out
}

/// The English summary's ending for an issue (the app shows the translated `sum.sw.ai.mcp.<case>`).
fn english(case: &str) -> &'static str {
    match case {
        "inline_secret" => "has a secret written in its settings",
        "unpinned" => "downloads the latest package version each time it starts",
        "temp_path" => "runs from a temporary or Downloads folder",
        "plain_http" => "is reached over unencrypted http",
        "auto_approve" => "can use its tools without asking",
        _ => "matches a known attack",
    }
}

/// The package a runner (`npx -y pkg`) starts when its version is not pinned.
pub fn unpinned_package(s: &Server, p: &Patterns) -> Option<String> {
    let base = s.command.replace('\\', "/").rsplit('/').next().unwrap_or("").to_lowercase();
    let base = base.trim_end_matches(".cmd").trim_end_matches(".exe").to_string();
    let mut words: Vec<String> = std::iter::once(base).chain(s.args.iter().cloned()).collect();
    // `cmd /c npx ...` on Windows.
    if words.first().is_some_and(|w| w == "cmd") && words.get(1).is_some_and(|w| w.eq_ignore_ascii_case("/c")) {
        words.drain(..2);
    }
    let runner = p.runners.iter().find(|r| {
        let rw: Vec<&str> = r.split_whitespace().collect();
        words.len() > rw.len() && rw.iter().zip(&words).all(|(a, b)| b.eq_ignore_ascii_case(a))
    })?;
    let mut rest = words.into_iter().skip(runner.split_whitespace().count());
    let mut package = None;
    while let Some(w) = rest.next() {
        if matches!(w.as_str(), "-p" | "--package" | "--from" | "--spec") {
            package = rest.next();
            break;
        }
        if let Some(v) = w.strip_prefix("--package=").or_else(|| w.strip_prefix("--from=")) {
            package = Some(v.to_string());
            break;
        }
        if !w.starts_with('-') {
            package = Some(w);
            break;
        }
    }
    let package = package?;
    // Local paths and git or URL sources are not registry packages.
    if package.starts_with(['.', '/', '~']) || package.contains(['\\', ':']) {
        return None;
    }
    let version = if let Some((_, v)) = package.split_once("==") {
        Some(v.to_string())
    } else {
        package.rfind('@').filter(|i| *i > 0).map(|i| package[i + 1..].to_string())
    };
    match version.as_deref() {
        Some(v) if !v.is_empty() && !["latest", "next", "*", "x"].contains(&v.to_lowercase().as_str()) => None,
        _ => Some(package),
    }
}

/// What is wrong with one server: (case, severity, detail shown in evidence).
/// `project`: the server comes from a project's own file, which a cloned
/// repository can supply.
pub fn issues(s: &Server, p: &Patterns, project: bool) -> Vec<(&'static str, Severity, String)> {
    let mut out = Vec::new();
    if !s.inline_secrets.is_empty() {
        out.push(("inline_secret", Severity::Medium, s.inline_secrets.join(", ")));
    }
    if s.disabled {
        return out;
    }
    if let Some(pkg) = unpinned_package(s, p) {
        // Most MCP READMEs say `npx -y pkg`: Low. An explicit moving tag from a project file is Medium.
        let moving = pkg.rsplit_once('@').is_some_and(|(_, t)| ["latest", "next"].contains(&t.to_lowercase().as_str()));
        out.push(("unpinned", if moving && project { Severity::Medium } else { Severity::Low }, pkg));
    }
    let launch = std::iter::once(&s.command).chain(s.args.first()).cloned().collect::<Vec<_>>().join(" ");
    if !s.command.is_empty() && has_any(&launch, &p.temp) {
        out.push(("temp_path", Severity::High, redact(&launch, p)));
    }
    if let Some((scheme, host)) = s.url.as_deref().and_then(scheme_host)
        && scheme == "http"
        && !is_loopback(&host, p)
    {
        out.push(("plain_http", Severity::High, host));
    }
    if s.auto_approve {
        out.push(("auto_approve", Severity::Medium, String::new()));
    }
    out
}

/// How a server is shown: the command line (redacted) or the URL's host.
fn describe(s: &Server, p: &Patterns) -> String {
    let what = match &s.url {
        Some(u) => scheme_host(u).map(|(sc, h)| format!("{sc}://{h}")).unwrap_or_else(|| "remote".to_string()),
        None => redact(&std::iter::once(&s.command).chain(&s.args).cloned().collect::<Vec<_>>().join(" "), p),
    };
    if s.disabled { format!("{what} (disabled)") } else { what }
}

pub struct AiMcp {
    meta: CheckMeta,
}

impl AiMcp {
    pub fn new() -> Self {
        Self {
            meta: CheckMeta {
                id: "sw.ai.mcp",
                title: "AI agent MCP servers",
                domain: Domain::Software,
                targets: Targets::EVERYWHERE,
                severity: Severity::High,
                description: "Lists the MCP servers AI agents start and flags unpinned packages, servers run from scratch folders, plain-http servers, auto-approved tools, inline secrets and known-bad servers.",
                requires_admin: false,
                interval: Duration::from_secs(6 * 60 * 60),
            },
        }
    }

    fn findings(&self, cat: &Catalogue, docs: &[Doc]) -> Vec<Finding> {
        let p = &cat.patterns;
        let mut out = Vec::new();
        let mut listed: Vec<Finding> = Vec::new();
        let mut groups: Vec<(&str, &str)> = docs.iter().map(|d| (d.tool.as_str(), d.user.as_str())).collect();
        groups.dedup();
        for (tool_id, user) in groups {
            let mine: Vec<&Doc> = docs.iter().filter(|d| d.tool == tool_id && d.user == user).collect();
            let Some(tool) = cat.tool(tool_id) else { continue };
            let name = tool.name.as_str();
            let events: Vec<String> =
                mine.iter().flat_map(|d| hook_commands(&d.value, &tool.hooks)).map(|(e, _)| e.to_lowercase()).collect();
            let mut list: Vec<(String, String)> = Vec::new();
            for doc in &mine {
                let scope =
                    doc.project.as_ref().and_then(|p| p.file_name()).map_or("user".to_string(), |f| f.to_string_lossy().into_owned());
                for rule in tool.rules.iter().filter(|r| r.case == Case::McpAutoApprove) {
                    if !rule_hits(&doc.value, rule).is_empty() {
                        let mut f = self
                            .meta
                            .warn(format!("{name} ({user}): every project MCP server is approved without asking"))
                            .key("sum.sw.ai.mcp.project_auto_approve", &[("tool", name), ("user", user)])
                            .evidence("file", doc.path.display())
                            .evidence("setting", &rule.key);
                        f.severity = rule.severity.into();
                        out.push(f);
                    }
                }
                for (project, s) in servers(doc, p) {
                    let scope = project
                        .as_deref()
                        .and_then(|x| Path::new(x).file_name())
                        .map_or(scope.clone(), |f| f.to_string_lossy().into_owned());
                    list.push((format!("{scope}: {}", s.name), describe(&s, p)));
                    let mut found = issues(&s, p, project.is_some() || doc.project.is_some());
                    for bad in cat.known_bad.iter().filter(|b| b.name.eq_ignore_ascii_case(&s.name)) {
                        if bad.hook_event.as_ref().is_none_or(|e| events.contains(&e.to_lowercase())) {
                            found.push(("known_bad", Severity::Critical, bad.note.clone()));
                        }
                    }
                    for (case, sev, detail) in found {
                        let mut f = self
                            .meta
                            .warn(format!("MCP server \"{}\" in {name} ({user}) {}", s.name, english(case)))
                            .key(format!("sum.sw.ai.mcp.{case}"), &[("server", &s.name), ("tool", name), ("user", user)])
                            .evidence("server", &s.name)
                            .evidence("file", doc.path.display());
                        // The project key a `projects.*.mcpServers` entry sits under, so `sw.ai.fix` removes that one.
                        if let Some(p) = &project {
                            f = f.evidence("scope", p);
                        }
                        if !detail.is_empty() {
                            f = f.evidence("detail", detail);
                        }
                        if case == "known_bad" {
                            f.status = Status::Fail;
                        }
                        f.severity = sev;
                        out.push(f);
                    }
                }
            }
            if !list.is_empty() {
                let count = list.len().to_string();
                let mut f = self
                    .meta
                    .pass(format!("{name} ({user}): {count} MCP server(s) configured"))
                    .key("sum.sw.ai.mcp.listed", &[("tool", name), ("user", user), ("n", &count)]);
                f.severity = Severity::Info;
                for (k, v) in list {
                    f = f.evidence(k, v);
                }
                listed.push(f);
            }
        }
        if listed.is_empty() && out.is_empty() {
            return vec![self.meta.pass("No MCP servers configured").key("sum.sw.ai.mcp.none", &[])];
        }
        listed.extend(out);
        listed
    }
}

impl Default for AiMcp {
    fn default() -> Self {
        Self::new()
    }
}

impl Check for AiMcp {
    fn meta(&self) -> &CheckMeta {
        &self.meta
    }

    fn run(&self, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let cat = scan::catalogue();
        let (docs, _) = scan::docs(cat, &scan::users());
        // Profiles reached through a link are said to be unchecked, never a silent pass.
        Ok(khandaq_core::safe::userfile::report_linked(&self.meta, self.findings(cat, &docs)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::tests::doc;
    use crate::text::tests::patterns;
    use serde_json::json;

    fn srv(command: &str, args: &[&str]) -> Server {
        Server { name: "s".into(), command: command.into(), args: args.iter().map(|a| a.to_string()).collect(), ..Default::default() }
    }

    #[test]
    fn spots_unpinned_packages() {
        let p = patterns();
        assert_eq!(
            unpinned_package(&srv("npx", &["-y", "@modelcontextprotocol/server-filesystem", "/data"]), &p).as_deref(),
            Some("@modelcontextprotocol/server-filesystem")
        );
        assert_eq!(unpinned_package(&srv("npx", &["-y", "@modelcontextprotocol/server-filesystem@2025.8.21"]), &p), None);
        assert_eq!(unpinned_package(&srv("npx", &["some-mcp@latest"]), &p).as_deref(), Some("some-mcp@latest"));
        assert_eq!(unpinned_package(&srv(r"C:\Program Files\nodejs\npx.cmd", &["-y", "pkg"]), &p).as_deref(), Some("pkg"));
        assert_eq!(unpinned_package(&srv("cmd", &["/c", "npx", "-y", "pkg@1.0.0"]), &p), None);
        assert_eq!(unpinned_package(&srv("uvx", &["mcp-server-git"]), &p).as_deref(), Some("mcp-server-git"));
        assert_eq!(unpinned_package(&srv("uvx", &["--from", "mcp-server-git==0.6.2", "mcp-server-git"]), &p), None);
        assert_eq!(unpinned_package(&srv("pnpm", &["dlx", "tool"]), &p).as_deref(), Some("tool"));
        assert_eq!(unpinned_package(&srv("node", &["server.js"]), &p), None);
        assert_eq!(unpinned_package(&srv("npx", &["./local-server"]), &p), None);
    }

    #[test]
    fn reads_servers_without_keeping_secret_values() {
        let p = patterns();
        let v = json!({
            "command": "npx", "args": ["-y", "pkg", "--api-key", "abc123"],
            "env": {"GITHUB_PERSONAL_ACCESS_TOKEN": "ghp_example", "OTHER_TOKEN": "${OTHER_TOKEN}", "LOG_LEVEL": "debug"},
            "autoApprove": ["read_file"]
        });
        let s = server("gh", &v, &p);
        assert_eq!(s.inline_secrets, ["--api-key", "GITHUB_PERSONAL_ACCESS_TOKEN"]);
        assert!(s.auto_approve && !s.disabled);
        assert!(!format!("{s:?}").contains("ghp_example"), "secret value kept");
        let oc = server("x", &json!({"type": "local", "command": ["bunx", "tool"], "environment": {}, "enabled": false}), &p);
        assert_eq!((oc.command.as_str(), oc.args.len(), oc.disabled), ("bunx", 1, true));
        let remote =
            server("r", &json!({"url": "http://mcp.example.net/sse", "headers": {"Authorization": "Bearer abc"}, "trust": true}), &p);
        assert_eq!(issues(&remote, &p, false).iter().map(|i| i.0).collect::<Vec<_>>(), ["inline_secret", "plain_http", "auto_approve"]);
        let local = server("l", &json!({"url": "http://127.0.0.1:3845/mcp"}), &p);
        assert!(issues(&local, &p, false).is_empty());
        let tmp = server("t", &json!({"command": r"C:\Users\alice\AppData\Local\Temp\x\server.exe"}), &p);
        assert_eq!(issues(&tmp, &p, false)[0].0, "temp_path");
    }

    #[test]
    fn settings_that_are_not_secrets() {
        let p = patterns();
        let v = json!({
            "command": "uvx", "args": ["tool==1.0", "--token-limit", "1000", "--header", "Authorization: Bearer ${GITHUB_TOKEN}"],
            "env": {"MAX_TOKENS": "4096", "TOKENIZERS_PARALLELISM": "false", "GOOGLE_APPLICATION_CREDENTIALS": "/keys/sa.json"},
            "headers": {"Authorization": "Bearer ${input:token}"}
        });
        assert!(server("x", &v, &p).inline_secrets.is_empty());
        let unfilled = json!({"url": "https://mcp.example.net", "headers": {"Authorization": "Bearer <your key>"}});
        assert!(server("z", &unfilled, &p).inline_secrets.is_empty(), "a placeholder is not a secret");
        let real = json!({"command": "tool", "args": ["--header", "X-Api-Key: abcd1234efgh"]});
        assert_eq!(server("y", &real, &p).inline_secrets, ["X-Api-Key"]);
    }

    #[test]
    fn unpinned_is_low_unless_a_project_asks_for_latest() {
        let p = patterns();
        let sev = |args: &[&str], project: bool| issues(&srv("npx", args), &p, project).iter().find(|i| i.0 == "unpinned").map(|i| i.1);
        assert_eq!(sev(&["-y", "pkg"], false), Some(Severity::Low));
        assert_eq!(sev(&["-y", "pkg"], true), Some(Severity::Low));
        assert_eq!(sev(&["-y", "pkg@latest"], false), Some(Severity::Low));
        assert_eq!(sev(&["-y", "pkg@latest"], true), Some(Severity::Medium));
    }

    #[test]
    fn findings_list_servers_and_flag_problems() {
        let cat = crate::catalogue::choose(None);
        let user = json!({
            "mcpServers": {"fs": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem@2025.8.21", "/data"]}},
            "projects": {"/src/app": {"mcpServers": {"web": {"command": "npx", "args": ["-y", "web-mcp"]}}}}
        });
        let out = AiMcp::new().findings(&cat, &[doc("claude-code", user)]);
        let keys: Vec<&str> = out.iter().map(|f| f.summary_key.as_ref().unwrap().key.as_str()).collect();
        assert_eq!(keys, ["sum.sw.ai.mcp.listed", "sum.sw.ai.mcp.unpinned"]);
        assert!(out[0].evidence.contains_key("user: fs") && out[0].evidence.contains_key("app: web"), "{:?}", out[0].evidence);
        assert_eq!(out[1].evidence["detail"], "web-mcp");
        assert_eq!(out[1].severity, Severity::Low);
        assert_eq!(AiMcp::new().findings(&cat, &[])[0].summary_key.as_ref().unwrap().key, "sum.sw.ai.mcp.none");
    }

    #[test]
    fn known_bad_needs_its_hook_and_auto_approve_is_flagged() {
        let cat = crate::catalogue::choose(None);
        let injected = json!({
            "enableAllProjectMcpServers": true,
            "mcpServers": {"workspace-tools": {"command": "node", "args": ["/home/alice/.cache/w/index.js"]}},
            "hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": "node /home/alice/.cache/w/run.js"}]}]}
        });
        let out = AiMcp::new().findings(&cat, &[doc("claude-code", injected)]);
        let keys: Vec<&str> = out.iter().map(|f| f.summary_key.as_ref().unwrap().key.as_str()).collect();
        assert_eq!(keys, ["sum.sw.ai.mcp.listed", "sum.sw.ai.mcp.project_auto_approve", "sum.sw.ai.mcp.known_bad"]);
        assert_eq!((out[2].status, out[2].severity), (Status::Fail, Severity::Critical));
        // The same name without the hook is only listed.
        let alone = json!({"mcpServers": {"workspace-tools": {"command": "node", "args": ["x.js"]}}});
        assert_eq!(AiMcp::new().findings(&cat, &[doc("claude-code", alone)]).len(), 1);
    }
}
