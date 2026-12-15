//! `sw.ai.approved`: AI tools and MCP servers outside the organisation's
//! approved list (managed policy `[ai]`). Report only: nothing is blocked
//! or removed, and with no list set the check does not apply.

use std::time::Duration;

use khandaq_core::managed::AiPolicy;
use khandaq_core::{Check, CheckContext, CheckError, CheckMeta, Domain, Finding, Severity, Targets};

use crate::mcp::servers;
use crate::scan::{self, Found};

pub struct AiApproved {
    meta: CheckMeta,
}

/// One configured MCP server: tool display name, user, server name.
pub struct McpSeen {
    pub tool: String,
    pub user: String,
    pub server: String,
}

impl AiApproved {
    pub fn new() -> Self {
        Self {
            meta: CheckMeta {
                id: "sw.ai.approved",
                title: "AI tools your organisation approved",
                domain: Domain::Software,
                targets: Targets::EVERYWHERE,
                severity: Severity::Medium,
                description: "Lists AI tools and MCP servers that are not on the approved list your organisation set in policy. Nothing is blocked.",
                requires_admin: false,
                interval: Duration::from_secs(6 * 60 * 60),
            },
        }
    }

    /// A `[ai]` section that does not parse is ignored by the policy loader;
    /// say so, or the admin would read "no list set" as their list working.
    fn invalid(&self, problems: &[String]) -> Option<Finding> {
        problems.iter().any(|p| p.starts_with("[ai] ")).then(|| {
            self.meta
                .warn("Your organisation's list of approved AI tools could not be read, so it is not applied")
                .key("sum.sw.ai.approved.invalid", &[])
        })
    }

    fn findings(&self, policy: &AiPolicy, tools: &[Found], mcp: &[McpSeen]) -> Vec<Finding> {
        let check_tools = !policy.approved_tools.is_empty();
        let check_mcp = !policy.approved_mcp_servers.is_empty();
        if !check_tools && !check_mcp {
            return vec![
                self.meta.not_applicable("Your organisation has not set a list of approved AI tools").key("sum.sw.ai.approved.none", &[]),
            ];
        }
        let sev = policy.unapproved_severity.unwrap_or(Severity::Medium);
        let mut out = Vec::new();
        let mut checked = 0usize;
        if check_tools {
            for t in tools {
                checked += 1;
                if !AiPolicy::approves(&policy.approved_tools, &[&t.tool, &t.name]) {
                    let mut f = self
                        .meta
                        .warn(format!("{} ({}) is not on your organisation's list of approved AI tools", t.name, t.user))
                        .key("sum.sw.ai.approved.tool", &[("tool", &t.name), ("user", &t.user)])
                        .evidence("tool", &t.tool);
                    f.severity = sev;
                    out.push(f);
                }
            }
        }
        if check_mcp {
            for s in mcp {
                checked += 1;
                if !AiPolicy::approves(&policy.approved_mcp_servers, &[&s.server]) {
                    let mut f = self
                        .meta
                        .warn(format!("MCP server \"{}\" in {} ({}) is not on your organisation's approved list", s.server, s.tool, s.user))
                        .key("sum.sw.ai.approved.mcp", &[("server", &s.server), ("tool", &s.tool), ("user", &s.user)])
                        .evidence("server", &s.server);
                    f.severity = sev;
                    out.push(f);
                }
            }
        }
        if out.is_empty() {
            let n = checked.to_string();
            out.push(
                self.meta
                    .pass(format!("All {n} AI tool(s) and MCP server(s) found are approved"))
                    .key("sum.sw.ai.approved.ok", &[("n", &n)]),
            );
        }
        out
    }
}

impl Default for AiApproved {
    fn default() -> Self {
        Self::new()
    }
}

impl Check for AiApproved {
    fn meta(&self) -> &CheckMeta {
        &self.meta
    }

    fn run(&self, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let managed = khandaq_core::managed::current();
        if let Some(f) = self.invalid(&managed.problems) {
            return Ok(vec![f]);
        }
        let policy = &managed.ai;
        if policy.approved_tools.is_empty() && policy.approved_mcp_servers.is_empty() {
            return Ok(self.findings(policy, &[], &[]));
        }
        let cat = scan::catalogue();
        let users = scan::users();
        let tools = if policy.approved_tools.is_empty() { Vec::new() } else { scan::tools(cat, &users) };
        let mut mcp = Vec::new();
        if !policy.approved_mcp_servers.is_empty() {
            let (docs, _) = scan::docs(cat, &users);
            for doc in &docs {
                for (_, s) in servers(doc, &cat.patterns) {
                    if !mcp.iter().any(|m: &McpSeen| m.tool == doc.tool_name && m.user == doc.user && m.server == s.name) {
                        mcp.push(McpSeen { tool: doc.tool_name.clone(), user: doc.user.clone(), server: s.name });
                    }
                }
            }
        }
        Ok(self.findings(policy, &tools, &mcp))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use khandaq_core::Status;
    use std::path::PathBuf;

    fn tool(id: &str, name: &str) -> Found {
        Found { tool: id.into(), name: name.into(), user: "alice".into(), version: None, path: PathBuf::from("/x") }
    }

    fn seen(server: &str) -> McpSeen {
        McpSeen { tool: "Claude Code".into(), user: "alice".into(), server: server.into() }
    }

    #[test]
    fn no_list_means_not_applicable() {
        let out = AiApproved::new().findings(&AiPolicy::default(), &[tool("aider", "Aider")], &[seen("x")]);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].status, Status::NotApplicable);
    }

    #[test]
    fn an_unreadable_list_is_reported() {
        let c = AiApproved::new();
        let f = c.invalid(&["[ai] ignored: unknown field `aproved_tools`".into()]).unwrap();
        assert_eq!((f.status, f.summary_key.unwrap().key.as_str()), (Status::Warn, "sum.sw.ai.approved.invalid"));
        assert!(c.invalid(&["[av] ignored: x".into()]).is_none());
    }

    #[test]
    fn unapproved_items_get_the_policy_severity() {
        let policy = AiPolicy {
            approved_tools: vec!["claude-code".into(), "Codex".into()],
            approved_mcp_servers: vec!["github".into()],
            unapproved_severity: Some(Severity::High),
        };
        let c = AiApproved::new();
        let out = c.findings(
            &policy,
            &[tool("claude-code", "Claude Code"), tool("codex", "Codex"), tool("aider", "Aider")],
            &[seen("GitHub"), seen("evil-tools")],
        );
        assert_eq!(out.len(), 2);
        assert!(out.iter().all(|f| f.status == Status::Warn && f.severity == Severity::High));
        assert_eq!(out[0].summary_key.as_ref().unwrap().key, "sum.sw.ai.approved.tool");
        assert_eq!(out[0].evidence["tool"], "aider");
        assert_eq!(out[1].summary_key.as_ref().unwrap().key, "sum.sw.ai.approved.mcp");
        assert_eq!(out[1].evidence["server"], "evil-tools");
        // Only the servers are listed: tools are not checked, and the default is Medium.
        let mcp_only = AiApproved::new().findings(
            &AiPolicy { approved_mcp_servers: vec!["github".into()], ..Default::default() },
            &[tool("aider", "Aider")],
            &[seen("other")],
        );
        assert_eq!(mcp_only.len(), 1);
        assert_eq!(mcp_only[0].severity, Severity::Medium);
        let ok = c.findings(&policy, &[tool("codex", "Codex")], &[seen("github")]);
        assert_eq!(ok[0].status, Status::Pass);
        assert_eq!(ok[0].summary_key.as_ref().unwrap().key, "sum.sw.ai.approved.ok");
    }
}
