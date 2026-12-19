//! `sw.ai.tools`: which AI coding agents, harnesses and local model runners
//! are installed, per user, with the version where a file states it.

use std::time::Duration;

use khandaq_core::{Check, CheckContext, CheckError, CheckMeta, Domain, Finding, Severity, Targets};

use crate::scan::{self, Found};

pub struct AiTools {
    meta: CheckMeta,
}

impl AiTools {
    pub fn new() -> Self {
        Self {
            meta: CheckMeta {
                id: "sw.ai.tools",
                title: "AI agents and model runners",
                domain: Domain::Software,
                targets: Targets::EVERYWHERE,
                severity: Severity::Info,
                description: "Lists the AI coding agents, agent harnesses and local model runners installed for each user.",
                requires_admin: false,
                interval: Duration::from_secs(12 * 60 * 60),
            },
        }
    }

    fn findings(&self, found: &[Found]) -> Vec<Finding> {
        if found.is_empty() {
            return vec![self.meta.pass("No AI agents or model runners found").key("sum.sw.ai.tools.none", &[])];
        }
        let mut users: Vec<&str> = found.iter().map(|f| f.user.as_str()).collect();
        users.dedup();
        users
            .into_iter()
            .map(|user| {
                let mine: Vec<&Found> = found.iter().filter(|f| f.user == user).collect();
                let n = mine.len().to_string();
                let mut f =
                    self.meta.pass(format!("{user}: {n} AI tool(s) installed")).key("sum.sw.ai.tools.user", &[("user", user), ("n", &n)]);
                for t in mine {
                    let label = match &t.version {
                        Some(v) => format!("{} {v} ({})", t.name, t.path.display()),
                        None => format!("{} ({})", t.name, t.path.display()),
                    };
                    f = f.evidence(&t.tool, label);
                }
                f
            })
            .collect()
    }
}

impl Default for AiTools {
    fn default() -> Self {
        Self::new()
    }
}

impl Check for AiTools {
    fn meta(&self) -> &CheckMeta {
        &self.meta
    }

    fn run(&self, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        // Profiles reached through a link are said to be unchecked, never a silent pass.
        Ok(khandaq_core::safe::userfile::report_linked(&self.meta, self.findings(&scan::tools(scan::catalogue(), &scan::users()))))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use khandaq_core::Status;
    use std::path::PathBuf;

    fn found(tool: &str, user: &str, version: Option<&str>) -> Found {
        Found {
            tool: tool.into(),
            name: tool.to_uppercase(),
            user: user.into(),
            version: version.map(Into::into),
            path: PathBuf::from("/x"),
        }
    }

    #[test]
    fn one_info_finding_per_user() {
        let c = AiTools::new();
        let out = c.findings(&[found("codex", "alice", Some("0.60.1")), found("ollama", "alice", None), found("aider", "bob", None)]);
        assert_eq!(out.len(), 2);
        assert!(out.iter().all(|f| f.status == Status::Pass && f.severity == Severity::Info));
        assert_eq!(out[0].evidence["codex"], format!("CODEX 0.60.1 ({})", PathBuf::from("/x").display()));
        assert_eq!(out[0].evidence.len(), 2);
        assert_eq!(c.findings(&[])[0].summary_key.as_ref().unwrap().key, "sum.sw.ai.tools.none");
    }
}
