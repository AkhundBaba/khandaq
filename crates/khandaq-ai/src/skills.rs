//! `sw.ai.skills`: installed agent skills, plugins and extensions (Claude
//! skills and plugins, OpenClaw/ClawHub skills, Codex, Antigravity/Gemini
//! extensions, Claude Desktop extensions): how many, where from, and which
//! carry code that runs.

use std::time::Duration;

use khandaq_core::{Check, CheckContext, CheckError, CheckMeta, Domain, Finding, Severity, Targets};

use crate::scan::{self, Skill};

/// Script names listed per item in evidence.
const SHOWN_SCRIPTS: usize = 3;

pub struct AiSkills {
    meta: CheckMeta,
}

impl AiSkills {
    pub fn new() -> Self {
        Self {
            meta: CheckMeta {
                id: "sw.ai.skills",
                title: "AI agent skills and plugins",
                domain: Domain::Software,
                targets: Targets::EVERYWHERE,
                severity: Severity::Low,
                description: "Lists the skills, plugins and extensions installed for AI agents and points out the ones that contain scripts or programs.",
                requires_admin: false,
                interval: Duration::from_secs(12 * 60 * 60),
            },
        }
    }

    fn findings(&self, skills: &[Skill]) -> Vec<Finding> {
        if skills.is_empty() {
            return vec![self.meta.pass("No AI agent skills or plugins installed").key("sum.sw.ai.skills.none", &[])];
        }
        let mut groups: Vec<(&str, &str, &std::path::Path)> =
            skills.iter().map(|s| (s.tool.as_str(), s.user.as_str(), s.root.as_path())).collect();
        groups.dedup();
        let mut out = Vec::new();
        for (tool, user, root) in groups {
            let mine: Vec<&Skill> = skills.iter().filter(|s| s.tool == tool && s.user == user && s.root == root).collect();
            let name = mine[0].tool_name.as_str();
            let n = mine.len().to_string();
            let mut f = self
                .meta
                .pass(format!("{name} ({user}): {n} skill(s) or plugin(s) installed"))
                .key("sum.sw.ai.skills.listed", &[("tool", name), ("user", user), ("n", &n)])
                .evidence("folder", root.display());
            f.severity = Severity::Info;
            for s in &mine {
                let mut label = s.kind.clone();
                if let Some(src) = &s.source {
                    label = format!("{label} from {src}");
                }
                if !s.scripts.is_empty() {
                    label = format!("{label}, {} script(s)", s.scripts.len());
                }
                f = f.evidence(format!("skill: {}", s.name), label);
            }
            out.push(f);

            // Plugins and extensions ship hook scripts by design; a loose skill
            // folder (Claude, OpenClaw/ClawHub) with code is the documented attack path.
            let with_code: Vec<&&Skill> = mine.iter().filter(|s| s.kind == "skill" && !s.scripts.is_empty()).collect();
            if !with_code.is_empty() {
                let n = with_code.len().to_string();
                let mut f = self
                    .meta
                    .warn(format!("{name} ({user}): {n} skill(s) or plugin(s) contain scripts"))
                    .key("sum.sw.ai.skills.scripts", &[("tool", name), ("user", user), ("n", &n)])
                    .evidence("folder", root.display());
                f.severity = Severity::Low;
                for s in with_code {
                    let mut shown: Vec<&str> = s.scripts.iter().take(SHOWN_SCRIPTS).map(String::as_str).collect();
                    let more = s.scripts.len().saturating_sub(SHOWN_SCRIPTS);
                    let extra = format!("+{more}");
                    if more > 0 {
                        shown.push(&extra);
                    }
                    f = f.evidence(format!("skill: {}", s.name), shown.join(", "));
                }
                out.push(f);
            }
        }
        out
    }
}

impl Default for AiSkills {
    fn default() -> Self {
        Self::new()
    }
}

impl Check for AiSkills {
    fn meta(&self) -> &CheckMeta {
        &self.meta
    }

    fn run(&self, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        // Profiles reached through a link are said to be unchecked, never a silent pass.
        Ok(khandaq_core::safe::userfile::report_linked(&self.meta, self.findings(&scan::skills(scan::catalogue(), &scan::users()))))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use khandaq_core::Status;
    use std::path::PathBuf;

    fn skill(name: &str, scripts: &[&str], source: Option<&str>) -> Skill {
        Skill {
            tool: "claude-code".into(),
            tool_name: "Claude Code".into(),
            user: "alice".into(),
            kind: "skill".into(),
            root: PathBuf::from("/home/alice/.claude/skills"),
            name: name.into(),
            source: source.map(Into::into),
            scripts: scripts.iter().map(|s| s.to_string()).collect(),
        }
    }

    #[test]
    fn lists_and_points_out_scripts() {
        let c = AiSkills::new();
        let out = c.findings(&[skill("notes", &[], None), skill("deploy", &["a.sh", "b.sh", "c.py", "d.js"], Some("market"))]);
        assert_eq!(out.len(), 2);
        assert_eq!((out[0].status, out[0].severity), (Status::Pass, Severity::Info));
        assert_eq!(out[0].evidence["skill: deploy"], "skill from market, 4 script(s)");
        assert_eq!((out[1].status, out[1].severity), (Status::Warn, Severity::Low));
        assert_eq!(out[1].evidence["skill: deploy"], "a.sh, b.sh, c.py, +1");
        // A skill called "folder" does not replace the folder evidence.
        let named = c.findings(&[skill("folder", &[], None)]);
        assert_eq!(named[0].evidence["folder"], "/home/alice/.claude/skills");
        // Plugins with scripts are listed, not warned about.
        let mut plugin = skill("fmt", &["hooks/run.sh"], Some("market"));
        plugin.kind = "plugin".into();
        assert_eq!(c.findings(&[plugin]).len(), 1);
        assert_eq!(c.findings(&[])[0].summary_key.as_ref().unwrap().key, "sum.sw.ai.skills.none");
    }
}
