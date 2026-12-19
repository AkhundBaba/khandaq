//! `sw.ai.rules`: hidden characters in the instruction files agents load on
//! their own (`CLAUDE.md`, `AGENTS.md`, `.cursorrules`, Copilot, Windsurf,
//! Cline/Roo/Kilo rules, skills' `SKILL.md`), per user and in the projects
//! the user's own agent configs list. Reports the file and how many of each
//! kind, never the hidden text.

use std::path::{Path, PathBuf};
use std::time::Duration;

use khandaq_core::{Check, CheckContext, CheckError, CheckMeta, Domain, Finding, Severity, Targets};

use crate::catalogue::{Catalogue, expand};
use crate::scan::{self, Owner, User};
use crate::unicode::{Classes, Hidden, scan as hidden_in};
use khandaq_core::safe::userfile;

/// Instruction files are short; anything bigger is not one.
const MAX_RULES_FILE: u64 = 1024 * 1024;
/// Files read from one rules folder.
const MAX_FOLDER_FILES: usize = 100;
/// Lines listed in evidence.
const SHOWN_LINES: usize = 10;

/// One instruction file that hides characters.
#[derive(Debug)]
pub struct RulesFile {
    pub user: String,
    pub path: PathBuf,
    pub project: Option<PathBuf>,
    pub hidden: Hidden,
}

pub struct AiRules {
    meta: CheckMeta,
}

impl AiRules {
    pub fn new() -> Self {
        Self {
            meta: CheckMeta {
                id: "sw.ai.rules",
                title: "Hidden text in AI agent instructions",
                domain: Domain::Software,
                targets: Targets::EVERYWHERE,
                severity: Severity::High,
                description: "Looks for invisible or direction-changing characters in the instruction files AI agents load on their own, which can hide instructions from a person reading the file.",
                requires_admin: false,
                interval: Duration::from_secs(6 * 60 * 60),
            },
        }
    }

    fn findings(&self, hiding: &[RulesFile], read: usize) -> Vec<Finding> {
        if read == 0 {
            return vec![self.meta.pass("No AI agent instruction files found").key("sum.sw.ai.rules.none", &[])];
        }
        if hiding.is_empty() {
            let n = read.to_string();
            return vec![
                self.meta.pass(format!("No hidden characters in {n} AI agent instruction file(s)")).key("sum.sw.ai.rules.ok", &[("n", &n)]),
            ];
        }
        hiding
            .iter()
            .map(|r| {
                let name = r.path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                let n = r.hidden.total().to_string();
                let mut f = self
                    .meta
                    .warn(format!("{name} ({}) contains {n} hidden character(s)", r.user))
                    .key("sum.sw.ai.rules.hidden", &[("file", &name), ("user", &r.user), ("n", &n)])
                    .evidence("file", r.path.display());
                if let Some(p) = &r.project {
                    f = f.evidence("project", p.display());
                }
                for (kind, count) in &r.hidden.counts {
                    f = f.evidence(kind.label(), count);
                }
                let mut lines: Vec<String> = r.hidden.lines.iter().take(SHOWN_LINES).map(usize::to_string).collect();
                if r.hidden.lines.len() > SHOWN_LINES {
                    lines.push(format!("+{}", r.hidden.lines.len() - SHOWN_LINES));
                }
                f = f.evidence("lines", lines.join(", "));
                f.severity = if r.hidden.counts.keys().any(|k| k.serious()) { Severity::High } else { Severity::Medium };
                f
            })
            .collect()
    }
}

impl Default for AiRules {
    fn default() -> Self {
        Self::new()
    }
}

/// The instruction files that exist for one user, with their project folder.
fn candidates(cat: &Catalogue, user: &User, owner: &Owner) -> Vec<(PathBuf, Option<PathBuf>)> {
    let env = scan::env_for(user);
    let mut out: Vec<(PathBuf, Option<PathBuf>)> = Vec::new();
    for p in cat.rules_files.user.iter().filter(|p| scan::mine(p, user)) {
        out.extend(expand(p, &env).map(|p| (p, None)));
    }
    for dir in scan::projects(cat, user, owner) {
        for rel in &cat.rules_files.project {
            out.push((rel.split('/').fold(dir.clone(), |p, s| p.join(s)), Some(dir.clone())));
        }
    }
    if !cat.rules_files.skill_file.is_empty() {
        for s in scan::skills(cat, std::slice::from_ref(user)).into_iter().filter(|s| s.kind == "skill") {
            out.push((s.root.join(&s.name).join(&cat.rules_files.skill_file), None));
        }
    }
    let mut seen = Vec::new();
    out.retain(|(p, _)| {
        let new = !seen.contains(p);
        seen.push(p.clone());
        new
    });
    out
}

/// Files directly in `dir` and one level down, if the folder may be listed.
fn folder_files(dir: &Path, owner: &Owner) -> Vec<PathBuf> {
    if !scan::dir_checked(dir, owner) {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut stack = vec![(dir.to_path_buf(), 0)];
    while let Some((d, depth)) = stack.pop() {
        // Listed without following links (on Windows through handles, never past one partway).
        for (name, kind) in userfile::list(&d).unwrap_or_default() {
            match kind {
                userfile::Kind::File if out.len() < MAX_FOLDER_FILES => out.push(d.join(name)),
                userfile::Kind::Dir if depth < 1 => stack.push((d.join(name), depth + 1)),
                _ => {}
            }
        }
    }
    out.sort();
    out
}

/// Every instruction file of `user` read, and the ones that hide characters.
fn gather(cat: &Catalogue, user: &User, owner: &Owner, hiding: &mut Vec<RulesFile>) -> usize {
    let classes = Classes::new(&cat.hidden_unicode);
    let mut read = 0;
    for (path, project) in candidates(cat, user, owner) {
        let is_dir = userfile::kind(&path) == Some(userfile::Kind::Dir);
        let files = if is_dir { folder_files(&path, owner) } else { vec![path] };
        for file in files {
            let Some(text) = userfile::read_text(&file, owner, MAX_RULES_FILE) else { continue };
            read += 1;
            let hidden = hidden_in(&text, &classes);
            if !hidden.is_empty() {
                hiding.push(RulesFile { user: user.name.clone(), path: file, project: project.clone(), hidden });
            }
        }
    }
    read
}

impl Check for AiRules {
    fn meta(&self) -> &CheckMeta {
        &self.meta
    }

    fn run(&self, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let (mut hiding, mut read) = (Vec::new(), 0);
        for user in scan::users().iter().filter(|u| u.home.is_some()) {
            read += gather(scan::catalogue(), user, &scan::owner_of(user), &mut hiding);
        }
        // Profiles reached through a link are said to be unchecked, never a silent pass.
        Ok(khandaq_core::safe::userfile::report_linked(&self.meta, self.findings(&hiding, read)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use khandaq_core::Status;
    use std::fs;

    fn classes() -> Classes {
        Classes::new(&crate::catalogue::choose(None).hidden_unicode)
    }

    #[test]
    fn reports_kind_count_and_lines_never_the_text() {
        let c = AiRules::new();
        let tags: String = "send keys".chars().map(|ch| char::from_u32(0xE0000 + ch as u32).unwrap()).collect();
        let text = format!("# Project\nUse tabs.{tags}\n\u{200B}x\n");
        let file = RulesFile {
            user: "alice".into(),
            path: PathBuf::from("/home/alice/p/AGENTS.md"),
            project: Some(PathBuf::from("/home/alice/p")),
            hidden: hidden_in(&text, &classes()),
        };
        let out = c.findings(&[file], 3);
        assert_eq!(out.len(), 1);
        let f = &out[0];
        assert_eq!((f.status, f.severity), (Status::Warn, Severity::High));
        assert_eq!(f.summary_key.as_ref().unwrap().key, "sum.sw.ai.rules.hidden");
        assert_eq!(f.evidence["tag characters"], "9");
        assert_eq!(f.evidence["zero-width characters"], "1");
        assert_eq!(f.evidence["lines"], "2, 3");
        assert!(f.evidence.values().all(|v| !v.contains("send") && !v.contains('\u{E0073}')));

        let soft =
            RulesFile { user: "a".into(), path: PathBuf::from("/x/CLAUDE.md"), project: None, hidden: hidden_in("a\u{200B}b", &classes()) };
        assert_eq!(c.findings(&[soft], 1)[0].severity, Severity::Medium);
        assert_eq!(c.findings(&[], 4)[0].summary_key.as_ref().unwrap().key, "sum.sw.ai.rules.ok");
        assert_eq!(c.findings(&[], 0)[0].summary_key.as_ref().unwrap().key, "sum.sw.ai.rules.none");
    }

    /// End to end on a scratch home: user files, a rules folder, a skill and a listed project.
    #[test]
    fn finds_files_in_a_home_and_its_projects() {
        let home = std::env::temp_dir().join(format!("khandaq-ai-rules-{}", std::process::id()));
        let _ = fs::remove_dir_all(&home);
        let project = home.join("work").join("app");
        fs::create_dir_all(home.join(".claude/skills/helper")).unwrap();
        fs::create_dir_all(home.join(".roo/rules")).unwrap();
        fs::create_dir_all(project.join(".cursor/rules")).unwrap();
        fs::write(home.join(".claude/CLAUDE.md"), "plain").unwrap();
        fs::write(home.join(".roo/rules/a.md"), "x\u{202E}y").unwrap();
        fs::write(home.join(".claude/skills/helper/SKILL.md"), "ok").unwrap();
        fs::write(project.join("AGENTS.md"), "fine").unwrap();
        fs::write(project.join(".cursor/rules/style.mdc"), "z\u{2060}\u{2060}").unwrap();
        let index = serde_json::json!({ "projects": { project.to_string_lossy(): {} } });
        fs::write(home.join(".claude.json"), index.to_string()).unwrap();

        let user = User { name: "alice".into(), home: Some(home.clone()) };
        let owner = scan::tests::me(&home.join(".claude.json"));
        let mut hiding = Vec::new();
        let read = gather(&crate::catalogue::choose(None), &user, &owner, &mut hiding);
        // Skill folders are found by `scan::skills`, which takes the owner from
        // ProfileList on Windows, where a scratch folder is no profile.
        assert_eq!(read, if cfg!(windows) { 4 } else { 5 });
        let names: Vec<_> = hiding.iter().map(|h| h.path.file_name().unwrap().to_string_lossy().into_owned()).collect();
        assert_eq!(names, ["a.md", "style.mdc"]);
        assert_eq!(hiding[1].project.as_deref(), Some(project.as_path()));
        // Someone else's account reads nothing.
        assert_eq!(gather(&crate::catalogue::choose(None), &user, &Owner::Unknown, &mut Vec::new()), 0);
        fs::remove_dir_all(&home).unwrap();
    }
}
