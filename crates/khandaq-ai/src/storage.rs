//! `os.storage.ai`: what AI tools keep on disk, per user: transcripts and
//! sessions, memories, logs and caches, local models, and the git worktrees
//! agents leave behind. Which folders belong to which tool is catalogue data
//! (`[[storage]]` in `data/catalogue.toml`).
//!
//! Report only; Al-Khandaq deletes nothing. Transcripts and memories are
//! never offered for cleanup: the report names the tool's own retention
//! setting instead (Claude Code's `cleanupPeriodDays`). A worktree is offered
//! as "looks finished" (always with `git worktree remove`, never `--force`:
//! git itself refuses a worktree with changes or untracked files) only when
//! its git state was read and no edit is newer than both the index and the
//! reflog (`git status` rewrites the index, never the reflog), its commit is
//! on a remote branch, it is not locked, holds no `.env*`, and nothing in it
//! changed for two weeks. Git is never run: the
//! agent would run it as SYSTEM/root on a user's repository config.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use khandaq_core::safe::userfile::{self, Owner};
use khandaq_core::{Check, CheckContext, CheckError, CheckMeta, Domain, Finding, Severity, Targets};
use khandaq_os::storage::walk::{self, Limits, Usage, Walker, days_since};
use khandaq_os::storage::{CACHES_WARN, gb};

use crate::catalogue::{Catalogue, Format, Os, StoreKind, applies, expand};
use crate::scan::{self, User};

const GB: u64 = 1 << 30;
/// Transcripts above this, for a tool with a retention setting, get the setting as advice.
const TRANSCRIPTS_WARN: u64 = 2 * GB;
/// Logs and caches untouched this long are offered.
const IDLE_DAYS: u64 = 7;
/// A worktree with no edits for this long looks finished.
const WORKTREE_IDLE_DAYS: u64 = 14;
/// Build output inside a worktree: its changes are not edits.
const BUILD_DIRS: &[&str] = &["target", "node_modules", ".git", "dist", "build", ".venv"];
const SHOW_MAX: usize = 30;
/// Settings and git files are small; anything bigger is not read.
const READ_CAP: u64 = 4 << 20;

/// Days a tool keeps data, whether that is its default, and how to change it.
type Kept = (u64, bool, String);

/// One measured folder.
#[derive(Debug, Clone)]
pub struct Item {
    pub tool: String,
    pub kind: StoreKind,
    pub user: String,
    pub path: PathBuf,
    pub usage: Usage,
    pub clean: String,
    pub self_cleans: Option<String>,
    /// Days the tool keeps it, and whether that is the default.
    pub retention: Option<Kept>,
}

/// Why a worktree is not offered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Keep {
    /// Its git files could not be read under the owner rules.
    Unreadable,
    /// Not measured completely.
    Partial,
    /// `git worktree lock` or a running agent's lock.
    Locked,
    /// A `.env` file: likely holds secrets that exist nowhere else.
    EnvFile,
    /// Edited this many days ago.
    Recent(u64),
    /// Files changed after the index was last written.
    Changes,
    /// HEAD is not the tip of any remote branch (unpushed or on no branch).
    Unpushed,
}

#[derive(Debug, Clone)]
pub struct Worktree {
    pub tool: String,
    pub user: String,
    pub path: PathBuf,
    /// `newest` leaves out build output.
    pub usage: Usage,
    /// When git last wrote the index. `git status` rewrites it too, so it is
    /// only one of two clocks.
    pub index_written: Option<SystemTime>,
    /// When the reflog (`logs/HEAD`) last moved: commits, checkouts and
    /// resets, never `git status`.
    pub reflog_written: Option<SystemTime>,
    /// `None`: git state not readable.
    pub pushed: Option<bool>,
    pub locked: bool,
    /// A top-level `.env*` or `.dev.vars`: git ignores these, so
    /// `git worktree remove` would delete secrets that exist nowhere else.
    pub env_file: bool,
    pub clean: String,
}

pub fn worktree_verdict(w: &Worktree, now: SystemTime) -> Result<(), Keep> {
    let idle = days_since(w.usage.newest, now);
    let (Some(index), Some(reflog), Some(pushed)) = (w.index_written, w.reflog_written, w.pushed) else {
        return Err(Keep::Unreadable);
    };
    if !w.usage.complete {
        Err(Keep::Partial)
    } else if w.locked {
        Err(Keep::Locked)
    } else if w.env_file {
        Err(Keep::EnvFile)
    } else if w.usage.newest.is_none() || idle < WORKTREE_IDLE_DAYS {
        Err(Keep::Recent(idle))
    } else if w.usage.newest.is_some_and(|n| n > index || n > reflog) {
        Err(Keep::Changes)
    } else if !pushed {
        Err(Keep::Unpushed)
    } else {
        Ok(())
    }
}

/// Whether a top-level name is a secrets file git leaves untracked.
pub fn is_env_name(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n.starts_with(".env") || n == ".dev.vars"
}

/// Any such file (or a link with such a name) at the top of `wt`;
/// unreadable counts as yes.
fn has_env_file(wt: &Path) -> bool {
    match std::fs::read_dir(wt) {
        Ok(rd) => rd.flatten().any(|e| is_env_name(&e.file_name().to_string_lossy())),
        Err(_) => true,
    }
}

/// Logs and caches the tool does not trim itself, untouched for [`IDLE_DAYS`].
pub fn offered(i: &Item, now: SystemTime) -> bool {
    matches!(i.kind, StoreKind::Logs | StoreKind::Cache)
        && i.self_cleans.is_none()
        && !i.clean.is_empty()
        && i.usage.complete
        && i.usage.newest.is_some()
        && days_since(i.usage.newest, now) >= IDLE_DAYS
}

fn kind_name(k: StoreKind) -> &'static str {
    match k {
        StoreKind::Transcripts => "transcripts",
        StoreKind::Memory => "memory",
        StoreKind::Logs => "logs",
        StoreKind::Cache => "cache",
        StoreKind::Models => "models",
        StoreKind::Worktrees => "worktrees",
    }
}

pub fn evaluate(meta: &CheckMeta, items: &[Item], worktrees: &[Worktree], now: SystemTime) -> Vec<Finding> {
    if items.is_empty() && worktrees.is_empty() {
        return vec![meta.pass("No AI tool data found").key("sum.os.storage.ai.none", &[])];
    }
    let mut out = Vec::new();
    let stale: Vec<&Worktree> = worktrees.iter().filter(|w| worktree_verdict(w, now).is_ok()).collect();
    let reclaimable: u64 = items.iter().filter(|i| offered(i, now)).map(|i| i.usage.reclaimable).sum::<u64>()
        + stale.iter().map(|w| w.usage.reclaimable).sum::<u64>();
    let total: u64 = items.iter().map(|i| i.usage.bytes).sum::<u64>() + worktrees.iter().map(|w| w.usage.bytes).sum::<u64>();
    let (t, r) = (gb(total), gb(reclaimable));

    // Transcripts per tool and user; advice only where the tool has a retention setting.
    let mut transcripts: BTreeMap<(String, String), (u64, Option<Kept>)> = BTreeMap::new();
    for i in items.iter().filter(|i| matches!(i.kind, StoreKind::Transcripts | StoreKind::Memory)) {
        let e = transcripts.entry((i.tool.clone(), i.user.clone())).or_default();
        e.0 += i.usage.bytes;
        e.1 = e.1.take().or_else(|| i.retention.clone());
    }
    let heavy: Vec<String> = transcripts
        .iter()
        .filter(|(_, (bytes, ret))| *bytes >= TRANSCRIPTS_WARN && ret.is_some())
        .map(|((tool, user), (bytes, ret))| {
            let (days, default, advice) = ret.clone().unwrap_or_default();
            let kept = if default { format!("kept {days} days (the default)") } else { format!("kept {days} days") };
            format!("{tool} ({user}): {}, {kept}; to keep less, {advice}", gb(*bytes))
        })
        .collect();
    if !heavy.is_empty() {
        let size = gb(transcripts.values().filter(|(b, r)| *b >= TRANSCRIPTS_WARN && r.is_some()).map(|(b, _)| b).sum());
        out.push(
            meta.warn(format!("AI agent transcripts take {size}; the tools' own retention settings can keep this down"))
                .key("sum.os.storage.ai.retention", &[("size", &size)])
                .evidence("retention", heavy.join(" | "))
                .remediation(format!(
                    "Prefer the tool's own retention setting over cleaning; transcripts and memories are never offered for cleanup. {}",
                    heavy.join("; ")
                )),
        );
    }
    if !stale.is_empty() {
        let size = gb(stale.iter().map(|w| w.usage.reclaimable).sum());
        let list = stale.iter().map(|w| w.path.display().to_string()).collect::<Vec<_>>().join(", ");
        let advice: Vec<String> = stale.iter().map(|w| format!("{}: {}", w.path.display(), w.clean)).collect();
        out.push(
            meta.warn(format!("Agent worktrees that look finished take {size}: {list}"))
                .key("sum.os.storage.ai.worktrees", &[("size", &size), ("list", &list)])
                .remediation(format!(
                    "Each looks finished: no edits after its last commit or index update, its commit is on a remote branch, and nothing in it changed for two weeks. Al-Khandaq cannot see every change, so remove each with git worktree remove <folder> (never --force): git itself refuses a worktree with changes or untracked files. {}",
                    advice.join("; ")
                )),
        );
    }
    let summary = if reclaimable >= CACHES_WARN {
        let advice: Vec<String> =
            items.iter().filter(|i| offered(i, now)).map(|i| format!("{} {}: {}", i.tool, kind_name(i.kind), i.clean)).collect();
        meta.warn(format!("AI tools keep {t} on disk; {r} of logs, caches and finished worktrees could come back"))
            .key("sum.os.storage.ai.large", &[("total", &t), ("reclaimable", &r)])
            .remediation(format!("Use each tool's own way to remove them; Al-Khandaq deletes nothing itself. {}", advice.join("; ")))
    } else {
        meta.pass(format!("AI tools keep {t} on disk; {r} could come back"))
            .key("sum.os.storage.ai.ok", &[("total", &t), ("reclaimable", &r)])
    };
    let mut shown: Vec<&Item> = items.iter().filter(|i| i.usage.bytes > 0).collect();
    shown.sort_by_key(|i| std::cmp::Reverse(i.usage.bytes));
    let summary = shown.iter().take(SHOW_MAX).fold(summary, |f, i| f.evidence(i.path.display().to_string(), describe(i, now)));
    let summary = worktrees.iter().take(SHOW_MAX).fold(summary, |f, w| {
        let why = match worktree_verdict(w, now) {
            Ok(()) => format!("looks finished; {}", w.clean),
            Err(Keep::Unreadable) => "kept: git state not readable".into(),
            Err(Keep::Partial) => "kept: only partly measured".into(),
            Err(Keep::Locked) => "kept: locked".into(),
            Err(Keep::EnvFile) => "kept: holds a .env file (or could not be listed)".into(),
            Err(Keep::Recent(d)) => format!("kept: edited {d} days ago"),
            Err(Keep::Changes) => "kept: edited after its last commit or index update".into(),
            Err(Keep::Unpushed) => "kept: its commit is not on a remote branch".into(),
        };
        f.evidence(w.path.display().to_string(), format!("{} worktree ({}): {}, {why}", w.tool, w.user, gb(w.usage.bytes)))
    });
    out.insert(0, summary.evidence("deleted_by_khandaq", "nothing"));
    // Space, not exposure: every warning here is Low.
    out.into_iter()
        .map(|mut f| {
            if f.status == khandaq_core::Status::Warn {
                f.severity = Severity::Low;
            }
            f
        })
        .collect()
}

fn describe(i: &Item, now: SystemTime) -> String {
    let what = format!("{} {} ({}): {}", i.tool, kind_name(i.kind), i.user, gb(i.usage.bytes));
    let note = match i.kind {
        StoreKind::Transcripts | StoreKind::Memory => match (&i.retention, &i.self_cleans) {
            (Some((days, _, _)), _) => format!("never offered; kept {days} days by the tool"),
            (None, Some(s)) => format!("never offered; {s}"),
            (None, None) => "never offered; the tool keeps it until removed there".into(),
        },
        StoreKind::Models => format!("remove unused ones with: {}", i.clean),
        _ if offered(i, now) => format!("unchanged for {} days; {}", days_since(i.usage.newest, now), i.clean),
        _ => i.self_cleans.clone().unwrap_or_else(|| "in use or recently changed: not offered".into()),
    };
    format!("{what}, {note}")
}

// ------------------------------------------------------------------ git files

/// The git folder a worktree's `.git` file points to (`gitdir: <path>`).
pub fn parse_gitfile(text: &str, worktree: &Path) -> Option<PathBuf> {
    let p = text.lines().next()?.strip_prefix("gitdir:")?.trim();
    let p = Path::new(p);
    Some(if p.is_absolute() { p.to_path_buf() } else { worktree.join(p) })
}

/// `a/b/../c` as `a/c`, without touching the disk (git writes `commondir`
/// as `../..`; the safe readers refuse `..`).
pub fn normalize(p: &Path) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            Component::ParentDir => match out.components().next_back() {
                Some(Component::Normal(_)) => {
                    out.pop();
                }
                // `..` at the root stays at the root, as the file system treats it.
                Some(Component::RootDir | Component::Prefix(_)) => {}
                _ => out.push(".."),
            },
            Component::CurDir => {}
            c => out.push(c),
        }
    }
    out
}

/// `HEAD`: a branch (`ref: refs/heads/x`) or a commit on no branch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Head {
    Branch(String),
    Detached(String),
}

pub fn parse_head(text: &str) -> Option<Head> {
    let t = text.trim();
    match t.strip_prefix("ref:") {
        Some(r) => Some(Head::Branch(r.trim().to_string())),
        None if t.len() >= 40 && t.chars().all(|c| c.is_ascii_hexdigit()) => Some(Head::Detached(t.to_lowercase())),
        None => None,
    }
}

/// `(commit, ref)` lines of `packed-refs`.
pub fn packed_refs(text: &str) -> Vec<(String, String)> {
    text.lines()
        .filter(|l| !l.starts_with('#') && !l.starts_with('^'))
        .filter_map(|l| l.split_once(' '))
        .map(|(sha, name)| (sha.trim().to_lowercase(), name.trim().to_string()))
        .collect()
}

/// Whether `head` is exactly the tip of a remote-tracking branch.
pub fn pushed(head_commit: &str, remote_tips: &[String]) -> bool {
    remote_tips.iter().any(|t| t.eq_ignore_ascii_case(head_commit))
}

#[derive(Debug, Clone, Copy)]
struct GitState {
    index: Option<SystemTime>,
    reflog: Option<SystemTime>,
    pushed: bool,
    locked: bool,
}

struct Git<'a> {
    owner: &'a Owner,
}

impl Git<'_> {
    fn read(&self, p: &Path) -> Option<String> {
        userfile::read_text(p, self.owner, READ_CAP)
    }

    /// (index written, reflog written, HEAD on a remote, locked) for one worktree.
    fn state(&self, w: &mut Walker, wt: &Path) -> Option<GitState> {
        let gitdir = normalize(&parse_gitfile(&self.read(&wt.join(".git"))?, wt)?);
        let common = match self.read(&gitdir.join("commondir")) {
            Some(c) => normalize(&gitdir.join(c.trim())),
            None => gitdir.clone(),
        };
        if !userfile::local_path(&gitdir) || !userfile::local_path(&common) {
            return None;
        }
        let packed = self.read(&common.join("packed-refs")).map(|t| packed_refs(&t)).unwrap_or_default();
        let commit = match parse_head(&self.read(&gitdir.join("HEAD"))?)? {
            Head::Detached(c) => c,
            Head::Branch(name) => match self.read(&common.join(&name)) {
                Some(c) => c.trim().to_lowercase(),
                None => packed.iter().find(|(_, n)| *n == name)?.0.clone(),
            },
        };
        let mut tips: Vec<String> = packed.iter().filter(|(_, n)| n.starts_with("refs/remotes/")).map(|(c, _)| c.clone()).collect();
        let mut stack = vec![(common.join("refs").join("remotes"), 0)];
        while let Some((d, depth)) = stack.pop() {
            for (p, m) in w.list(&d) {
                if m.is_dir() && depth < 4 {
                    stack.push((p, depth + 1));
                } else if m.is_file()
                    && let Some(t) = self.read(&p)
                {
                    tips.push(t.trim().to_lowercase());
                }
            }
        }
        let written = |p: PathBuf| std::fs::symlink_metadata(p).ok().filter(|m| m.is_file()).and_then(|m| m.modified().ok());
        Some(GitState {
            index: written(gitdir.join("index")),
            reflog: written(gitdir.join("logs").join("HEAD")),
            pushed: pushed(&commit, &tips),
            locked: walk::present(&gitdir.join("locked")),
        })
    }
}

// ------------------------------------------------------------------ the check

pub struct AiStorage {
    meta: CheckMeta,
}

impl AiStorage {
    pub fn new() -> Self {
        Self {
            meta: CheckMeta {
                id: "os.storage.ai",
                title: "AI tool data on disk",
                domain: Domain::Os,
                targets: Targets::EVERYWHERE,
                severity: Severity::Info,
                description: "How much space AI agents' transcripts, logs, caches, local models and leftover worktrees take for each user, what each tool removes by itself, and its own retention setting. Al-Khandaq deletes nothing.",
                requires_admin: false,
                interval: Duration::from_secs(24 * 60 * 60),
            },
        }
    }
}

impl Default for AiStorage {
    fn default() -> Self {
        Self::new()
    }
}

impl Check for AiStorage {
    fn meta(&self) -> &CheckMeta {
        &self.meta
    }

    fn run(&self, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let (items, worktrees) = measure(scan::catalogue(), &scan::users());
        Ok(evaluate(&self.meta, &items, &worktrees, SystemTime::now()))
    }
}

/// Days the tool keeps data: its own setting, else its default (`true`: the default).
fn retention(r: &crate::catalogue::Retention, user: &User, owner: &Owner) -> Kept {
    let set = expand(&r.path, &scan::env_for(user))
        .and_then(|p| userfile::read_text(&p, owner, READ_CAP))
        .and_then(|t| scan::parse(Format::Json, &t))
        .and_then(|v| scan::get_all(&v, &r.key).first().and_then(|x| x.as_u64()));
    (set.unwrap_or(r.default_days), set.is_none(), r.advice.clone())
}

fn measure(cat: &Catalogue, users: &[User]) -> (Vec<Item>, Vec<Worktree>) {
    let mut w = Walker::new(Limits::for_check());
    let (mut items, mut worktrees) = (Vec::new(), Vec::new());
    for user in users {
        let owner = user.home.as_deref().map_or(Owner::Machine, userfile::owner_of_home);
        let env = scan::env_for(user);
        let git = Git { owner: &owner };
        let projects = if user.home.is_some() { projects(cat, user, &owner) } else { Vec::new() };
        for s in cat.storage.iter().filter(|s| applies(&s.os, Os::CURRENT)) {
            let mut dirs: Vec<PathBuf> = s.paths.iter().filter(|p| scan::mine(p, user)).filter_map(|p| expand(p, &env)).collect();
            if let Some(rel) = &s.project {
                for p in &projects {
                    let d = worktree_folder(p, rel);
                    if !dirs.contains(&d) {
                        dirs.push(d);
                    }
                }
            }
            for dir in dirs {
                if w.exhausted() {
                    break;
                }
                // A user's folders (and project folders from a user's own index) only when that user owns them.
                if user.home.is_some() && !walk::owned_by(&dir, &[owner.clone(), Owner::Machine]) {
                    continue;
                }
                if s.kind == StoreKind::Worktrees {
                    for wt in find_worktrees(&mut w, &dir) {
                        let Some(usage) = w.measure_with(&wt, false, BUILD_DIRS) else { continue };
                        let state = git.state(&mut w, &wt);
                        worktrees.push(Worktree {
                            tool: s.tool.clone(),
                            user: user.name.clone(),
                            env_file: has_env_file(&wt),
                            index_written: state.and_then(|s| s.index),
                            reflog_written: state.and_then(|s| s.reflog),
                            pushed: state.map(|s| s.pushed),
                            locked: state.is_some_and(|s| s.locked),
                            path: wt,
                            usage,
                            clean: s.clean.clone(),
                        });
                    }
                } else if let Some(usage) = w.measure(&dir, s.links) {
                    items.push(Item {
                        tool: s.tool.clone(),
                        kind: s.kind,
                        user: user.name.clone(),
                        path: dir,
                        usage,
                        clean: s.clean.clone(),
                        self_cleans: s.self_cleans.clone(),
                        retention: s.retention.as_ref().map(|r| retention(r, user, &owner)),
                    });
                }
            }
        }
    }
    (items, worktrees)
}

/// Most project folders read from one index; worktrees folders repeat, so this only bounds the work.
const MAX_PROJECTS: usize = 5_000;

/// Every project folder the tools' indexes list for `user` (the keys of
/// Claude Code's `projects` in `~/.claude.json`). The scanner's own list
/// stops at 200 projects; worktrees each count as one, so this reads them all.
fn projects(cat: &Catalogue, user: &User, owner: &Owner) -> Vec<PathBuf> {
    let env = scan::env_for(user);
    let mut out: Vec<PathBuf> = Vec::new();
    for p in cat.tools.iter().filter_map(|t| t.projects.as_ref()) {
        let format = if p.index.ends_with(".toml") { Format::Toml } else { Format::Json };
        let Some(index) =
            // `~/.claude.json` holds every project's history and grows past the scanner's config cap; 64 MiB still bounds it.
            expand(&p.index, &env).and_then(|i| userfile::read_text(&i, owner, 64 << 20)).and_then(|t| scan::parse(format, &t))
        else {
            continue;
        };
        let keys = index.get(&p.key).and_then(|v| v.as_object()).into_iter().flat_map(|o| o.keys());
        out.extend(keys.map(|k| normalize(Path::new(k))).filter(|d| userfile::local_path(d)).take(MAX_PROJECTS));
    }
    out.sort();
    out.dedup();
    out
}

/// The worktrees folder `rel` of a project. Tools index a worktree they
/// opened as a project of its own (`<repo>/.claude/worktrees/<name>`): its
/// parent folder is the one to list.
pub fn worktree_folder(project: &Path, rel: &str) -> PathBuf {
    let text = project.to_string_lossy().replace('\\', "/");
    let needle = format!("/{}/", rel.trim_matches('/'));
    match text.find(&needle) {
        Some(at) => normalize(Path::new(&text[..at + needle.len() - 1])),
        None => rel.split('/').fold(project.to_path_buf(), |p, s| p.join(s)),
    }
}

/// Worktree folders (holding a `.git` file, not a folder) up to two levels
/// below `dir`: `<dir>/<name>` or `<dir>/<task>/<repo>`.
fn find_worktrees(w: &mut Walker, dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![(dir.to_path_buf(), 0)];
    while let Some((d, depth)) = stack.pop() {
        for (p, m) in w.list(&d) {
            if !m.is_dir() {
                continue;
            }
            if std::fs::symlink_metadata(p.join(".git")).is_ok_and(|m| m.is_file()) {
                out.push(p);
            } else if depth < 1 {
                stack.push((p, depth + 1));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use khandaq_core::Status;

    const DAY: Duration = Duration::from_secs(86_400);

    fn now() -> SystemTime {
        SystemTime::UNIX_EPOCH + DAY * 20_000
    }

    fn usage(bytes: u64, idle: u32, complete: bool) -> Usage {
        Usage { bytes, reclaimable: bytes, newest: Some(now() - DAY * idle), complete }
    }

    fn wt(idle: u32) -> Worktree {
        Worktree {
            tool: "Claude Code".into(),
            user: "ann".into(),
            path: PathBuf::from("/home/ann/dev/app/.claude/worktrees/task"),
            usage: usage(3 * GB, idle, true),
            index_written: Some(now() - DAY * (idle + 1)),
            reflog_written: Some(now() - DAY * (idle + 1)),
            pushed: Some(true),
            locked: false,
            env_file: false,
            clean: "git worktree remove <folder>".into(),
        }
    }

    #[test]
    fn worktrees_are_offered_only_when_finished_and_safe() {
        let n = now();
        let mut w = wt(30);
        // Index written after the last edit: committed.
        w.index_written = Some(n - DAY * 20);
        w.reflog_written = Some(n - DAY * 20);
        assert_eq!(worktree_verdict(&w, n), Ok(()));
        // `git status` after an uncommitted edit rewrote the index, but the reflog did not move.
        let status_after_edit = Worktree { index_written: Some(n - DAY * 15), reflog_written: Some(n - DAY * 40), ..w.clone() };
        assert_eq!(worktree_verdict(&status_after_edit, n), Err(Keep::Changes));
        assert_eq!(worktree_verdict(&Worktree { reflog_written: None, ..w.clone() }, n), Err(Keep::Unreadable));
        let edited_after_commit = Worktree { index_written: Some(n - DAY * 40), ..w.clone() };
        assert_eq!(worktree_verdict(&edited_after_commit, n), Err(Keep::Changes));
        assert_eq!(worktree_verdict(&Worktree { pushed: Some(false), ..w.clone() }, n), Err(Keep::Unpushed));
        assert_eq!(worktree_verdict(&Worktree { pushed: None, ..w.clone() }, n), Err(Keep::Unreadable));
        assert_eq!(worktree_verdict(&Worktree { index_written: None, ..w.clone() }, n), Err(Keep::Unreadable));
        assert_eq!(worktree_verdict(&Worktree { locked: true, ..w.clone() }, n), Err(Keep::Locked));
        assert_eq!(worktree_verdict(&Worktree { env_file: true, ..w.clone() }, n), Err(Keep::EnvFile));
        assert_eq!(worktree_verdict(&Worktree { usage: usage(GB, 3, true), ..w.clone() }, n), Err(Keep::Recent(3)));
        assert_eq!(worktree_verdict(&Worktree { usage: usage(GB, 30, false), ..w }, n), Err(Keep::Partial));
    }

    #[test]
    fn env_files_of_any_flavour_keep_a_worktree() {
        for n in [".env", ".env.local", ".ENV.production", ".dev.vars"] {
            assert!(is_env_name(n), "{n}");
        }
        assert!(!is_env_name("env.md") && !is_env_name(".envrc.example.md".trim_start_matches('.')));
        let wt = std::env::temp_dir().join(format!("khandaq-wt-{}", std::process::id()));
        std::fs::create_dir_all(&wt).unwrap();
        assert!(!has_env_file(&wt));
        // A dangling link named .env.local counts: names are read, links never followed.
        #[cfg(unix)]
        let made = std::os::unix::fs::symlink(wt.join("missing"), wt.join(".env.local")).is_ok();
        #[cfg(windows)]
        let made = std::os::windows::fs::symlink_file(wt.join("missing"), wt.join(".env.local")).is_ok();
        if !made {
            std::fs::write(wt.join(".env.local"), "").unwrap();
        }
        assert!(has_env_file(&wt));
        std::fs::remove_dir_all(&wt).unwrap();
        assert!(has_env_file(&wt), "an unreadable worktree is kept");
    }

    #[test]
    fn worktree_folders_of_projects() {
        let rel = ".claude/worktrees";
        assert_eq!(worktree_folder(Path::new("/home/ann/dev/app"), rel), Path::new("/home/ann/dev/app").join(".claude").join("worktrees"));
        assert_eq!(
            worktree_folder(Path::new("/home/ann/dev/app/.claude/worktrees/task-1"), rel),
            PathBuf::from("/home/ann/dev/app/.claude/worktrees")
        );
    }

    #[test]
    fn git_files() {
        let wt = Path::new("/home/ann/dev/app/.claude/worktrees/task");
        assert_eq!(
            parse_gitfile("gitdir: /home/ann/dev/app/.git/worktrees/task\n", wt),
            Some(PathBuf::from("/home/ann/dev/app/.git/worktrees/task"))
        );
        assert_eq!(parse_gitfile("gitdir: ../../../.git/worktrees/task", wt), Some(wt.join("../../../.git/worktrees/task")));
        assert_eq!(parse_gitfile("[core]\n", wt), None);
        assert_eq!(normalize(Path::new("/r/.git/worktrees/task/../..")), PathBuf::from("/r/.git"));
        assert_eq!(normalize(Path::new("/r/./a/../../../b")), PathBuf::from("/b"));
        let sha = "0123456789abcdef0123456789abcdef01234567";
        assert_eq!(parse_head("ref: refs/heads/task\n"), Some(Head::Branch("refs/heads/task".into())));
        assert_eq!(parse_head(&format!("{}\n", sha.to_uppercase())), Some(Head::Detached(sha.into())));
        assert_eq!(parse_head("garbage"), None);
        let packed = format!("# pack-refs with: peeled fully-peeled sorted\n{sha} refs/remotes/origin/main\n^{sha}\nffff refs/heads/x\n");
        let refs = packed_refs(&packed);
        assert_eq!(refs, vec![(sha.to_string(), "refs/remotes/origin/main".to_string()), ("ffff".into(), "refs/heads/x".into())]);
        assert!(pushed(sha, &[sha.to_uppercase()]));
        assert!(!pushed(sha, &["ffff".into()]));
    }

    fn item(kind: StoreKind, bytes: u64, idle: u32) -> Item {
        Item {
            tool: "Tool".into(),
            kind,
            user: "ann".into(),
            path: PathBuf::from(format!("/home/ann/.tool/{kind:?}")),
            usage: usage(bytes, idle, true),
            clean: "tool clean".into(),
            self_cleans: None,
            retention: None,
        }
    }

    #[test]
    fn transcripts_are_never_offered_and_get_the_retention_setting() {
        let m = AiStorage::new().meta;
        let n = now();
        let mut t = item(StoreKind::Transcripts, 3 * GB, 400);
        assert!(!offered(&t, n));
        t.retention = Some((30, true, "set cleanupPeriodDays".into()));
        let fs = evaluate(&m, &[t.clone(), item(StoreKind::Memory, GB, 400)], &[], n);
        assert_eq!(fs[0].status, Status::Pass);
        assert_eq!(fs[0].summary_key.as_ref().unwrap().args["reclaimable"], "0.0 GB");
        assert_eq!((fs[1].status, fs[1].severity), (Status::Warn, Severity::Low));
        assert!(fs[1].remediation.as_deref().unwrap().contains("set cleanupPeriodDays"));
        assert!(fs[1].evidence["retention"].contains("kept 30 days (the default)"));
        // Without a retention setting there is nothing to advise: reported only.
        t.retention = None;
        assert_eq!(evaluate(&m, &[t], &[], n).len(), 1);
    }

    #[test]
    fn logs_caches_and_worktrees_add_up_to_what_comes_back() {
        let m = AiStorage::new().meta;
        let n = now();
        let mut finished = wt(30);
        finished.index_written = Some(n - DAY * 20);
        finished.reflog_written = Some(n - DAY * 20);
        let busy = wt(1);
        let fs = evaluate(&m, &[item(StoreKind::Logs, 3 * GB, 30), item(StoreKind::Cache, GB, 1)], &[finished, busy], n);
        // Summary first: 3 GB of idle logs and a 3 GB finished worktree; the recent cache and worktree are not counted.
        assert_eq!((fs[0].status, fs[0].severity), (Status::Warn, Severity::Low));
        assert_eq!(fs[0].summary_key.as_ref().unwrap().args["reclaimable"], "6.0 GB");
        assert_eq!(fs[1].summary_key.as_ref().unwrap().key, "sum.os.storage.ai.worktrees");
        let mut self_cleaning = item(StoreKind::Cache, 8 * GB, 30);
        self_cleaning.self_cleans = Some("trims itself".into());
        assert!(!offered(&self_cleaning, n));
        assert!(!offered(&item(StoreKind::Models, 8 * GB, 300), n));
        assert_eq!(evaluate(&m, &[], &[], n)[0].summary_key.as_ref().unwrap().key, "sum.os.storage.ai.none");
    }

    #[test]
    fn catalogue_storage_entries_are_complete() {
        let cat = crate::catalogue::choose(None);
        assert!(cat.storage.len() >= 20);
        for s in &cat.storage {
            assert!(!s.paths.is_empty() || s.project.is_some(), "{}: no place", s.tool);
            if matches!(s.kind, StoreKind::Logs | StoreKind::Cache | StoreKind::Models | StoreKind::Worktrees) {
                assert!(!s.clean.is_empty() || s.self_cleans.is_some(), "{}: no advice", s.tool);
            }
        }
    }
}
