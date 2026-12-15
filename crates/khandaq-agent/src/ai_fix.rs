//! Safe fixes for AI agent findings, and their Undo.
//!
//! - `sw.ai.fix {file, setting | server [scope] | bind}`: one change to one AI
//!   tool's own settings file for one user, worked out by `khandaq_ai::fix`
//!   (a risky setting removed, an MCP server the user picked removed, a
//!   gateway bound back to this computer). The file must be one the
//!   `sw.ai.*` checks read for a user (never a machine-wide managed file).
//! - `sw.ai.fix.undo {run [force]}`: puts the file's previous bytes back,
//!   only while the file still holds exactly what the fix wrote, or the fix's
//!   own write failed part-way, or (`force`) the file no longer parses (a
//!   crash during the write).
//!
//! Nothing here stops an agent, ends a process or deletes a file. The file
//! is written in place through `userfile::write_checked` (no link, owner
//! checked on the open handle, unchanged since the plan), so its owner,
//! permissions and ACL stay. Before writing, the whole old file goes to
//! `state/ai-fix-backups/<run>.json` in the agent's protected data folder
//! (the diagnostics bundle takes only named state files, never this one),
//! flushed to disk before the file is touched. Backups older than
//! [`KEEP_DAYS`] are removed when the agent starts: that is how long Undo is
//! offered.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use khandaq_ai::catalogue::Format;
use khandaq_ai::{fix, scan};
use khandaq_core::safe::userfile::{self, Got, Owner};
use khandaq_core::{
    Action, ActionMeta, ActionOutcome, ActionPlan, CheckContext, CheckError, Domain, ItemOutcome, PlanItem, Progress, Targets,
};
use khandaq_time::UtcTimestamp;
use serde::{Deserialize, Serialize};

use crate::actions::{is_valid_id, new_id};

pub const FIX_ID: &str = "sw.ai.fix";
pub const UNDO_ID: &str = "sw.ai.fix.undo";
/// Settings files are small; a bigger one is not touched.
const MAX_FILE: u64 = 8 << 20;
/// Days a backup, and so Undo, is kept.
pub const KEEP_DAYS: u64 = 30;

/// A settings file the checks read: its tool, format and owner.
#[derive(Debug, Clone)]
pub struct Located {
    pub tool: String,
    pub format: Format,
    pub mcp_keys: Vec<String>,
    pub user: String,
    pub owner: Owner,
    /// `false`: the file is the tool's, but it does not parse now (only Undo with `force` touches it).
    pub parses: bool,
}

type Locate = Box<dyn Fn(&Path) -> Result<Located, String> + Send + Sync>;
type WriteFn = fn(&Path, &Owner, &[u8], &[u8]) -> Result<(), userfile::WriteError>;

/// The live lookup: the file must be one `scan::docs` reads for some user.
fn locate_live(path: &Path) -> Result<Located, String> {
    let users = scan::users();
    let (docs, unreadable) = scan::docs(scan::catalogue(), &users);
    if let Some(d) = docs.into_iter().find(|d| d.path == path) {
        let owner = users.iter().find(|u| u.name == d.user).map_or(Owner::Unknown, scan::owner_of);
        return Ok(Located { tool: d.tool, format: d.format, mcp_keys: d.mcp_keys, user: d.user, owner, parses: true });
    }
    let shown = path.display().to_string();
    // Read safely but not parsed: Undo may still put a torn file back.
    let torn = unreadable.iter().find(|(_, _, p)| *p == shown);
    if let Some((tool, user)) = torn.and_then(|(name, user, _)| Some((scan::catalogue().tools.iter().find(|t| t.name == *name)?, user))) {
        let owner = users.iter().find(|u| u.name == *user).map_or(Owner::Unknown, scan::owner_of);
        // Undo does not parse it, so the format is only a placeholder.
        let format = tool.config.first().map_or(Format::Json, |c| c.format);
        return Ok(Located { tool: tool.id.clone(), format, mcp_keys: Vec::new(), user: user.clone(), owner, parses: false });
    }
    if unreadable.iter().any(|(_, _, p)| p.starts_with(&shown)) {
        return Err(format!("{shown} could not be read safely (a link, a special file, or it does not parse), so it was left alone"));
    }
    Err(format!("{shown} is not a settings file of an AI tool that Al-Khandaq checks"))
}

/// What the old file held, for Undo.
#[derive(Debug, Serialize, Deserialize)]
struct Backup {
    file: String,
    user: String,
    tool: String,
    before: String,
    /// SHA-256 of what the fix wrote; Undo runs only while the file still holds it.
    after: String,
    at: UtcTimestamp,
    /// The fix's write failed part-way: Undo puts `before` back whatever the file holds.
    #[serde(default)]
    failed: bool,
}

fn sha(bytes: &[u8]) -> String {
    ring::digest::digest(&ring::digest::SHA256, bytes).as_ref().iter().map(|b| format!("{b:02x}")).collect()
}

fn err(e: impl Into<String>) -> CheckError {
    CheckError::Other(e.into())
}

fn arg<'a>(args: &'a BTreeMap<String, String>, name: &str) -> Result<&'a str, CheckError> {
    args.get(name).map(String::as_str).ok_or_else(|| err(format!("missing argument `{name}`")))
}

fn read(path: &Path, owner: &Owner) -> Result<String, CheckError> {
    String::from_utf8(read_bytes(path, owner)?).map_err(|_| err("the file is not text, so it was left alone"))
}

fn read_bytes(path: &Path, owner: &Owner) -> Result<Vec<u8>, CheckError> {
    if !matches!(owner, Owner::User(_)) {
        return Err(err("only a user's own settings files are changed, never machine-wide or managed ones"));
    }
    match userfile::read_checked(path, owner, MAX_FILE) {
        Got::Bytes(b) => Ok(b),
        Got::Link => Err(err(format!("{} is a link or a special file, so it was left alone", path.display()))),
        Got::Skip => Err(err(format!("{} cannot be read as its owner's own file, so it was left alone", path.display()))),
    }
}

/// Everything a fix needs, worked out again for the plan and for apply.
struct Worked {
    located: Located,
    tool_name: String,
    edits: Vec<fix::Edit>,
    old: String,
    new: String,
}

pub struct AiFix {
    meta: ActionMeta,
    backups: PathBuf,
    locate: Locate,
    write: WriteFn,
}

pub struct AiFixUndo {
    meta: ActionMeta,
    backups: PathBuf,
    locate: Locate,
}

/// The two actions; old backups are pruned first (this runs when the agent starts).
pub fn actions(backups: PathBuf) -> Vec<Box<dyn Action>> {
    prune(&backups, std::time::SystemTime::now());
    vec![Box::new(AiFix::with(backups.clone(), Box::new(locate_live))), Box::new(AiFixUndo::with(backups, Box::new(locate_live)))]
}

impl AiFix {
    fn with(backups: PathBuf, locate: Locate) -> Self {
        Self {
            meta: ActionMeta {
                id: FIX_ID,
                title: "Fix this AI agent setting",
                domain: Domain::Software,
                targets: Targets::ALL,
                description: "Changes one AI tool's own settings file for one user: removes a setting that skips approvals or the sandbox, removes an MCP server you picked, or binds a gateway back to this computer. A copy of the file is kept so Undo puts it back exactly.",
                requires_admin: true,
                reversible: true,
            },
            backups,
            locate,
            write: userfile::write_checked,
        }
    }

    fn work(&self, args: &BTreeMap<String, String>) -> Result<Worked, CheckError> {
        let ask = fix::ask(args).map_err(err)?;
        let path = PathBuf::from(arg(args, "file")?);
        let located = (self.locate)(&path).map_err(err)?;
        if !located.parses {
            return Err(err(format!("{} does not parse, so it was left alone", path.display())));
        }
        let tool = scan::catalogue().tool(&located.tool).ok_or_else(|| err("unknown tool"))?;
        let old = read(&path, &located.owner)?;
        let (edits, new) = fix::plan(tool, located.format, &located.mcp_keys, &old, &ask).map_err(err)?;
        Ok(Worked { tool_name: tool.name.clone(), located, edits, old, new })
    }
}

impl Action for AiFix {
    fn meta(&self) -> &ActionMeta {
        &self.meta
    }

    fn plan(&self, _ctx: &CheckContext, args: &BTreeMap<String, String>) -> Result<ActionPlan, CheckError> {
        let w = self.work(args)?;
        let file = arg(args, "file")?;
        let who = format!("{} ({})", w.tool_name, w.located.user);
        let items: Vec<PlanItem> = w
            .edits
            .iter()
            .map(|e| PlanItem { name: format!("{who}: {} in {file}", e.key()), from: Some(e.from.clone()), to: Some(e.to.clone()) })
            .collect();
        let mut out: BTreeMap<String, String> =
            ["file", "setting", "server", "scope", "bind"].iter().filter_map(|k| Some((k.to_string(), args.get(*k)?.clone()))).collect();
        out.insert("run".into(), new_id());
        out.insert("before".into(), sha(w.old.as_bytes()));
        out.insert("after".into(), sha(w.new.as_bytes()));
        let (summary, warnings) = if items.is_empty() {
            (format!("{who}: already safe"), Vec::new())
        } else {
            (
                format!("Change {who}'s settings file"),
                vec![
                    format!("Only {file} changes; the rest of it, comments included, stays as it is."),
                    "A copy of the file is kept in Al-Khandaq's protected folder; Undo puts back the exact bytes.".into(),
                    format!("Restart {} for the change to take effect.", w.tool_name),
                ],
            )
        };
        Ok(ActionPlan {
            action_id: FIX_ID.into(),
            args: out,
            summary,
            items,
            reboot_may_be_required: false,
            warnings,
            planned_at: UtcTimestamp::now(),
        })
    }

    fn apply(
        &self,
        _ctx: &CheckContext,
        plan: &ActionPlan,
        approved_by: &str,
        progress: &dyn Fn(Progress),
        _cancelled: &dyn Fn() -> bool,
    ) -> Result<ActionOutcome, CheckError> {
        let started_at = UtcTimestamp::now();
        let run = arg(&plan.args, "run")?;
        if !is_valid_id(run) {
            return Err(err("the plan has no valid run id"));
        }
        let w = self.work(&plan.args)?;
        if Some(&sha(w.old.as_bytes())) != plan.args.get("before") || Some(&sha(w.new.as_bytes())) != plan.args.get("after") {
            return Err(err("the file changed after the plan was made; plan the fix again"));
        }
        let file = arg(&plan.args, "file")?;
        let name = format!("{} ({}): {file}", w.tool_name, w.located.user);
        progress(Progress { current: name.clone(), done: 0, total: 1 });
        let mut items = Vec::new();
        if !w.edits.is_empty() {
            let mut backup = Backup {
                file: file.into(),
                user: w.located.user.clone(),
                tool: w.located.tool.clone(),
                before: w.old.clone(),
                after: sha(w.new.as_bytes()),
                at: started_at,
                failed: false,
            };
            // The copy first, on disk: no copy, no change.
            save(&self.backups, run, &backup)?;
            let detail = match (self.write)(Path::new(file), &w.located.owner, w.old.as_bytes(), w.new.as_bytes()) {
                Ok(()) => None,
                // Nothing changed in the end: no copy to keep, so a later edit is never undone over.
                Err(e @ (userfile::WriteError::Refused(_) | userfile::WriteError::Failed { restored: true, .. })) => {
                    let _ = std::fs::remove_file(self.backups.join(format!("{run}.json")));
                    Some(e.to_string())
                }
                // The file may be torn: the copy stays, and Undo restores it whatever the file holds.
                Err(e) => {
                    backup.failed = true;
                    let kept = save(&self.backups, run, &backup).map_or_else(|e| format!(" ({e})"), |()| String::new());
                    Some(format!(
                        "{e}. The old file is kept in Al-Khandaq's state folder (ai-fix-backups/{run}.json){kept}; Undo puts it back."
                    ))
                }
            };
            items.push(ItemOutcome { name, succeeded: detail.is_none(), detail });
        }
        Ok(ActionOutcome {
            action_id: FIX_ID.into(),
            status: ActionOutcome::status_from(&items),
            started_at,
            finished_at: UtcTimestamp::now(),
            items,
            reboot_required: false,
            approved_by: approved_by.into(),
        })
    }
}

/// Writes the backup and flushes it (and, on Unix, its folder) before the user's file is touched.
fn save(dir: &Path, run: &str, b: &Backup) -> Result<(), CheckError> {
    use std::io::Write;
    let fail = |p: &Path, e: std::io::Error| err(format!("{}: {e}", p.display()));
    std::fs::create_dir_all(dir).map_err(|e| fail(dir, e))?;
    let text = serde_json::to_string(b).map_err(|e| err(e.to_string()))?;
    let tmp = dir.join(format!("{run}.json.tmp"));
    let mut f = std::fs::File::create(&tmp).map_err(|e| fail(&tmp, e))?;
    f.write_all(text.as_bytes()).and_then(|()| f.sync_all()).map_err(|e| fail(&tmp, e))?;
    drop(f);
    std::fs::rename(&tmp, dir.join(format!("{run}.json"))).map_err(|e| fail(&tmp, e))?;
    #[cfg(unix)]
    std::fs::File::open(dir).and_then(|d| d.sync_all()).map_err(|e| fail(dir, e))?;
    Ok(())
}

/// Removes backups (and stray partial ones) older than [`KEEP_DAYS`].
fn prune(dir: &Path, now: std::time::SystemTime) {
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    let keep = std::time::Duration::from_secs(KEEP_DAYS * 24 * 3600);
    for e in entries.flatten() {
        let old = e
            .metadata()
            .ok()
            .filter(|m| m.is_file())
            .and_then(|m| m.modified().ok())
            .is_some_and(|t| now.duration_since(t).is_ok_and(|d| d > keep));
        if old && e.file_name().to_string_lossy().contains(".json") {
            let _ = std::fs::remove_file(e.path());
        }
    }
}

fn load(dir: &Path, run: &str) -> Result<Backup, CheckError> {
    if !is_valid_id(run) {
        return Err(err("not a fix run"));
    }
    let text = std::fs::read_to_string(dir.join(format!("{run}.json"))).map_err(|_| err("there is nothing to undo for this fix"))?;
    serde_json::from_str(&text).map_err(|e| err(e.to_string()))
}

impl AiFixUndo {
    fn with(backups: PathBuf, locate: Locate) -> Self {
        Self {
            meta: ActionMeta {
                id: UNDO_ID,
                title: "Undo the AI agent fix",
                domain: Domain::Software,
                targets: Targets::ALL,
                description: "Puts an AI tool's settings file back exactly as it was before Al-Khandaq's fix, if nothing changed it since (with force: also when the file no longer parses).",
                requires_admin: true,
                reversible: false,
            },
            backups,
            locate,
        }
    }

    /// The backup, the file's owner and its bytes now, if Undo may run.
    fn work(&self, args: &BTreeMap<String, String>) -> Result<(Backup, Owner, Vec<u8>), CheckError> {
        let b = load(&self.backups, arg(args, "run")?)?;
        let located = (self.locate)(Path::new(&b.file)).map_err(err)?;
        if located.user != b.user || located.tool != b.tool {
            return Err(err("the file no longer belongs to the same tool and user"));
        }
        let now = read_bytes(Path::new(&b.file), &located.owner)?;
        let force = args.get("force").is_some_and(|v| v == "true");
        if sha(&now) != b.after && !b.failed && !(force && !located.parses) {
            let hint = if located.parses { "" } else { " (it no longer parses: Undo with force puts the old file back)" };
            return Err(err(format!("{} changed after the fix; Undo would lose those changes, so it was left alone{hint}", b.file)));
        }
        Ok((b, located.owner, now))
    }
}

impl Action for AiFixUndo {
    fn meta(&self) -> &ActionMeta {
        &self.meta
    }

    fn plan(&self, _ctx: &CheckContext, args: &BTreeMap<String, String>) -> Result<ActionPlan, CheckError> {
        let (b, _, _) = self.work(args)?;
        let mut out = BTreeMap::from([("run".into(), arg(args, "run")?.into()), ("file".into(), b.file.clone())]);
        if let Some(f) = args.get("force") {
            out.insert("force".into(), f.clone());
        }
        let replaced = b.failed || out.contains_key("force");
        Ok(ActionPlan {
            action_id: UNDO_ID.into(),
            args: out,
            summary: format!("Put back {}", b.file),
            items: vec![PlanItem {
                name: b.file.clone(),
                from: Some("as Al-Khandaq's fix left it".into()),
                to: Some("as it was before the fix".into()),
            }],
            reboot_may_be_required: false,
            warnings: {
                let mut w = vec!["The risky setting or MCP server that was removed comes back.".to_string()];
                if replaced {
                    w.push(format!("Whatever {} holds now is replaced by the kept copy.", b.file));
                }
                w
            },
            planned_at: UtcTimestamp::now(),
        })
    }

    fn apply(
        &self,
        _ctx: &CheckContext,
        plan: &ActionPlan,
        approved_by: &str,
        progress: &dyn Fn(Progress),
        _cancelled: &dyn Fn() -> bool,
    ) -> Result<ActionOutcome, CheckError> {
        let started_at = UtcTimestamp::now();
        let (b, owner, now) = self.work(&plan.args)?;
        progress(Progress { current: b.file.clone(), done: 0, total: 1 });
        let written = userfile::write_checked(Path::new(&b.file), &owner, &now, b.before.as_bytes());
        if written.is_ok() {
            let _ = std::fs::remove_file(self.backups.join(format!("{}.json", arg(&plan.args, "run")?)));
        }
        let items = vec![ItemOutcome { name: b.file, succeeded: written.is_ok(), detail: written.err().map(|e| e.to_string()) }];
        Ok(ActionOutcome {
            action_id: UNDO_ID.into(),
            status: ActionOutcome::status_from(&items),
            started_at,
            finished_at: UtcTimestamp::now(),
            items,
            reboot_required: false,
            approved_by: approved_by.into(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Tmp(PathBuf);

    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn tmp(name: &str) -> Tmp {
        let d = std::env::temp_dir().join(format!("khandaq-ai-fix-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        Tmp(d)
    }

    /// The test process's own account, as the checks would name the home's owner.
    fn me(file: &Path) -> Owner {
        #[cfg(windows)]
        {
            let f = khandaq_core::safe::windows::open_no_follow(file, 0x0002_0000).unwrap();
            Owner::User(khandaq_core::safe::windows::owner_sid(&f).unwrap())
        }
        #[cfg(unix)]
        {
            Owner::User(std::os::unix::fs::MetadataExt::uid(&std::fs::metadata(file).unwrap()))
        }
    }

    fn located(tool: &str, format: Format, owner: Owner) -> Located {
        Located {
            tool: tool.into(),
            format,
            mcp_keys: vec!["mcpServers".into(), "mcp_servers".into()],
            user: "alex".into(),
            owner,
            parses: true,
        }
    }

    fn pair(dir: &Path, l: Located) -> (AiFix, AiFixUndo) {
        let (a, b) = (l.clone(), l);
        (
            AiFix::with(dir.join("backups"), Box::new(move |_| Ok(a.clone()))),
            AiFixUndo::with(dir.join("backups"), Box::new(move |_| Ok(b.clone()))),
        )
    }

    fn args(kv: &[(&str, &str)]) -> BTreeMap<String, String> {
        kv.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    fn ctx() -> CheckContext {
        CheckContext::detect()
    }

    fn run(a: &dyn Action, plan: &ActionPlan) -> ActionOutcome {
        a.apply(&ctx(), plan, "alex", &|_| {}, &|| false).unwrap()
    }

    #[test]
    fn plan_apply_and_undo_round_trip_the_exact_bytes() {
        let t = tmp("round");
        let file = t.0.join("settings.json");
        let before = "{\r\n  // keep\r\n  \"permissions\": { \"defaultMode\": \"bypassPermissions\", \"allow\": [\"Read\"] }\r\n}\r\n";
        std::fs::write(&file, before).unwrap();
        let (fix, undo) = pair(&t.0, located("claude-code", Format::Json, me(&file)));
        let f = file.display().to_string();
        let plan = fix.plan(&ctx(), &args(&[("file", &f), ("setting", "permissions.defaultMode"), ("run", "evil")])).unwrap();
        assert_eq!(plan.items.len(), 1);
        assert_eq!(plan.items[0].from.as_deref(), Some("bypassPermissions"));
        assert!(is_valid_id(&plan.args["run"]), "the agent picks the run id");
        assert_eq!(std::fs::read_to_string(&file).unwrap(), before, "planning changes nothing");
        let out = run(&fix, &plan);
        assert!(out.items.iter().all(|i| i.succeeded), "{out:?}");
        let fixed = std::fs::read_to_string(&file).unwrap();
        assert!(!fixed.contains("bypassPermissions") && fixed.contains("// keep") && fixed.contains("\"allow\": [\"Read\"]"), "{fixed}");
        // Now safe: a new plan has nothing to do.
        assert!(fix.plan(&ctx(), &args(&[("file", &f), ("setting", "permissions.defaultMode")])).unwrap().is_empty());
        let uplan = undo.plan(&ctx(), &args(&[("run", &plan.args["run"])])).unwrap();
        assert!(run(&undo, &uplan).items[0].succeeded);
        assert_eq!(std::fs::read(&file).unwrap(), before.as_bytes());
        assert!(undo.plan(&ctx(), &args(&[("run", &plan.args["run"])])).is_err(), "undone once");
    }

    #[test]
    fn mcp_server_removal_and_undo_refused_after_a_later_edit() {
        let t = tmp("mcp");
        let file = t.0.join("config.toml");
        std::fs::write(&file, "model = \"o\"\n\n[mcp_servers.fs]\ncommand = \"npx\"\n").unwrap();
        let (fix, undo) = pair(&t.0, located("codex", Format::Toml, me(&file)));
        let f = file.display().to_string();
        let plan = fix.plan(&ctx(), &args(&[("file", &f), ("server", "fs")])).unwrap();
        assert!(run(&fix, &plan).items[0].succeeded);
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "model = \"o\"\n\n[mcp_servers]\n");
        std::fs::write(&file, "model = \"p\"\n").unwrap();
        assert!(undo.plan(&ctx(), &args(&[("run", &plan.args["run"])])).unwrap_err().to_string().contains("changed after the fix"));
    }

    /// A write that leaves half of the new text and fails, as a full disk would.
    fn torn(path: &Path, _: &Owner, _: &[u8], new: &[u8]) -> Result<(), userfile::WriteError> {
        std::fs::write(path, &new[..new.len() / 2]).unwrap();
        Err(userfile::WriteError::Failed { error: std::io::Error::other("disk full"), restored: false })
    }

    #[test]
    fn a_torn_write_keeps_the_copy_and_undo_puts_it_back() {
        let t = tmp("torn");
        let file = t.0.join("settings.json");
        let before = r#"{"enableAllProjectMcpServers": true, "x": 1}"#;
        std::fs::write(&file, before).unwrap();
        let l = located("claude-code", Format::Json, me(&file));
        let (mut fix, undo) = pair(&t.0, l);
        fix.write = torn;
        let f = file.display().to_string();
        let plan = fix.plan(&ctx(), &args(&[("file", &f), ("setting", "enableAllProjectMcpServers")])).unwrap();
        let out = run(&fix, &plan);
        let run_id = &plan.args["run"];
        assert!(
            !out.items[0].succeeded && out.items[0].detail.as_deref().unwrap().contains(&format!("ai-fix-backups/{run_id}.json")),
            "{out:?}"
        );
        assert_ne!(std::fs::read_to_string(&file).unwrap(), before);
        // The file hashes to neither text, but the failed write lets Undo restore.
        let uplan = undo.plan(&ctx(), &args(&[("run", run_id)])).unwrap();
        assert!(uplan.warnings.iter().any(|w| w.contains("is replaced by the kept copy")), "{uplan:?}");
        assert!(run(&undo, &uplan).items[0].succeeded);
        assert_eq!(std::fs::read_to_string(&file).unwrap(), before);
    }

    /// A write that fails part-way and puts the old text back.
    fn restored(_: &Path, _: &Owner, _: &[u8], _: &[u8]) -> Result<(), userfile::WriteError> {
        Err(userfile::WriteError::Failed { error: std::io::Error::other("disk full"), restored: true })
    }

    #[test]
    fn a_failed_write_that_put_the_old_text_back_leaves_nothing_to_undo() {
        let t = tmp("restored");
        let file = t.0.join("settings.json");
        std::fs::write(&file, r#"{"enableAllProjectMcpServers": true}"#).unwrap();
        let (mut fix, undo) = pair(&t.0, located("claude-code", Format::Json, me(&file)));
        fix.write = restored;
        let f = file.display().to_string();
        let plan = fix.plan(&ctx(), &args(&[("file", &f), ("setting", "enableAllProjectMcpServers")])).unwrap();
        let out = run(&fix, &plan);
        assert!(!out.items[0].succeeded && out.items[0].detail.as_deref().unwrap().contains("put back"), "{out:?}");
        // A later edit by the user is never overwritten by an Undo.
        std::fs::write(&file, r#"{"model": "x"}"#).unwrap();
        assert!(undo.plan(&ctx(), &args(&[("run", &plan.args["run"])])).unwrap_err().to_string().contains("nothing to undo"));
    }

    #[test]
    fn undo_with_force_restores_a_file_that_no_longer_parses() {
        let t = tmp("force");
        let file = t.0.join("settings.json");
        let before = r#"{"enableAllProjectMcpServers": true}"#;
        std::fs::write(&file, before).unwrap();
        let (fix, _) = pair(&t.0, located("claude-code", Format::Json, me(&file)));
        let f = file.display().to_string();
        let plan = fix.plan(&ctx(), &args(&[("file", &f), ("setting", "enableAllProjectMcpServers")])).unwrap();
        assert!(run(&fix, &plan).items[0].succeeded);
        // A crash mid-write: the file is torn and no longer parses.
        std::fs::write(&file, "{\"ena").unwrap();
        let mut l = located("claude-code", Format::Json, me(&file));
        l.parses = false;
        let (_, undo) = pair(&t.0, l);
        let run_id = &plan.args["run"];
        assert!(undo.plan(&ctx(), &args(&[("run", run_id)])).unwrap_err().to_string().contains("with force"));
        let uplan = undo.plan(&ctx(), &args(&[("run", run_id), ("force", "true")])).unwrap();
        assert_eq!(uplan.args["force"], "true");
        assert!(run(&undo, &uplan).items[0].succeeded);
        assert_eq!(std::fs::read_to_string(&file).unwrap(), before);
    }

    #[test]
    fn old_backups_are_pruned() {
        let t = tmp("prune");
        std::fs::write(t.0.join("a.json"), "{}").unwrap();
        prune(&t.0, std::time::SystemTime::now());
        assert!(t.0.join("a.json").exists());
        prune(&t.0, std::time::SystemTime::now() + std::time::Duration::from_secs((KEEP_DAYS + 1) * 24 * 3600));
        assert!(!t.0.join("a.json").exists());
    }

    #[test]
    fn apply_refuses_a_file_changed_since_the_plan() {
        let t = tmp("stale");
        let file = t.0.join("settings.json");
        std::fs::write(&file, r#"{"enableAllProjectMcpServers": true}"#).unwrap();
        let (fix, _) = pair(&t.0, located("claude-code", Format::Json, me(&file)));
        let f = file.display().to_string();
        let plan = fix.plan(&ctx(), &args(&[("file", &f), ("setting", "enableAllProjectMcpServers")])).unwrap();
        std::fs::write(&file, r#"{"enableAllProjectMcpServers": true, "x": 1}"#).unwrap();
        assert!(fix.apply(&ctx(), &plan, "alex", &|_| {}, &|| false).is_err());
        assert!(!t.0.join("backups").join(format!("{}.json", plan.args["run"])).exists());
    }

    #[test]
    fn malformed_machine_wide_and_linked_files_are_refused() {
        let t = tmp("refuse");
        let file = t.0.join("settings.json");
        std::fs::write(&file, "{\"permissions\": {").unwrap();
        let mine = me(&file);
        let f = file.display().to_string();
        let a = args(&[("file", &f), ("setting", "permissions.defaultMode")]);
        let (fix, _) = pair(&t.0, located("claude-code", Format::Json, mine.clone()));
        assert!(fix.plan(&ctx(), &a).unwrap_err().to_string().contains("does not parse"));
        std::fs::write(&file, r#"{"permissions": {"defaultMode": "bypassPermissions"}}"#).unwrap();
        let (fix, _) = pair(&t.0, located("claude-code", Format::Json, Owner::Machine));
        assert!(fix.plan(&ctx(), &a).unwrap_err().to_string().contains("machine-wide"));
        // A link on the way to the file.
        let link = t.0.join("link");
        #[cfg(windows)]
        {
            std::fs::create_dir(&link).unwrap();
            khandaq_core::safe::windows::set_mount_point(&link, &t.0).unwrap();
        }
        #[cfg(unix)]
        std::os::unix::fs::symlink(&t.0, &link).unwrap();
        let (fix, _) = pair(&t.0, located("claude-code", Format::Json, mine.clone()));
        let via = link.join("settings.json").display().to_string();
        #[cfg(windows)]
        assert!(fix.plan(&ctx(), &args(&[("file", &via), ("setting", "permissions.defaultMode")])).is_err());
        // Unix follows links higher up (the owner check still holds); the last name must not be one.
        #[cfg(unix)]
        {
            let _ = via;
            std::os::unix::fs::symlink(&file, t.0.join("s.json")).unwrap();
            let s = t.0.join("s.json").display().to_string();
            assert!(fix.plan(&ctx(), &args(&[("file", &s), ("setting", "permissions.defaultMode")])).is_err());
        }
        // Not a known file at all.
        let fix = AiFix::with(t.0.join("backups"), Box::new(|_| Err("not a settings file".into())));
        assert!(fix.plan(&ctx(), &a).is_err());
        #[cfg(windows)]
        let _ = std::fs::remove_dir(&link);
    }
}
