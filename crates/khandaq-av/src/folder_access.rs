//! Windows' Controlled folder access and Al-Khandaq.
//!
//! With it on, Windows stops programs it does not know from writing to
//! Documents, Pictures and other protected folders, this agent included:
//! no canary can be placed there, and an infected file there cannot be
//! moved to quarantine.
//!
//! - One refused write is remembered with the settings it happened under
//!   ([`settings`]), across restarts, and not tried again until they change:
//!   every try is a "blocked" notice on the person's screen.
//! - `av.folder_access` says so in plain words, and offers
//!   `av.folder_access.allow`: this one program added to Windows' allowed
//!   list, only after approval. What it added is recorded, and
//!   `av.folder_access.undo` removes that and never an entry a person made.
//!   Nothing here or in the installer changes that list on its own.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use khandaq_core::{
    Action, ActionMeta, ActionOutcome, ActionPlan, Check, CheckContext, CheckError, CheckMeta, Domain, Finding, FixRef, ItemOutcome,
    PlanItem, Progress, Severity, Targets, Tier,
};
use khandaq_time::UtcTimestamp;

use crate::behaviour::canary::{Canary, State};
use crate::behaviour::store;

pub const ALLOW: &str = "av.folder_access.allow";
pub const UNDO: &str = "av.folder_access.undo";

/// A fingerprint of the settings that decide whether Windows lets this
/// version write to protected folders; `None` when it blocks no file changes.
/// `mode` is `EnableControlledFolderAccess` (1 blocks; 2 to 4 only audit or
/// guard disk sectors).
fn fingerprint(mode: Option<u32>, allowed: &[String]) -> Option<String> {
    if mode != Some(1) {
        return None;
    }
    let mut list: Vec<String> = allowed.iter().map(|a| a.to_lowercase()).collect();
    list.sort();
    list.dedup();
    // Hashed: the status file is shown to every user, and the list names other programs.
    Some(crate::engine::sha256_hex(format!("{}\n{}", env!("CARGO_PKG_VERSION"), list.join("\n")).as_bytes()))
}

/// [`fingerprint`] of this computer now.
pub fn settings() -> Option<String> {
    let (mode, allowed) = live();
    fingerprint(mode, &allowed)
}

/// The mode (a policy wins) and every allowed program.
#[cfg(windows)]
fn live() -> (Option<u32>, Vec<String>) {
    use winreg::RegKey;
    use winreg::enums::HKEY_LOCAL_MACHINE;
    let (mut mode, mut allowed) = (None, Vec::new());
    for root in [r"SOFTWARE\Policies\Microsoft\Windows Defender", r"SOFTWARE\Microsoft\Windows Defender"] {
        let key = format!(r"{root}\Windows Defender Exploit Guard\Controlled Folder Access");
        let Ok(k) = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey(key) else { continue };
        mode = mode.or_else(|| k.get_value::<u32, _>("EnableControlledFolderAccess").ok());
        if let Ok(list) = k.open_subkey("AllowedApplications") {
            allowed.extend(list.enum_values().filter_map(Result::ok).map(|(name, _)| name));
        }
    }
    (mode, allowed)
}

#[cfg(not(windows))]
fn live() -> (Option<u32>, Vec<String>) {
    (None, Vec::new())
}

/// The folders Windows kept a canary out of.
fn blocked_folders(canaries: &[Canary]) -> Vec<String> {
    let mut out: Vec<String> =
        canaries.iter().filter(|c| c.state == State::Blocked).filter_map(|c| c.path.parent()).map(|p| p.display().to_string()).collect();
    out.sort();
    out.dedup();
    out
}

/// `av.folder_access` from the last behaviour status. `on`: Controlled folder access blocks now.
pub fn evaluate(meta: &CheckMeta, status: &store::Status, on: bool) -> Finding {
    if !on {
        return meta
            .not_applicable("Controlled folder access is not blocking file changes on this computer")
            .key("sum.av.folder_access.off", &[]);
    }
    let folders = blocked_folders(&status.canaries);
    if folders.is_empty() {
        return meta.pass("Windows has not blocked Al-Khandaq from your protected folders").key("sum.av.folder_access.ok", &[]);
    }
    let list = folders.join(", ");
    meta.warn(format!("Windows blocked Al-Khandaq from protecting these folders against ransomware: {list}"))
        .key("sum.av.folder_access.blocked", &[("folders", &list)])
        .evidence("folders", &list)
        .remediation("Controlled folder access in Windows Security does not know Al-Khandaq yet. Allow it to turn full protection back on.")
        .fix(FixRef::new(ALLOW))
        .remedy_with(Tier::Auto, "rem.av.folder_access", &[], |r| r.fix(FixRef::new(ALLOW)).open("defender_virus"))
}

pub struct FolderAccess {
    meta: CheckMeta,
}

impl FolderAccess {
    pub fn new() -> Self {
        Self {
            meta: CheckMeta {
                id: "av.folder_access",
                title: "Windows lets Al-Khandaq protect your folders",
                domain: Domain::Software,
                targets: Targets::WINDOWS,
                severity: Severity::Medium,
                description: "Whether Controlled folder access keeps Al-Khandaq from placing its ransomware canaries in, and removing infected files from, Documents, Pictures and other protected folders.",
                requires_admin: true,
                interval: Duration::from_secs(3600),
            },
        }
    }
}

impl Default for FolderAccess {
    fn default() -> Self {
        Self::new()
    }
}

impl Check for FolderAccess {
    fn meta(&self) -> &CheckMeta {
        &self.meta
    }

    fn run(&self, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        Ok(vec![evaluate(&self.meta, &store::load_status(), settings().is_some())])
    }
}

/// `av.folder_access.allow` and its undo.
pub struct AllowAgent {
    meta: ActionMeta,
    add: bool,
}

impl AllowAgent {
    pub fn allow() -> Self {
        Self {
            add: true,
            meta: ActionMeta {
                id: ALLOW,
                title: "Allow Al-Khandaq in Controlled folder access",
                domain: Domain::Software,
                targets: Targets::WINDOWS,
                description: "Adds Al-Khandaq's service program, and nothing else, to the programs Controlled folder access lets change protected folders. Undo with av.folder_access.undo.",
                requires_admin: true,
                reversible: true,
            },
        }
    }

    pub fn undo() -> Self {
        Self {
            add: false,
            meta: ActionMeta {
                id: UNDO,
                title: "Stop allowing Al-Khandaq in Controlled folder access",
                domain: Domain::Software,
                targets: Targets::WINDOWS,
                description: "Removes Al-Khandaq's service program from the programs Controlled folder access lets change protected folders.",
                requires_admin: true,
                reversible: true,
            },
        }
    }
}

/// What approving permits, shown with the plan.
fn what_it_means(add: bool) -> &'static str {
    if add {
        "This program, and no other, may then change and delete files in every folder Controlled folder access protects. Al-Khandaq uses that to place its hidden canary files and to quarantine infected files. Controlled folder access stays on for all other programs."
    } else {
        "Al-Khandaq can then no longer place missing canary files in, or quarantine infected files from, the folders Controlled folder access protects."
    }
}

/// The PowerShell command for `exe`.
fn command(exe: &Path, add: bool) -> String {
    let verb = if add { "Add" } else { "Remove" };
    format!("{verb}-MpPreference -ControlledFolderAccessAllowedApplications '{}'", exe.display().to_string().replace('\'', "''"))
}

/// The running agent, only from a folder administrators alone can change:
/// allowing a program anyone can replace would let ransomware use its place.
fn agent() -> Result<PathBuf, CheckError> {
    let exe = std::env::current_exe().map_err(|e| CheckError::Other(e.to_string()))?;
    #[cfg(windows)]
    khandaq_core::safe::windows::admin_only_file(&exe).map_err(CheckError::Other)?;
    Ok(exe)
}

fn listed(exe: &Path, allowed: &[String]) -> bool {
    allowed.iter().any(|a| a.eq_ignore_ascii_case(&exe.display().to_string()))
}

/// The entry this action added, as a path in a file of its own.
fn record_path() -> PathBuf {
    crate::config::data_dir().join("folder-access-allowed.txt")
}

fn recorded() -> Option<String> {
    // path-ok: the agent's own state file.
    std::fs::read_to_string(record_path()).ok()
}

fn forget() {
    // path-ok: the agent's own state file.
    let _ = std::fs::remove_file(record_path());
}

/// Whether undo may remove `exe`: only what `allow` recorded.
/// shortcut: an entry removed and added again by hand still counts as ours, if that ever matters compare the list at each check.
fn may_undo(record: Option<&str>, exe: &Path) -> Result<(), String> {
    match record {
        Some(r) if r.trim().eq_ignore_ascii_case(&exe.display().to_string()) => Ok(()),
        _ => Err(format!("Al-Khandaq did not add itself to this list, so it will not remove the entry. {}", by_hand(exe, false))),
    }
}

/// The same change in Windows Security.
fn by_hand(exe: &Path, add: bool) -> String {
    let last = if add { "add" } else { "remove" };
    format!(
        "To do it by hand: open Windows Security, Virus & threat protection, Manage ransomware protection, Allow an app through Controlled folder access, and {last} {}. If your organisation manages this computer, ask its administrator.",
        exe.display()
    )
}

/// What to report once the command ran: `is_listed` is the list read back,
/// as Windows reports success even when it ignored the change.
fn result_of(exe: &Path, add: bool, ran: Result<(), String>, is_listed: bool) -> (bool, String) {
    match ran {
        Ok(()) if is_listed == add => (true, if add { "allowed" } else { "not allowed" }.into()),
        Ok(()) => (false, format!("Windows refused the change: Tamper Protection or a policy controls this list. {}", by_hand(exe, add))),
        Err(e) => (false, format!("Windows refused the change ({e}). {}", by_hand(exe, add))),
    }
}

impl Action for AllowAgent {
    fn meta(&self) -> &ActionMeta {
        &self.meta
    }

    fn plan(&self, _ctx: &CheckContext, args: &BTreeMap<String, String>) -> Result<ActionPlan, CheckError> {
        let exe = agent()?;
        if !self.add {
            may_undo(recorded().as_deref(), &exe).map_err(CheckError::Other)?;
        }
        let (from, to) = if self.add { ("not allowed", "allowed") } else { ("allowed", "not allowed") };
        let already = listed(&exe, &live().1) == self.add;
        Ok(ActionPlan {
            action_id: self.meta.id.into(),
            args: args.clone(),
            summary: format!("{}: {}", self.meta.title, exe.display()),
            items: vec![PlanItem {
                name: exe.display().to_string(),
                from: Some(if already { to } else { from }.into()),
                to: Some(to.into()),
            }],
            reboot_may_be_required: false,
            warnings: vec![what_it_means(self.add).into()],
            planned_at: UtcTimestamp::now(),
        })
    }

    fn apply(
        &self,
        _ctx: &CheckContext,
        _plan: &ActionPlan,
        approved_by: &str,
        _p: &dyn Fn(Progress),
        _c: &dyn Fn() -> bool,
    ) -> Result<ActionOutcome, CheckError> {
        let started = UtcTimestamp::now();
        // The running agent again, never a path from the plan.
        let exe = agent()?;
        let (succeeded, detail) = if self.add && listed(&exe, &live().1) {
            // Someone else's entry: not recorded, so undo leaves it alone.
            (true, "already allowed".into())
        } else {
            if self.add {
                // Before the change: an entry nobody recorded could not be undone.
                // path-ok: the agent's own state file.
                std::fs::write(record_path(), exe.display().to_string()).map_err(|e| CheckError::Other(e.to_string()))?;
            } else {
                may_undo(recorded().as_deref(), &exe).map_err(CheckError::Other)?;
            }
            let ran = crate::defender::live::powershell(&["-NoProfile", "-NonInteractive", "-Command", &command(&exe, self.add)]);
            let is_listed = listed(&exe, &live().1);
            if !is_listed {
                forget();
            }
            result_of(&exe, self.add, ran, is_listed)
        };
        let item = ItemOutcome { name: exe.display().to_string(), succeeded, detail: Some(detail) };
        Ok(crate::behaviour::respond::finish(&self.meta, started, approved_by, vec![item]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use khandaq_core::Status;

    #[test]
    fn only_block_mode_counts_and_any_change_to_the_list_is_seen() {
        let list = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        for mode in [None, Some(0), Some(2), Some(3), Some(4)] {
            assert_eq!(fingerprint(mode, &[]), None, "{mode:?}");
        }
        let none = fingerprint(Some(1), &[]);
        assert!(none.is_some());
        let two = fingerprint(Some(1), &list(&[r"C:\A.exe", r"C:\b.exe"]));
        assert_ne!(two, none);
        assert_eq!(two, fingerprint(Some(1), &list(&[r"c:\B.exe", r"C:\a.exe"])), "order and case do not matter");
    }

    #[test]
    fn a_block_is_said_plainly_with_the_folders_and_the_fix() {
        let c = |p: &str, state| Canary { path: PathBuf::from(p), sha256: String::new(), state };
        let meta = FolderAccess::new().meta;
        let mut st = store::Status { canaries: vec![c("/home/a/Desktop/x", State::Ok)], ..Default::default() };
        assert_eq!(evaluate(&meta, &st, true).status, Status::Pass);
        st.canaries.extend([c("/home/a/Documents/x", State::Blocked), c("/home/a/Documents/y", State::Blocked)]);
        let f = evaluate(&meta, &st, true);
        assert_eq!(f.status, Status::Warn);
        assert!(f.evidence["folders"].ends_with("Documents") && !f.evidence["folders"].contains(','), "{:?}", f.evidence);
        assert_eq!(f.remedy.as_ref().and_then(|r| r.first_fix()).map(|x| x.action_id.as_str()), Some(ALLOW));
        assert!(!evaluate(&meta, &st, false).is_problem(), "turned off since");
    }

    #[test]
    fn undo_removes_only_what_allow_recorded() {
        let exe = Path::new("/opt/khandaq-agent");
        assert!(may_undo(Some("/opt/Khandaq-Agent\n"), exe).is_ok());
        for other in [None, Some(""), Some("/opt/other")] {
            let e = may_undo(other, exe).unwrap_err();
            assert!(e.contains("did not add itself") && e.contains("remove /opt/khandaq-agent"), "{e}");
        }
    }

    #[test]
    fn a_refusal_is_said_plainly_with_the_steps_by_hand() {
        let exe = Path::new("/opt/khandaq-agent");
        assert_eq!(result_of(exe, true, Ok(()), true), (true, "allowed".into()));
        assert_eq!(result_of(exe, false, Ok(()), false), (true, "not allowed".into()));
        // Success reported, nothing changed; and an error from Windows.
        for (ran, why) in [(Ok(()), "Tamper Protection or a policy"), (Err("0x800106ba".to_string()), "0x800106ba")] {
            let (ok, text) = result_of(exe, true, ran, false);
            assert!(!ok && text.contains(why) && text.contains("Allow an app through") && text.contains("/opt/khandaq-agent"), "{text}");
        }
    }

    #[test]
    fn the_command_quotes_the_path() {
        assert_eq!(
            command(Path::new("C:/It's/a.exe"), true),
            "Add-MpPreference -ControlledFolderAccessAllowedApplications 'C:/It''s/a.exe'"
        );
        assert!(command(Path::new("x"), false).starts_with("Remove-MpPreference "));
    }
}
