//! `sw.package.upgrade` on Windows: app upgrades through winget.
//!
//! The listing is read with [`khandaq_core::winget`], which needs no English
//! and sets shortened ids apart. Upgrades name the exact id, source and
//! version that were planned, and winget's exit code decides the result
//! (restart-required codes are successes, "nothing to do" is not a failure).
//!
//! As SYSTEM (the service) only machine-wide installs are listed and
//! upgraded; per-user installs belong to someone's profile and are updated by
//! the per-user helper running in that person's session ([`Scope::User`]).

use std::path::PathBuf;
use std::process::Command;
use std::time::Duration;

use khandaq_core::updates::ItemState;
use khandaq_core::winget::{self as table, Exit, RawList, Table, Upgrade};

use crate::cmd::{self, Output, RunError};
use crate::update::{Installed, Scope, Source, Update};

/// A cold winget refreshes its source cache first (about 23 s on a fast
/// link). `os.update.pending` lists winget while it searches Windows Update,
/// so both fit its own runner limit ([`crate::check::CHECK_TIMEOUT`]) and a
/// slow winget gives this check's own error rather than "took too long".
pub(crate) const LIST_TIMEOUT: Duration = Duration::from_secs(35);
/// Planning runs in the background (the app polls it), so it can wait much
/// longer than a scan: a SYSTEM winget that has not used its source for a
/// while downloads the source index first, and a plan that fails after 35 s
/// leaves nothing to approve.
pub(crate) const PLAN_LIST_TIMEOUT: Duration = Duration::from_secs(150);
/// A listing this recent is planned from as it is (no winget call).
const FRESH_FOR_PLAN: Duration = Duration::from_secs(10 * 60);
/// Refreshing the source index in the background after a timeout.
const WARM_TIMEOUT: Duration = Duration::from_secs(10 * 60);
/// Large installers (Visual Studio, CUDA) take a long time.
const UPGRADE_TIMEOUT: Duration = Duration::from_secs(45 * 60);

/// The listing arguments for `scope`; `None` lists both (a person's own
/// command line).
pub fn list_args(scope: Option<Scope>) -> Vec<&'static str> {
    let mut args = table::LIST_ARGS.to_vec();
    match scope {
        Some(Scope::Machine) => args.extend(["--scope", "machine"]),
        Some(Scope::User) => args.extend(["--scope", "user"]),
        None => {}
    }
    args
}

/// Arguments for upgrading one package to exactly the planned version.
pub fn upgrade_args(id: &str, version: Option<&str>, scope: Option<Scope>) -> Vec<String> {
    let mut args: Vec<String> = ["upgrade", "--id", id, "--exact", "--source", "winget"].map(String::from).to_vec();
    if let Some(v) = version {
        args.extend(["--version".into(), v.into()]);
    }
    args.extend(
        [
            "--silent",
            "--include-unknown",
            "--accept-package-agreements",
            "--accept-source-agreements",
            "--disable-interactivity",
            "--nowarn",
        ]
        .map(String::from),
    );
    match scope {
        Some(Scope::Machine) => args.extend(["--scope".into(), "machine".into()]),
        Some(Scope::User) => args.extend(["--scope".into(), "user".into()]),
        None => {}
    }
    args
}

/// First number of a dotted version, if both sides have one.
fn major(v: &str) -> Option<u64> {
    v.trim_start_matches(['<', ' ', 'v']).split(['.', '-', '+']).next()?.parse().ok()
}

/// The board's "NEW MAJOR" tag: the major version changes.
pub fn is_new_major(installed: &str, available: &str) -> bool {
    matches!((major(installed), major(available)), (Some(a), Some(b)) if b > a)
}

/// A listed upgrade as an [`Update`] for `scope`.
pub fn to_update(u: &Upgrade, scope: Scope) -> Update {
    let from = match u.installed.as_str() {
        "" | "Unknown" => None,
        // "< 2026.3.1": some version older than that.
        v if v.starts_with('<') => None,
        v => Some(v.to_string()),
    };
    Update {
        source: Source::Winget,
        name: u.name.clone(),
        key: u.id.clone(),
        from,
        to: Some(u.available.clone()),
        kb: None,
        security: false,
        reboot: false,
        definitions: false,
        size_bytes: None,
        scope,
    }
}

/// The signature-checked `winget.exe` of App Installer under
/// `%ProgramFiles%\WindowsApps`. A bare `winget` would be looked up through
/// `PATH`, where any user-writable folder could plant one that runs as SYSTEM.
fn winget_exe() -> Result<PathBuf, RunError> {
    #[cfg(windows)]
    return match khandaq_core::safe::windows::winget_path() {
        Ok(Some(exe)) => Ok(exe),
        Ok(None) => Err(RunError::NotFound("winget".into())),
        Err(e) => Err(RunError::Failed(format!("refusing to run winget: {e}"))),
    };
    #[cfg(not(windows))]
    Err(RunError::NotFound("winget".into()))
}

/// The scope this process lists and upgrades: machine-wide as SYSTEM,
/// otherwise both.
pub fn own_scope() -> Option<Scope> {
    #[cfg(windows)]
    if khandaq_core::safe::windows::is_local_system() {
        return Some(Scope::Machine);
    }
    None
}

/// One listing run for `scope`; `Ok(None)` when winget is missing.
pub fn list(scope: Option<Scope>) -> table::Listing {
    run_list(list_args(scope), LIST_TIMEOUT)
}

fn run_list(args: Vec<&str>, timeout: Duration) -> table::Listing {
    let exe = match winget_exe() {
        Ok(exe) => exe,
        Err(RunError::NotFound(_)) => return Ok(None),
        Err(e) => return Err(e.to_string()),
    };
    let mut command = Command::new(exe);
    command.args(args);
    let wait = table::wait_for(table::last_good_key(own_scope() == Some(Scope::Machine)), timeout);
    match cmd::run_command(command, wait) {
        Ok(out) => Ok(Some(RawList::new(out.code, out.stdout))),
        Err(RunError::NotFound(_)) => Ok(None),
        Err(e @ RunError::TimedOut(..)) => {
            // Killing a winget that is still downloading its source index means it
            // never finishes: let one finish quietly so the next listing is fast.
            warm_source();
            Err(e.to_string())
        }
        Err(e) => Err(e.to_string()),
    }
}

/// Refreshes winget's source index in the background, one at a time.
fn warm_source() {
    use std::sync::atomic::{AtomicBool, Ordering};
    static RUNNING: AtomicBool = AtomicBool::new(false);
    if cfg!(not(windows)) || RUNNING.swap(true, Ordering::SeqCst) {
        return;
    }
    let spawned = std::thread::Builder::new().name("winget source update".into()).spawn(|| {
        if let Ok(exe) = winget_exe() {
            let mut command = Command::new(exe);
            command.args(["source", "update", "--name", "winget", "--disable-interactivity"]);
            match cmd::run_command(command, WARM_TIMEOUT) {
                Ok(out) => tracing::info!(code = ?out.code, "winget source refreshed after a slow listing"),
                Err(e) => tracing::warn!(error = %e, "could not refresh winget's source"),
            }
        }
        RUNNING.store(false, Ordering::SeqCst);
    });
    if spawned.is_err() {
        RUNNING.store(false, Ordering::SeqCst);
    }
}

/// The listing for planning an upgrade of `only` (winget ids; empty for
/// everything): a listing read in the last few minutes as it is, else winget
/// asked with the long planning limit (for one id, just that id), else the
/// last good listing marked with its age. `Ok(None)` when winget is missing.
pub fn pending_for_plan(only: &[String]) -> Result<Option<Table>, String> {
    let scope = own_scope();
    let key = table::last_good_key(scope == Some(Scope::Machine));
    let listing = match only {
        [id] if khandaq_core::safe::ids::winget_id(id) => targeted(key, id, scope),
        _ => table::for_planning(key, FRESH_FOR_PLAN, || run_list(list_args(scope), PLAN_LIST_TIMEOUT)),
    };
    listing?.map(|raw| table::read(&raw)).transpose()
}

/// One package's upgrade listing. Not remembered as the full list.
fn targeted(key: &str, id: &str, scope: Option<Scope>) -> table::Listing {
    if let Some((mut raw, age)) = khandaq_core::lastgood::load::<RawList>(key, FRESH_FOR_PLAN) {
        (raw.stale_secs, raw.stale_why) = (Some(age.as_secs()), None);
        return Ok(Some(raw));
    }
    let mut args = vec![
        "upgrade",
        "--id",
        id,
        "--exact",
        "--source",
        "winget",
        "--include-unknown",
        "--accept-source-agreements",
        "--disable-interactivity",
        "--nowarn",
    ];
    match scope {
        Some(Scope::Machine) => args.extend(["--scope", "machine"]),
        Some(Scope::User) => args.extend(["--scope", "user"]),
        None => {}
    }
    match run_list(args, PLAN_LIST_TIMEOUT) {
        Ok(Some(raw)) if table::read(&raw).is_ok() => Ok(Some(raw)),
        failed => {
            let why = match &failed {
                Err(e) => e.clone(),
                Ok(Some(raw)) => table::read(raw).err().unwrap_or_default(),
                Ok(None) => return failed,
            };
            match khandaq_core::lastgood::load::<RawList>(key, table::LAST_GOOD_MAX_AGE) {
                Some((mut raw, age)) => {
                    (raw.stale_secs, raw.stale_why) = (Some(age.as_secs()), Some(why));
                    Ok(Some(raw))
                }
                None if failed.is_err() => failed,
                None => Err(why),
            }
        }
    }
}

/// Read-only: lists available upgrades for this process's scope, once per
/// scan (shared with `sw.winget.upgrades`). `Ok(None)` when winget is missing.
pub fn pending() -> Result<Option<Table>, String> {
    let listing = khandaq_core::runner::shared(table::SHARED_KEY, || {
        let scope = own_scope();
        table::remember(table::last_good_key(scope == Some(Scope::Machine)), list(scope))
    })?;
    listing.map(|raw| table::read(&raw)).transpose()
}

/// Per-user listing for the helper in a person's session (never shared:
/// it is not the service's list).
pub fn pending_for_user() -> Result<Option<Table>, String> {
    list(Some(Scope::User))?.map(|raw| table::read(&raw)).transpose()
}

/// What one progress line says: a download with sizes ("40.0 MB / 98.2 MB")
/// or a percentage ("45%"). Words are not read, so any language works.
pub fn progress_of(line: &str) -> Option<(ItemState, Option<u8>)> {
    let numbers = |s: &str| -> Option<f64> {
        let n: String = s.chars().filter(|c| c.is_ascii_digit() || *c == '.' || *c == ',').collect();
        n.replace(',', ".").parse().ok()
    };
    if let Some((a, b)) = line.split_once(" / ") {
        let done = numbers(a.rsplit(['█', '▒']).next().unwrap_or(a).split_whitespace().next()?)?;
        let total = numbers(b.split_whitespace().next()?)?;
        if total > 0.0 {
            return Some((ItemState::Downloading, Some(((done / total) * 100.0).clamp(0.0, 100.0) as u8)));
        }
    }
    let last = line.split_whitespace().last()?;
    let pct = last.strip_suffix('%').and_then(numbers)?;
    Some((ItemState::Installing, Some(pct.clamp(0.0, 100.0) as u8)))
}

/// The result of one upgrade from winget's exit code.
pub fn result_of(out: &Output) -> Installed {
    let Some(code) = out.code else {
        return Installed::failed(format!("winget was stopped: {}", out.tail(2)));
    };
    let (kind, words) = table::exit(code);
    let hex = format!("0x{:08X}", code as u32);
    match kind {
        Exit::Installed => Installed { succeeded: true, detail: words, reboot_required: false },
        Exit::InstalledRestartNeeded => Installed { succeeded: true, detail: words, reboot_required: true },
        Exit::NothingToDo => Installed { succeeded: true, detail: words, reboot_required: false },
        Exit::Failed => {
            let said = out.tail(1);
            Installed::failed(if said.is_empty() { format!("{words} ({hex})") } else { format!("{words} ({hex}): {said}") })
        }
    }
}

/// Upgrades one package by exact id to the planned version, reporting
/// download and install progress through `stage`.
pub fn upgrade(update: &Update, stage: &dyn Fn(ItemState, Option<u8>)) -> Installed {
    if !khandaq_core::safe::ids::winget_id(&update.key) {
        return Installed::failed(format!("{:?} is not a valid winget package id", update.key));
    }
    let version = update.to.as_deref().filter(|v| !v.is_empty() && !v.contains('…') && !v.starts_with('-'));
    let scope = match (update.scope, own_scope()) {
        (Scope::User, Some(Scope::Machine)) => {
            return Installed::failed("installed for one person only; update it from that person's account");
        }
        (scope, _) => Some(scope),
    };
    let exe = match winget_exe() {
        Ok(exe) => exe,
        Err(e) => return Installed::failed(e.to_string()),
    };
    let mut command = Command::new(exe);
    command.args(upgrade_args(&update.key, version, scope));
    let mut downloaded = false;
    let mut on_line = |line: &str| match progress_of(line) {
        Some((state, pct)) => {
            downloaded |= state == ItemState::Downloading && pct == Some(100);
            stage(state, pct);
        }
        // Any other line after the download: the installer is running.
        None if downloaded && !cmd::is_spinner(line) => stage(ItemState::Installing, None),
        None => {}
    };
    match cmd::run_streaming(command, UPGRADE_TIMEOUT, &mut on_line) {
        Ok(out) => result_of(&out),
        Err(e) => Installed::failed(e.to_string()),
    }
}

/// Executable names an app runs as, for "close it first" warnings. Known
/// suites first; otherwise the last part of the id (`Mozilla.Firefox` → firefox).
pub fn process_names(id: &str) -> Vec<String> {
    const KNOWN: &[(&str, &[&str])] = &[
        ("Microsoft.Office", &["excel", "winword", "powerpnt", "outlook", "onenote", "msaccess"]),
        ("Microsoft.Edge", &["msedge"]),
        ("Google.Chrome", &["chrome"]),
        ("Microsoft.Teams", &["ms-teams", "teams"]),
        ("Microsoft.Outlook", &["olk"]),
        ("Microsoft.OneDrive", &["onedrive"]),
        ("Microsoft.VisualStudioCode", &["code"]),
        ("Microsoft.VisualStudioCode.Insiders", &["code - insiders"]),
        ("Microsoft.WindowsTerminal", &["windowsterminal"]),
        ("Docker.DockerDesktop", &["docker desktop"]),
        ("Anysphere.Cursor", &["cursor"]),
        ("Tonec.InternetDownloadManager", &["idman"]),
        ("OpenAI.ChatGPT", &["chatgpt"]),
        ("OpenJS.NodeJS", &["node"]),
        ("OpenJS.NodeJS.LTS", &["node"]),
        ("Git.Git", &["git", "git-bash"]),
        ("TeamViewer.TeamViewer", &["teamviewer"]),
        ("Ollama.Ollama", &["ollama", "ollama app"]),
        ("SlackTechnologies.Slack", &["slack"]),
        ("Zoom.Zoom", &["zoom"]),
        ("Discord.Discord", &["discord"]),
        ("Spotify.Spotify", &["spotify"]),
    ];
    if let Some((_, names)) = KNOWN.iter().find(|(k, _)| k.eq_ignore_ascii_case(id)) {
        return names.iter().map(|n| n.to_string()).collect();
    }
    if id.to_ascii_lowercase().starts_with("microsoft.office") {
        return KNOWN[0].1.iter().map(|n| n.to_string()).collect();
    }
    id.rsplit('.').next().filter(|n| n.len() > 2).map(|n| vec![n.to_ascii_lowercase()]).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn up(installed: &str, available: &str) -> Upgrade {
        Upgrade { name: "x".into(), id: "A.B".into(), installed: installed.into(), available: available.into(), source: String::new() }
    }

    #[test]
    fn unknown_and_range_versions_are_version_unknown() {
        assert_eq!(to_update(&up("Unknown", "6.7"), Scope::Machine).from, None);
        assert_eq!(to_update(&up("< 2026.3.1", "2026.3.1"), Scope::Machine).from, None);
        assert_eq!(to_update(&up("1.2", "1.3"), Scope::User).from.as_deref(), Some("1.2"));
        assert!(is_new_major("3.31.1", "4.4.4"));
        assert!(!is_new_major("< 2026.3.1", "2026.3.1"));
    }

    #[test]
    fn listing_and_upgrade_arguments() {
        let machine = list_args(Some(Scope::Machine));
        for flag in ["--source", "winget", "--include-unknown", "--accept-source-agreements", "--disable-interactivity"] {
            assert!(machine.contains(&flag), "{flag}");
        }
        assert_eq!(machine[machine.len() - 2..], ["--scope", "machine"]);
        assert!(!list_args(None).contains(&"--scope"));
        let args = upgrade_args("Git.Git", Some("2.56.0.4"), Some(Scope::Machine));
        let joined = args.join(" ");
        assert!(
            joined.starts_with("upgrade --id Git.Git --exact --source winget --version 2.56.0.4 --silent --include-unknown"),
            "{joined}"
        );
        assert!(joined.contains("--accept-package-agreements --accept-source-agreements"));
        assert!(joined.ends_with("--scope machine"));
        assert!(!upgrade_args("Git.Git", None, Some(Scope::User)).contains(&"--version".to_string()));
        assert!(upgrade_args("Git.Git", None, Some(Scope::User)).ends_with(&["--scope".into(), "user".into()]));
    }

    #[test]
    fn progress_lines() {
        assert_eq!(progress_of("  ██████████████▒▒▒▒▒▒▒▒▒▒  40.0 MB / 80.0 MB"), Some((ItemState::Downloading, Some(50))));
        assert_eq!(progress_of("  ████████████████████████  1,50 GB / 1,50 GB"), Some((ItemState::Downloading, Some(100))));
        assert_eq!(progress_of("  ██████▒▒▒  45%"), Some((ItemState::Installing, Some(45))));
        assert_eq!(progress_of("Successfully verified installer hash"), None);
        assert_eq!(progress_of("Installationsprogramm wird gestartet…"), None);
    }

    fn out(code: Option<i32>, stdout: &str) -> Output {
        Output { code, stdout: stdout.into(), stderr: String::new() }
    }

    #[test]
    fn exit_codes_decide_the_result() {
        assert!(result_of(&out(Some(0), "Successfully installed")).succeeded);
        let reboot = result_of(&out(Some(0x8A15_0109_u32 as i32), "Restart your PC to finish installation."));
        assert!(reboot.succeeded && reboot.reboot_required, "{reboot:?}");
        let msi = result_of(&out(Some(3010), ""));
        assert!(msi.succeeded && msi.reboot_required);
        let current = result_of(&out(Some(0x8A15_002B_u32 as i32), "No applicable update found."));
        assert!(current.succeeded && !current.reboot_required);
        let running = result_of(&out(Some(0x8A15_0101_u32 as i32), "Application is currently running."));
        assert!(!running.succeeded);
        assert_eq!(running.detail, "the app is running; close it and try again (0x8A150101): Application is currently running.");
        let policy = result_of(&out(Some(0x8A15_003A_u32 as i32), ""));
        assert_eq!(policy.detail, "blocked by Group Policy (0x8A15003A)");
        assert!(!result_of(&out(None, "")).succeeded);
    }

    #[test]
    fn process_names_for_warnings() {
        assert_eq!(process_names("Microsoft.Office"), ["excel", "winword", "powerpnt", "outlook", "onenote", "msaccess"]);
        assert_eq!(process_names("Mozilla.Firefox"), ["firefox"]);
        assert_eq!(process_names("microsoft.edge"), ["msedge"]);
        assert!(process_names("7zip.7z").is_empty());
    }

    #[test]
    fn upgrade_refuses_ids_that_look_like_options() {
        let mut update = to_update(&up("1", "2"), Scope::Machine);
        update.key = "--all".into();
        let out = upgrade(&update, &|_, _| {});
        assert!(!out.succeeded);
        assert!(out.detail.contains("not a valid winget package id"), "{}", out.detail);
    }

    /// Regression for P0-4: winget is never run by bare name (a PATH lookup).
    #[test]
    #[cfg(windows)]
    fn winget_is_an_absolute_signed_path() {
        if let Ok(exe) = winget_exe() {
            assert!(exe.is_absolute());
            assert!(exe.to_string_lossy().contains(r"\WindowsApps\Microsoft.DesktopAppInstaller_"));
        }
    }
}
