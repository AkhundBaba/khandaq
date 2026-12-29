//! Approving as administrator.
//!
//! The agent accepts `apply_action`, `accept` and `unaccept` only from an
//! elevated administrator (Windows) or root / `khandaq-admin` (Linux). The app
//! runs as the signed-in user, so when the agent answers `needs_admin` the UI
//! asks for [`spawn`]: a second copy of this executable, started elevated with
//! exactly one change on its command line —
//!
//! - `--approve <plan id>`: 32 lowercase hex digits, as the agent issues them;
//! - `--accept <json>`: `{check_id, subject?, note?, review_on?}`;
//! - `--unaccept <json>`: `{check_id, subject?}`;
//! - `--licence <key>`: a licence key (`KQL1.` and base64url), installed with
//!   `install_licence`. The agent checks its signature; the confirm box shows
//!   who it is for and until when.
//! - `--update-settings <json>`: the whole update settings
//!   (`khandaq_core::updates::UpdateSettings`), validated here and by the agent.
//! - `--privacy <json>`: `khandaq_core::privacy::PrivacySettings`.
//! - `--restart <minutes>`: schedule a restart that many minutes ahead (5 to
//!   10080), or `0` to cancel the one the agent scheduled.
//! - `--diagnostics <folder>`: an existing absolute folder (the person's
//!   Downloads); the helper asks the agent for its diagnostics bundle and
//!   saves it there under the agent's file name, never replacing a file.
//! - `--self-update <now|tonight|cancel>`: install the Al-Khandaq version the
//!   agent offers now or in the maintenance window, or withdraw a scheduled
//!   install. The version is the one the agent verified; nothing else is sent.
//! - `--content rollback`: go back to the previous antivirus content bundle.
//! - `--service start`: start the agent service, repairing its registration
//!   first when needed (see `service.rs`). The helper decides what to do from
//!   the service manager, not from the command line, and shows no confirm box:
//!   the UAC / polkit prompt is the consent, and the change has no parameters.
//!
//! Nothing else is ever passed, and [`from_args`] refuses anything else, so
//! the elevated process cannot be talked into a different change. Who
//! approved and when are filled in by the agent from the verified client.
//!
//! - Windows: `ShellExecuteExW` with the `runas` verb. The UAC prompt is the
//!   administrator's consent (a standard user is asked for an administrator's
//!   credentials). The helper ([`run_helper`]) re-reads the plan from the
//!   agent by id, shows it in a confirm dialog, sends the change and exits
//!   with one of the `EXIT_*` codes (0 done, 1 declined in the confirm
//!   dialog, 2 failed, 3 the plan expired, 4 the service is unreachable,
//!   5 the service refused). The dialog is a Windows task dialog with the
//!   Al-Khandaq icon, not a webview: the elevated process stays small, and
//!   what it shows comes from the agent, never from the command line. The
//!   person already read and approved the same plan in the app; this is the
//!   check that cannot be spoofed from the unelevated side (anything running
//!   as the person could start the UAC prompt with a plan id of its own), so
//!   it stays, in the app's wording and icon and with the same items.
//! - Linux: `pkexec` with the polkit action `af.akhundbaba.khandaq.approve`
//!   (`packaging/linux/af.akhundbaba.khandaq.policy`); the polkit dialog is the
//!   consent and the helper runs without a window. Members of `khandaq-admin`
//!   never get here: the agent already accepts their direct call.
//! - macOS: the standard administrator password dialog, through `osascript`
//!   and `do shell script ... with administrator privileges`; the dialog is the
//!   consent, as on Linux, and `khandaq-admin` members never get here. Two
//!   things differ from a plain re-launch. `/Applications` is writable by the
//!   `admin` group, so an admin process could swap the whole app: the helper
//!   is a separate root-owned copy at [`MACOS_HELPER`], and nothing starts
//!   unless it and every parent folder are root's alone ([`unsafe_ancestor`]).
//!   And the change (which can hold a free-text note) is never pasted into a
//!   script: it arrives as an `osascript` argument and `quoted form of` quotes it.

use khandaq_core::ipc::{Acceptance, PlannedAction, Request};
use khandaq_core::selfupdate::{InstallWhen, SelfUpdateStatus};
use khandaq_core::updates::{Mode, UpdateSettings};
use khandaq_time::{Date, UtcTimestamp};
use serde::{Deserialize, Serialize};

use crate::client::Client;
use crate::format::Strings;

pub const APPROVE: &str = "--approve";
pub const ACCEPT: &str = "--accept";
pub const UNACCEPT: &str = "--unaccept";
pub const LICENCE: &str = "--licence";
pub const UPDATE_SETTINGS: &str = "--update-settings";
pub const PRIVACY: &str = "--privacy";
pub const RESTART: &str = "--restart";
pub const DIAGNOSTICS: &str = "--diagnostics";
pub const SELF_UPDATE: &str = "--self-update";
pub const CONTENT: &str = "--content";
pub const SERVICE: &str = "--service";
const FLAGS: [&str; 11] =
    [APPROVE, ACCEPT, UNACCEPT, LICENCE, UPDATE_SETTINGS, PRIVACY, RESTART, DIAGNOSTICS, SELF_UPDATE, CONTENT, SERVICE];
const MAX_FOLDER: usize = 1024;

/// Upper bound for the JSON argument; real acceptances are far smaller.
const MAX_JSON: usize = 2048;
const MAX_SUBJECT: usize = 256;
const MAX_NOTE: usize = 500;
/// Real licence keys are a few hundred characters.
const MAX_LICENCE: usize = 4096;
/// Update settings on a command line (Windows allows 32 767 characters).
const MAX_SETTINGS_JSON: usize = 16_000;
const MAX_RESTART_MINUTES: u32 = 7 * 24 * 60;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcceptArg {
    pub check_id: String,
    #[serde(default)]
    pub subject: Option<String>,
    #[serde(default)]
    pub note: Option<String>,
    #[serde(default)]
    pub review_on: Option<Date>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnacceptArg {
    pub check_id: String,
    #[serde(default)]
    pub subject: Option<String>,
}

/// One change for the elevated helper.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Elevated {
    Approve(String),
    Accept(AcceptArg),
    Unaccept(UnacceptArg),
    /// A licence key, comments and whitespace removed.
    Licence(String),
    UpdateSettings(UpdateSettings),
    Privacy(khandaq_core::privacy::PrivacySettings),
    /// Minutes until the restart; 0 cancels the scheduled one.
    Restart(u32),
    /// Save the diagnostics bundle into this folder.
    Diagnostics(std::path::PathBuf),
    /// Install the offered Al-Khandaq version (`Some`), or cancel the scheduled install (`None`).
    SelfUpdate(Option<InstallWhen>),
    /// Go back to the previous antivirus content bundle.
    ContentRollback,
    /// Start (and if needed repair) the agent service; no agent request.
    StartService,
}

/// The UI sends its value as JSON; a bare word works too (the command line form).
fn word(value: &str) -> &str {
    value.strip_prefix('"').and_then(|v| v.strip_suffix('"')).unwrap_or(value)
}

/// Plan ids the agent issues: exactly 32 lowercase hex digits.
pub fn is_plan_id(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Check ids look like `sw.remote.installed`.
fn is_check_id(s: &str) -> bool {
    (1..=128).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
}

/// A licence key as the agent issues them: `KQL1.` then base64url and dots.
fn is_licence_key(s: &str) -> bool {
    s.len() <= MAX_LICENCE && s.starts_with("KQL1.") && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn is_text(s: &str, max_chars: usize) -> bool {
    s.chars().count() <= max_chars && !s.chars().any(char::is_control)
}

fn check_text(name: &str, value: &Option<String>, max: usize) -> Result<(), String> {
    match value {
        Some(v) if !is_text(v, max) => Err(format!("{name} must be one line of at most {max} characters")),
        _ => Ok(()),
    }
}

impl Elevated {
    /// Validates one flag and its value.
    pub fn parse(flag: &str, value: &str) -> Result<Self, String> {
        match flag {
            APPROVE if is_plan_id(value) => Ok(Elevated::Approve(value.to_owned())),
            APPROVE => Err("a plan id is 32 lowercase hex digits".into()),
            ACCEPT | UNACCEPT if value.len() > MAX_JSON => Err("the decision is too long".into()),
            // serde would also read a struct from a JSON array; only objects are decisions.
            ACCEPT | UNACCEPT if !value.starts_with('{') => Err("a decision is a JSON object".into()),
            ACCEPT => {
                let a: AcceptArg = serde_json::from_str(value).map_err(|e| format!("not a valid decision: {e}"))?;
                if !is_check_id(&a.check_id) {
                    return Err("not a valid check id".into());
                }
                check_text("subject", &a.subject, MAX_SUBJECT)?;
                check_text("note", &a.note, MAX_NOTE)?;
                Ok(Elevated::Accept(a))
            }
            UNACCEPT => {
                let u: UnacceptArg = serde_json::from_str(value).map_err(|e| format!("not a valid decision: {e}"))?;
                if !is_check_id(&u.check_id) {
                    return Err("not a valid check id".into());
                }
                check_text("subject", &u.subject, MAX_SUBJECT)?;
                Ok(Elevated::Unaccept(u))
            }
            LICENCE => {
                let key = khandaq_licence::normalize(value);
                if is_licence_key(&key) { Ok(Elevated::Licence(key)) } else { Err("not a licence key".into()) }
            }
            UPDATE_SETTINGS if value.len() > MAX_SETTINGS_JSON || !value.starts_with('{') => {
                Err("the update settings are not a JSON object of a sensible size".into())
            }
            UPDATE_SETTINGS => {
                let s: UpdateSettings = serde_json::from_str(value).map_err(|e| format!("not valid update settings: {e}"))?;
                s.validate()?;
                Ok(Elevated::UpdateSettings(s))
            }
            PRIVACY if value.len() > MAX_JSON || !value.starts_with('{') => {
                Err("the privacy settings are not a JSON object of a sensible size".into())
            }
            PRIVACY => serde_json::from_str(value).map(Elevated::Privacy).map_err(|e| format!("not valid privacy settings: {e}")),
            RESTART => match value.parse::<u32>() {
                Ok(m) if m == 0 || (5..=MAX_RESTART_MINUTES).contains(&m) => Ok(Elevated::Restart(m)),
                _ => Err("a restart is 5 to 10080 minutes ahead, or 0 to cancel".into()),
            },
            DIAGNOSTICS => {
                let dir = std::path::Path::new(value);
                if value.len() > MAX_FOLDER || value.chars().any(char::is_control) || !dir.is_absolute() || !dir.is_dir() {
                    return Err("diagnostics go into an existing folder, given by its full path".into());
                }
                Ok(Elevated::Diagnostics(dir.to_path_buf()))
            }
            SELF_UPDATE => match word(value) {
                "now" => Ok(Elevated::SelfUpdate(Some(InstallWhen::Now))),
                "tonight" => Ok(Elevated::SelfUpdate(Some(InstallWhen::Tonight))),
                "cancel" => Ok(Elevated::SelfUpdate(None)),
                _ => Err("an Al-Khandaq update is installed now or tonight, or cancelled".into()),
            },
            CONTENT => match word(value) {
                "rollback" => Ok(Elevated::ContentRollback),
                _ => Err("antivirus content can only be rolled back here".into()),
            },
            SERVICE => match word(value) {
                "start" => Ok(Elevated::StartService),
                _ => Err("the service can only be started here".into()),
            },
            _ => Err(format!("unknown flag {flag:?}")),
        }
    }

    pub fn flag(&self) -> &'static str {
        match self {
            Elevated::Approve(_) => APPROVE,
            Elevated::Accept(_) => ACCEPT,
            Elevated::Unaccept(_) => UNACCEPT,
            Elevated::Licence(_) => LICENCE,
            Elevated::UpdateSettings(_) => UPDATE_SETTINGS,
            Elevated::Privacy(_) => PRIVACY,
            Elevated::Restart(_) => RESTART,
            Elevated::Diagnostics(_) => DIAGNOSTICS,
            Elevated::SelfUpdate(_) => SELF_UPDATE,
            Elevated::ContentRollback => CONTENT,
            Elevated::StartService => SERVICE,
        }
    }

    /// The flag's value, as it goes on the command line.
    pub fn value(&self) -> String {
        match self {
            Elevated::Approve(id) => id.clone(),
            Elevated::Accept(a) => serde_json::to_string(a).expect("plain struct serializes"),
            Elevated::Unaccept(u) => serde_json::to_string(u).expect("plain struct serializes"),
            Elevated::Licence(key) => key.clone(),
            Elevated::UpdateSettings(s) => serde_json::to_string(s).expect("plain struct serializes"),
            Elevated::Privacy(s) => serde_json::to_string(s).expect("plain struct serializes"),
            Elevated::Restart(m) => m.to_string(),
            Elevated::Diagnostics(dir) => dir.display().to_string(),
            Elevated::SelfUpdate(Some(InstallWhen::Now)) => "now".into(),
            Elevated::SelfUpdate(Some(InstallWhen::Tonight)) => "tonight".into(),
            Elevated::SelfUpdate(None) => "cancel".into(),
            Elevated::ContentRollback => "rollback".into(),
            Elevated::StartService => "start".into(),
        }
    }

    /// The agent request this change becomes; `None` for the service start,
    /// which goes to the service manager (the agent is not running).
    pub fn request(&self, user: &str) -> Option<Request> {
        Some(match self.clone() {
            Elevated::Approve(plan_id) => Request::ApplyAction { plan_id, approved_by: user.to_owned() },
            Elevated::Accept(a) => Request::Accept(Acceptance {
                check_id: a.check_id,
                subject: a.subject,
                // Replaced by the agent with the verified account and its own clock.
                by: user.to_owned(),
                at: UtcTimestamp::now(),
                note: a.note,
                review_on: a.review_on,
            }),
            Elevated::Unaccept(u) => Request::Unaccept { check_id: u.check_id, subject: u.subject },
            Elevated::Licence(key) => Request::InstallLicence { key },
            Elevated::UpdateSettings(settings) => Request::SetUpdateSettings { settings },
            Elevated::Privacy(settings) => Request::SetPrivacy { settings },
            Elevated::Restart(0) => Request::CancelRestart,
            Elevated::Restart(in_minutes) => Request::ScheduleRestart { in_minutes },
            Elevated::Diagnostics(_) => Request::CollectDiagnostics,
            Elevated::SelfUpdate(Some(when)) => Request::InstallSelfUpdate { when },
            Elevated::SelfUpdate(None) => Request::CancelSelfUpdate,
            Elevated::ContentRollback => Request::RollbackContent,
            Elevated::StartService => return None,
        })
    }
}

/// The helper's command line (without the program name): `None` for a normal
/// start, `Some(Err)` when a helper flag is present but anything is off —
/// extra arguments, a flag that is not first, a bad value.
pub fn from_args(args: &[String]) -> Option<Result<Elevated, String>> {
    let is_flag = |a: &String| FLAGS.contains(&a.as_str());
    if !args.iter().any(is_flag) {
        return None;
    }
    Some(match args {
        [flag, value] if is_flag(flag) => Elevated::parse(flag, value),
        _ => Err("the approval helper takes exactly one flag and its value".into()),
    })
}

/// How a helper run ended, seen from the app.
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    Done,
    /// The UAC / polkit prompt or the confirm box was refused.
    Declined,
    /// The plan ran out of time (or was already used) before it was approved.
    Expired,
    /// The helper could not reach the service.
    Unreachable,
    /// The service said no (a run already going, a plan that expired, …); the
    /// helper's window told the person why.
    Refused,
    /// The agent program is missing: only the installer can repair it.
    Reinstall,
    /// The service was started but stopped again (or never reported running).
    NotStarted,
    Failed(String),
}

/// Helper exit codes, read back by [`spawn`].
pub const EXIT_DONE: i32 = 0;
pub const EXIT_DECLINED: i32 = 1;
pub const EXIT_FAILED: i32 = 2;
pub const EXIT_EXPIRED: i32 = 3;
pub const EXIT_UNREACHABLE: i32 = 4;
pub const EXIT_REFUSED: i32 = 5;

/// Quotes one argument so `CommandLineToArgvW` (and the CRT) read it back unchanged.
#[cfg_attr(not(windows), allow(dead_code))] // only the Windows elevation path relaunches
pub fn quote_arg(arg: &str) -> String {
    let mut out = String::from("\"");
    let mut backslashes = 0;
    for c in arg.chars() {
        match c {
            '\\' => backslashes += 1,
            '"' => {
                out.extend(std::iter::repeat_n('\\', backslashes * 2 + 1));
                out.push('"');
                backslashes = 0;
            }
            _ => {
                out.extend(std::iter::repeat_n('\\', backslashes));
                out.push(c);
                backslashes = 0;
            }
        }
    }
    out.extend(std::iter::repeat_n('\\', backslashes * 2));
    out.push('"');
    out
}

/// Starts the elevated helper for `change` and waits for it.
#[cfg(windows)]
pub fn spawn(change: &Elevated) -> Outcome {
    use windows::Win32::Foundation::{CloseHandle, ERROR_CANCELLED, WAIT_OBJECT_0};
    use windows::Win32::System::Threading::{GetExitCodeProcess, INFINITE, WaitForSingleObject};
    use windows::Win32::UI::Shell::{SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW};
    use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
    use windows::core::{HSTRING, PCWSTR, w};

    let exe = match std::env::current_exe() {
        Ok(p) => HSTRING::from(p.as_os_str()),
        Err(e) => return Outcome::Failed(e.to_string()),
    };
    let params = HSTRING::from(format!("{} {}", change.flag(), quote_arg(&change.value())));
    let mut info = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS,
        lpVerb: w!("runas"),
        lpFile: PCWSTR(exe.as_ptr()),
        lpParameters: PCWSTR(params.as_ptr()),
        nShow: SW_SHOWNORMAL.0,
        ..Default::default()
    };
    if let Err(e) = unsafe { ShellExecuteExW(&mut info) } {
        return if e.code() == ERROR_CANCELLED.to_hresult() { Outcome::Declined } else { Outcome::Failed(e.message()) };
    }
    if info.hProcess.is_invalid() {
        return Outcome::Failed("the approval helper did not start".into());
    }
    let mut code = 2u32;
    let waited = unsafe { WaitForSingleObject(info.hProcess, INFINITE) };
    let read = unsafe { GetExitCodeProcess(info.hProcess, &mut code) };
    let _ = unsafe { CloseHandle(info.hProcess) };
    if waited != WAIT_OBJECT_0 || read.is_err() {
        return Outcome::Failed("lost track of the approval helper".into());
    }
    exit_outcome(code as i32)
}

/// Where the installer puts the approval helper, a copy of this executable.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub const MACOS_HELPER: &str = "/usr/local/libexec/al-khandaq/khandaq-approve";

/// Runs `argv` (helper, flag, value) as root. Only the fixed text below is
/// ever compiled as AppleScript; the values stay data.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
const MACOS_SCRIPT: [&str; 3] = [
    "on run argv",
    "do shell script (quoted form of item 1 of argv) & \" \" & (quoted form of item 2 of argv) & \" \" & (quoted form of item 3 of argv) with prompt \"Al-Khandaq needs an administrator to approve this change.\" with administrator privileges",
    "end run",
];

/// The first of `path` and its parents not owned by root or writable by
/// group or others: whoever controls it controls what runs as root.
#[cfg(unix)]
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn unsafe_ancestor(path: &std::path::Path) -> Option<std::path::PathBuf> {
    use std::os::unix::fs::MetadataExt;
    path.ancestors().find_map(|p| match std::fs::symlink_metadata(p) {
        Ok(m) if m.uid() == 0 && m.mode() & 0o022 == 0 && !m.file_type().is_symlink() => None,
        _ => Some(p.to_path_buf()),
    })
}

/// Reads how `osascript` ended: -128 is Cancel in the password dialog, and
/// a helper failure comes back as its message with the exit code in brackets.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn osascript_outcome(success: bool, stderr: &str) -> Outcome {
    if success {
        Outcome::Done
    } else if stderr.contains("(-128)") {
        Outcome::Declined
    } else {
        Outcome::Failed(stderr.trim().to_owned())
    }
}

/// Asks for an administrator's password and runs the helper as root.
#[cfg(target_os = "macos")]
pub fn spawn(change: &Elevated) -> Outcome {
    let helper = std::path::Path::new(MACOS_HELPER);
    if let Some(weak) = unsafe_ancestor(helper) {
        return Outcome::Failed(format!("{} is missing or not protected; install Al-Khandaq with its installer", weak.display()));
    }
    let mut command = std::process::Command::new("/usr/bin/osascript");
    for line in MACOS_SCRIPT {
        command.args(["-e", line]);
    }
    match command.arg(helper).arg(change.flag()).arg(change.value()).output() {
        Ok(out) => osascript_outcome(out.status.success(), &String::from_utf8_lossy(&out.stderr)),
        Err(e) => Outcome::Failed(format!("osascript: {e}")),
    }
}

/// Read-held while an approval is open, so the restart after an upgrade
/// (`main.rs`, `restart_if_replaced`) does not cut it off.
#[cfg(target_os = "linux")]
pub static ASKING: std::sync::RwLock<()> = std::sync::RwLock::new(());

/// Starts the helper through polkit and waits for it.
#[cfg(not(any(windows, target_os = "macos")))]
pub fn spawn(change: &Elevated) -> Outcome {
    #[cfg(target_os = "linux")]
    let _asking = ASKING.read();
    // Not `current_exe`: after an upgrade that names a deleted file, and
    // pkexec's answer to it looks like a declined password prompt.
    let exe = match khandaq_core::selfupdate::installed_exe() {
        Ok(p) => p,
        Err(e) => return Outcome::Failed(e.to_string()),
    };
    match std::process::Command::new("pkexec").arg(exe).arg(change.flag()).arg(change.value()).status() {
        // pkexec: 126 the dialog was dismissed or authorization refused, 127 authentication failed.
        Ok(s) if matches!(s.code(), Some(126 | 127)) => Outcome::Declined,
        Ok(s) => exit_outcome(s.code().unwrap_or(2)),
        Err(e) => Outcome::Failed(format!("pkexec: {e}")),
    }
}

// The macOS path reads osascript's answer instead.
#[cfg_attr(target_os = "macos", allow(dead_code))]
fn exit_outcome(code: i32) -> Outcome {
    match code {
        EXIT_DONE => Outcome::Done,
        EXIT_DECLINED => Outcome::Declined,
        EXIT_EXPIRED => Outcome::Expired,
        EXIT_UNREACHABLE => Outcome::Unreachable,
        EXIT_REFUSED => Outcome::Refused,
        crate::service::EXIT_REINSTALL => Outcome::Reinstall,
        crate::service::EXIT_NOT_STARTED => Outcome::NotStarted,
        n => Outcome::Failed(format!("the approval helper stopped with code {n}")),
    }
}

/// The exit code for an agent call that failed.
fn exit_for(e: &crate::client::ClientError) -> i32 {
    use crate::client::ClientError;
    match e {
        ClientError::Offline(_)
        | ClientError::Timeout
        | ClientError::Protocol(_)
        | ClientError::Unverified(_)
        | ClientError::OldAgent(_) => EXIT_UNREACHABLE,
        ClientError::Agent(m) if m.contains("plan_id") || m.contains("plan the action again") => EXIT_EXPIRED,
        ClientError::Agent(_) => EXIT_REFUSED,
    }
}

/// What the confirm box shows for a plan: summary, items, warnings.
pub fn plan_text(strings: &Strings, planned: &PlannedAction) -> String {
    const SHOWN: usize = 8;
    let plan = &planned.plan;
    let mut lines = vec![plan.summary.clone(), String::new()];
    for item in plan.items.iter().take(SHOWN) {
        lines.push(match (&item.from, &item.to) {
            (None, None) => format!("• {}", item.name),
            (from, to) => format!("• {}: {} → {}", item.name, from.as_deref().unwrap_or("—"), to.as_deref().unwrap_or("—")),
        });
    }
    if plan.items.len() > SHOWN {
        lines.push(strings.t("elevate.more", &[("n", (plan.items.len() - SHOWN).to_string())]));
    }
    for w in &plan.warnings {
        lines.push(format!("▲ {w}"));
    }
    lines.join("\n")
}

/// The confirm dialog's footer for a plan: how long it is valid and whether
/// Undo will be there afterwards (journalled fixes carry a `run` id).
pub fn plan_footer(strings: &Strings, planned: &PlannedAction) -> String {
    let until = planned.expires_at.strftime_local("%H:%M").to_string();
    let mut parts = vec![strings.t("elevate.valid_until", &[("time", until)])];
    if planned.plan.args.contains_key("run") {
        parts.push(strings.t("elevate.undo_available", &[]));
    }
    parts.join(" ")
}

/// Who a licence is for and until when, read without checking the signature
/// (the agent checks it); a damaged key says so.
fn licence_text(key: &str) -> String {
    match khandaq_licence::peek(key) {
        Ok(l) => format!(
            "{}
{} → {}",
            l.licensee,
            l.issued.strftime("%Y-%m-%d"),
            l.expires.strftime("%Y-%m-%d")
        ),
        Err(e) => e.to_string(),
    }
}

/// The settings in a few lines for the confirm box.
fn settings_text(s: &UpdateSettings) -> String {
    let mode = |m: Mode| if m == Mode::Automatic { "automatic" } else { "ask first" };
    let mut lines = vec![format!("Security updates: {}", mode(s.security)), format!("Other updates: {}", mode(s.other))];
    if let Some(w) = &s.window {
        lines.push(format!("Install between {} and {}", w.start, w.end));
    }
    if s.defer_days > 0 {
        lines.push(format!("Wait {} days before other updates", s.defer_days));
    }
    lines.push(format!("Restart: {}", mode(s.restart.mode)));
    if let Some(d) = s.restart.deadline_days {
        lines.push(format!("Restart deadline: {d} days"));
    }
    if !s.pinned.is_empty() || !s.ignored.is_empty() {
        lines.push(format!("{} pinned, {} ignored", s.pinned.len(), s.ignored.len()));
    }
    lines.join("\n")
}

/// "1.0.0 → 1.1.0" for the confirm box.
fn self_update_text(s: &SelfUpdateStatus) -> String {
    match &s.available {
        Some(a) => format!("Al-Khandaq {} → {}", s.running_version, a.version),
        None => format!("Al-Khandaq {}", s.running_version),
    }
}

fn decision_text(check_id: &str, subject: &Option<String>) -> String {
    match subject {
        Some(s) => format!("{check_id} · {s}"),
        None => check_id.to_owned(),
    }
}

/// The elevated side: confirm, send, exit code (see the `EXIT_*` codes).
pub fn run_helper(change: Result<Elevated, String>, strings: &Strings, user: &str) -> i32 {
    let change = match change {
        Ok(c) => c,
        Err(m) => {
            ui::error(strings, &m);
            return EXIT_FAILED;
        }
    };
    let client = Client::default();
    let mut footer = String::new();
    let (question, detail) = match &change {
        Elevated::Approve(plan_id) => {
            let planned = match client.call(&Request::GetPlan { plan_id: plan_id.clone() }) {
                Ok(v) => serde_json::from_value::<PlannedAction>(v).map_err(|e| (EXIT_FAILED, e.to_string())),
                Err(e) => Err((exit_for(&e), e.to_string())),
            };
            match planned {
                Ok(p) => {
                    footer = plan_footer(strings, &p);
                    (strings.t("elevate.confirm_plan", &[]), plan_text(strings, &p))
                }
                Err((code, m)) => {
                    // The app says what happened for these; only the rest gets a window.
                    if code != EXIT_EXPIRED && code != EXIT_UNREACHABLE {
                        ui::error(strings, &m);
                    }
                    return code;
                }
            }
        }
        Elevated::Accept(a) => (strings.t("elevate.confirm_accept", &[]), decision_text(&a.check_id, &a.subject)),
        Elevated::Unaccept(u) => (strings.t("elevate.confirm_unaccept", &[]), decision_text(&u.check_id, &u.subject)),
        Elevated::Licence(key) => (strings.t("elevate.confirm_licence", &[]), licence_text(key)),
        Elevated::UpdateSettings(s) => (strings.t("elevate.confirm_update_settings", &[]), settings_text(s)),
        Elevated::Privacy(s) => {
            let key = if s.nvd_lookups == Some(true) { "elevate.privacy_nvd_on" } else { "elevate.privacy_nvd_off" };
            (strings.t("elevate.confirm_privacy", &[]), strings.t(key, &[]))
        }
        Elevated::Restart(0) => (strings.t("elevate.confirm_restart_cancel", &[]), String::new()),
        Elevated::Restart(m) => (strings.t("elevate.confirm_restart", &[("n", m.to_string())]), String::new()),
        Elevated::Diagnostics(dir) => (strings.t("elevate.confirm_diagnostics", &[]), dir.display().to_string()),
        Elevated::SelfUpdate(when) => {
            // Name the version the agent offers, read back from the agent itself.
            let status = client.call(&Request::SelfUpdateStatus).ok().and_then(|v| serde_json::from_value::<SelfUpdateStatus>(v).ok());
            let detail = status.map(|s| self_update_text(&s)).unwrap_or_default();
            let key = match when {
                Some(InstallWhen::Now) => "elevate.confirm_self_update_now",
                Some(InstallWhen::Tonight) => "elevate.confirm_self_update_tonight",
                None => "elevate.confirm_self_update_cancel",
            };
            (strings.t(key, &[]), detail)
        }
        // Nothing to confirm: no parameters, and UAC / polkit was the consent.
        Elevated::StartService => return crate::service::run_elevated(strings),
        Elevated::ContentRollback => {
            let previous = client
                .call(&Request::SelfUpdateStatus)
                .ok()
                .and_then(|v| serde_json::from_value::<SelfUpdateStatus>(v).ok())
                .and_then(|s| s.content.version.zip(s.content.previous))
                .map(|(from, to)| format!("{from} → {to}"))
                .unwrap_or_default();
            (strings.t("elevate.confirm_content_rollback", &[]), previous)
        }
    };
    if !ui::confirm(strings, &question, &detail, &footer) {
        return EXIT_DECLINED;
    }
    let Some(request) = change.request(user) else { return EXIT_FAILED };
    match client.call(&request) {
        Ok(v) if let Elevated::Diagnostics(dir) = &change => {
            let saved = serde_json::from_value::<khandaq_core::ipc::DiagnosticsBundle>(v)
                .map_err(|e| e.to_string())
                .and_then(|b| crate::diagnostics::save(&b, dir));
            match saved {
                Ok(_) => EXIT_DONE,
                Err(m) => {
                    ui::error(strings, &m);
                    EXIT_FAILED
                }
            }
        }
        Ok(_) => EXIT_DONE,
        Err(e) => {
            let code = exit_for(&e);
            if code != EXIT_UNREACHABLE {
                ui::error(strings, &e.to_string());
            }
            code
        }
    }
}

/// The helper's error window (stderr on Linux and macOS).
pub fn show_error(strings: &Strings, message: &str) {
    ui::error(strings, message);
}

#[cfg(windows)]
mod ui {
    use windows::Win32::Foundation::{HWND, LPARAM, WPARAM};
    use windows::Win32::UI::Controls::{
        TASKDIALOG_BUTTON, TASKDIALOGCONFIG, TASKDIALOGCONFIG_0, TASKDIALOGCONFIG_1, TDF_ALLOW_DIALOG_CANCELLATION, TDF_EXPAND_FOOTER_AREA,
        TDF_EXPANDED_BY_DEFAULT, TDF_RTL_LAYOUT, TDF_SIZE_TO_CONTENT, TDF_USE_HICON_MAIN, TDN_DIALOG_CONSTRUCTED, TaskDialogIndirect,
    };
    use windows::Win32::UI::Shell::ExtractIconW;
    use windows::Win32::UI::WindowsAndMessaging::{
        HICON, HWND_TOPMOST, IDYES, MB_ICONERROR, MB_ICONQUESTION, MB_OK, MB_RIGHT, MB_RTLREADING, MB_SETFOREGROUND, MB_TOPMOST, MB_YESNO,
        MESSAGEBOX_STYLE, MessageBoxW, SWP_NOMOVE, SWP_NOSIZE, SetForegroundWindow, SetWindowPos,
    };
    use windows::core::{HRESULT, HSTRING, PCWSTR};

    use crate::format::Strings;

    const APPROVE: i32 = 1001;
    const CANCEL: i32 = 1002;

    fn rtl(strings: &Strings) -> MESSAGEBOX_STYLE {
        if strings.lang().rtl() { MB_RTLREADING | MB_RIGHT } else { MESSAGEBOX_STYLE(0) }
    }

    /// Comes to the front once built: a helper started by UAC can open behind other windows.
    unsafe extern "system" fn on_event(hwnd: HWND, msg: u32, _: WPARAM, _: LPARAM, _: isize) -> HRESULT {
        if msg == TDN_DIALOG_CONSTRUCTED.0 as u32 {
            unsafe {
                let _ = SetWindowPos(hwnd, Some(HWND_TOPMOST), 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE);
                let _ = SetForegroundWindow(hwnd);
            }
        }
        HRESULT(0)
    }

    /// The Al-Khandaq icon from this executable, if it can be read.
    fn app_icon() -> Option<HICON> {
        let exe = HSTRING::from(std::env::current_exe().ok()?.as_os_str());
        let icon = unsafe { ExtractIconW(None, &exe, 0) };
        // 0 and 1 are "no icon" / "not an icon file".
        (icon.0 as usize > 1).then_some(icon)
    }

    /// The question, what it changes (the items fold open by default) and, in
    /// the footer, how long the plan is valid. Cancel is the default button.
    /// Falls back to a plain message box if the task dialog cannot open.
    pub fn confirm(strings: &Strings, question: &str, detail: &str, footer: &str) -> bool {
        let (head, rest) = detail.split_once("\n\n").unwrap_or((detail, ""));
        let title = HSTRING::from(strings.t("elevate.confirm_title", &[]));
        let instruction = HSTRING::from(question);
        let content = HSTRING::from(head);
        let expanded = HSTRING::from(rest);
        let collapse = HSTRING::from(strings.t("elevate.hide_details", &[]));
        let expand = HSTRING::from(strings.t("elevate.show_details", &[]));
        let foot = HSTRING::from(footer);
        let approve = HSTRING::from(strings.t("elevate.button_approve", &[]));
        let cancel = HSTRING::from(strings.t("action.cancel", &[]));
        let buttons = [
            TASKDIALOG_BUTTON { nButtonID: APPROVE, pszButtonText: PCWSTR(approve.as_ptr()) },
            TASKDIALOG_BUTTON { nButtonID: CANCEL, pszButtonText: PCWSTR(cancel.as_ptr()) },
        ];
        let icon = app_icon();
        let mut flags = TDF_ALLOW_DIALOG_CANCELLATION | TDF_SIZE_TO_CONTENT | TDF_EXPAND_FOOTER_AREA;
        if !rest.is_empty() {
            flags |= TDF_EXPANDED_BY_DEFAULT;
        }
        if strings.lang().rtl() {
            flags |= TDF_RTL_LAYOUT;
        }
        if icon.is_some() {
            flags |= TDF_USE_HICON_MAIN;
        }
        let config = TASKDIALOGCONFIG {
            cbSize: std::mem::size_of::<TASKDIALOGCONFIG>() as u32,
            dwFlags: flags,
            pszWindowTitle: PCWSTR(title.as_ptr()),
            Anonymous1: TASKDIALOGCONFIG_0 { hMainIcon: icon.unwrap_or_default() },
            pszMainInstruction: PCWSTR(instruction.as_ptr()),
            pszContent: PCWSTR(content.as_ptr()),
            cButtons: buttons.len() as u32,
            pButtons: buttons.as_ptr(),
            nDefaultButton: CANCEL,
            pszExpandedInformation: if rest.is_empty() { PCWSTR::null() } else { PCWSTR(expanded.as_ptr()) },
            pszExpandedControlText: PCWSTR(collapse.as_ptr()),
            pszCollapsedControlText: PCWSTR(expand.as_ptr()),
            Anonymous2: TASKDIALOGCONFIG_1::default(),
            pszFooter: if footer.is_empty() { PCWSTR::null() } else { PCWSTR(foot.as_ptr()) },
            pfCallback: Some(on_event),
            ..Default::default()
        };
        let mut pressed = 0;
        if unsafe { TaskDialogIndirect(&config, Some(&mut pressed), None, None) }.is_ok() {
            return pressed == APPROVE;
        }
        let text = HSTRING::from(format!("{question}\n\n{detail}"));
        let style = MB_YESNO | MB_ICONQUESTION | MB_TOPMOST | MB_SETFOREGROUND | rtl(strings);
        unsafe { MessageBoxW(None, &text, &title, style) == IDYES }
    }

    pub fn error(strings: &Strings, message: &str) {
        let title = HSTRING::from(strings.t("elevate.confirm_title", &[]));
        let text = HSTRING::from(strings.t("elevate.error", &[("message", message.to_owned())]));
        unsafe { MessageBoxW(None, &text, &title, MB_OK | MB_ICONERROR | MB_TOPMOST | rtl(strings)) };
    }
}

#[cfg(not(windows))]
mod ui {
    use crate::format::Strings;

    /// polkit's or macOS's password dialog was the consent; there is no
    /// display here (pkexec clears the environment), so say what is being
    /// done and go ahead.
    pub fn confirm(_: &Strings, question: &str, detail: &str, footer: &str) -> bool {
        eprintln!("{question}\n{detail}\n{footer}");
        true
    }

    pub fn error(strings: &Strings, message: &str) {
        eprintln!("{}", strings.t("elevate.error", &[("message", message.to_owned())]));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn privacy_flag() {
        let e = Elevated::parse(PRIVACY, r#"{"nvd_lookups":true}"#).unwrap();
        assert!(matches!(&e, Elevated::Privacy(s) if s.nvd_lookups == Some(true)));
        assert_eq!(Elevated::parse(PRIVACY, &e.value()).unwrap(), e);
        assert!(Elevated::parse(PRIVACY, "[]").is_err());
    }

    #[test]
    fn update_settings_and_restart_flags() {
        let s = UpdateSettings { security: Mode::Automatic, defer_days: 3, ..Default::default() };
        let json = serde_json::to_string(&s).unwrap();
        let e = Elevated::parse(UPDATE_SETTINGS, &json).unwrap();
        assert_eq!(e.request("amr").unwrap(), Request::SetUpdateSettings { settings: s.clone() });
        assert_eq!(Elevated::parse(e.flag(), &e.value()).unwrap(), e, "round-trips on the command line");
        let bad = UpdateSettings { defer_days: 999, ..Default::default() };
        assert!(Elevated::parse(UPDATE_SETTINGS, &serde_json::to_string(&bad).unwrap()).is_err());
        assert!(Elevated::parse(UPDATE_SETTINGS, "[]").is_err());
        assert_eq!(Elevated::parse(RESTART, "30").unwrap().request("amr").unwrap(), Request::ScheduleRestart { in_minutes: 30 });
        assert_eq!(Elevated::parse(RESTART, "0").unwrap().request("amr").unwrap(), Request::CancelRestart);
        for bad in ["2", "99999", "-5", "x"] {
            assert!(Elevated::parse(RESTART, bad).is_err(), "{bad}");
        }
        assert!(settings_text(&s).contains("Security updates: automatic"));
    }

    #[test]
    fn self_update_and_content_flags() {
        let now = Elevated::parse(SELF_UPDATE, "\"now\"").unwrap();
        assert_eq!(now.request("amr").unwrap(), Request::InstallSelfUpdate { when: InstallWhen::Now });
        assert_eq!(
            Elevated::parse(SELF_UPDATE, "tonight").unwrap().request("amr").unwrap(),
            Request::InstallSelfUpdate { when: InstallWhen::Tonight }
        );
        assert_eq!(Elevated::parse(SELF_UPDATE, "cancel").unwrap().request("amr").unwrap(), Request::CancelSelfUpdate);
        assert_eq!(Elevated::parse(CONTENT, "\"rollback\"").unwrap().request("amr").unwrap(), Request::RollbackContent);
        for e in [now, Elevated::SelfUpdate(None), Elevated::ContentRollback] {
            assert_eq!(Elevated::parse(e.flag(), &e.value()).unwrap(), e, "round-trips on the command line");
        }
        for bad in ["", "later", "\"now", "now now", "{\"when\":\"now\"}"] {
            assert!(Elevated::parse(SELF_UPDATE, bad).is_err(), "{bad}");
        }
        assert!(Elevated::parse(CONTENT, "import").is_err());
        assert!(matches!(from_args(&args(&[CONTENT])), Some(Err(_))));
    }

    fn args(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    const ID: &str = "0123456789abcdef0123456789abcdef";

    #[test]
    fn password_dialog_outcomes() {
        assert_eq!(osascript_outcome(true, ""), Outcome::Done);
        assert_eq!(osascript_outcome(false, "0:150: execution error: User canceled. (-128)\n"), Outcome::Declined);
        assert!(
            matches!(osascript_outcome(false, "execution error: agent refused (2)\n"), Outcome::Failed(m) if m.contains("agent refused"))
        );
    }

    /// The change must stay data: nothing but fixed text is compiled.
    #[test]
    fn the_script_holds_no_values() {
        let script = MACOS_SCRIPT.join("\n");
        assert!(script.contains("quoted form of item 3 of argv"));
        assert!(!script.contains(ID) && !script.contains(APPROVE));
    }

    #[cfg(unix)]
    #[test]
    fn only_root_only_paths_are_trusted() {
        // Not /bin/sh: on Ubuntu /bin is a symlink to usr/bin, which is refused.
        assert_eq!(unsafe_ancestor(std::path::Path::new("/usr/bin/env")), None);
        let tmp = std::env::temp_dir().join("khandaq-no-such-helper");
        assert_eq!(unsafe_ancestor(&tmp), Some(tmp.clone()), "a missing helper is not trusted");
        let home = std::env::current_exe().unwrap();
        assert!(unsafe_ancestor(&home).is_some() || unsafe { libc_geteuid() } == 0, "a build folder is not trusted");
    }

    #[cfg(unix)]
    unsafe fn libc_geteuid() -> u32 {
        unsafe extern "C" {
            fn geteuid() -> u32;
        }
        unsafe { geteuid() }
    }

    #[test]
    fn normal_starts_are_not_helper_runs() {
        assert_eq!(from_args(&args(&[])), None);
        assert_eq!(from_args(&args(&["--demo", "--section", "about"])), None);
    }

    #[test]
    fn approve_takes_only_a_hex_plan_id() {
        assert_eq!(from_args(&args(&[APPROVE, ID])), Some(Ok(Elevated::Approve(ID.into()))));
        for bad in [
            "",
            "0123456789ABCDEF0123456789ABCDEF",
            "0123456789abcdef0123456789abcde",
            "0123456789abcdef0123456789abcdef0",
            "0123456789abcdef0123456789abcdeg",
            "demo-plan-2",
            "../../etc/passwd",
            "0123456789abcdef 123456789abcdef",
        ] {
            assert!(matches!(from_args(&args(&[APPROVE, bad])), Some(Err(_))), "{bad:?}");
        }
    }

    #[test]
    fn helper_flags_take_exactly_one_value() {
        for v in [
            vec![APPROVE],
            vec![APPROVE, ID, "--demo"],
            vec!["--demo", APPROVE, ID],
            vec![APPROVE, ID, APPROVE, ID],
            vec![ACCEPT, r#"{"check_id":"a"}"#, UNACCEPT, r#"{"check_id":"a"}"#],
        ] {
            assert!(matches!(from_args(&args(&v)), Some(Err(_))), "{v:?}");
        }
    }

    #[test]
    fn accept_json_is_validated() {
        let ok = r#"{"check_id":"sw.remote.installed","subject":"TeamViewer","note":"IT uses it","review_on":"2026-12-01"}"#;
        let Some(Ok(Elevated::Accept(a))) = from_args(&args(&[ACCEPT, ok])) else { panic!("valid acceptance refused") };
        assert_eq!(a.subject.as_deref(), Some("TeamViewer"));
        assert!(matches!(from_args(&args(&[ACCEPT, r#"{"check_id":"os.uac"}"#])), Some(Ok(_))));
        for bad in [
            "",
            "not json",
            r#"{"check_id":"OS.UAC"}"#,
            r#"{"check_id":""}"#,
            r#"{"check_id":"a b"}"#,
            r#"{"check_id":"os.uac","by":"someone else"}"#,
            r#"{"check_id":"os.uac","plan_id":"x"}"#,
            r#"{"check_id":"os.uac","note":"two\nlines"}"#,
            r#"{"check_id":"os.uac","review_on":"tomorrow"}"#,
            r#"{"subject":"x"}"#,
            r#"["os.uac"]"#,
        ] {
            assert!(matches!(from_args(&args(&[ACCEPT, bad])), Some(Err(_))), "{bad:?}");
        }
        let long_note = format!(r#"{{"check_id":"os.uac","note":"{}"}}"#, "x".repeat(MAX_NOTE + 1));
        assert!(matches!(from_args(&args(&[ACCEPT, &long_note])), Some(Err(_))));
        let huge = format!(r#"{{"check_id":"os.uac","subject":"{}"}}"#, "x".repeat(MAX_JSON));
        assert!(matches!(from_args(&args(&[ACCEPT, &huge])), Some(Err(_))));
    }

    #[test]
    fn unaccept_json_is_validated() {
        let ok = r#"{"check_id":"net.port.open","subject":"3389"}"#;
        assert!(matches!(from_args(&args(&[UNACCEPT, ok])), Some(Ok(Elevated::Unaccept(_)))));
        assert!(matches!(from_args(&args(&[UNACCEPT, r#"{"check_id":"a","note":"x"}"#])), Some(Err(_))));
    }

    #[test]
    fn licence_takes_only_a_licence_key() {
        let key = khandaq_licence::development_signer().sign(&khandaq_licence::Licence {
            id: "0".repeat(32),
            licensee: "Test Org".into(),
            issued: UtcTimestamp::now(),
            expires: UtcTimestamp::now() + khandaq_time::TimeDelta::days(30),
            features: vec!["fix".into()],
            machine: None,
            valid_days: None,
        });
        let wrapped = format!(
            "# Al-Khandaq licence for Test Org
{}
{}
",
            &key[..20],
            &key[20..]
        );
        let Some(Ok(e)) = from_args(&args(&[LICENCE, &wrapped])) else { panic!("valid licence refused") };
        assert_eq!(e, Elevated::Licence(key.clone()));
        assert!(matches!(e.request("amr").unwrap(), Request::InstallLicence { key: k } if k == key));
        assert!(licence_text(&key).starts_with(
            "Test Org
"
        ));
        for bad in ["", "hello", "KQL1.a b;c", "KQL2.a.b", "KQL1.a.b\"; rm -rf"] {
            assert!(matches!(from_args(&args(&[LICENCE, bad])), Some(Err(_))), "{bad:?}");
        }
        assert!(matches!(from_args(&args(&[LICENCE, &format!("KQL1.{}", "a".repeat(MAX_LICENCE))])), Some(Err(_))));
    }

    #[test]
    fn values_round_trip() {
        let a = Elevated::parse(ACCEPT, r#"{"check_id":"os.uac","subject":"say \"hi\" \\ there"}"#).unwrap();
        assert_eq!(Elevated::parse(a.flag(), &a.value()).unwrap(), a);
        let p = Elevated::Approve(ID.into());
        assert_eq!(Elevated::parse(p.flag(), &p.value()).unwrap(), p);
    }

    #[test]
    fn requests_carry_only_the_change() {
        let a = Elevated::parse(ACCEPT, r#"{"check_id":"os.uac"}"#).unwrap();
        assert!(matches!(a.request("amr").unwrap(), Request::Accept(x) if x.check_id == "os.uac" && x.subject.is_none()));
        assert!(matches!(Elevated::Approve(ID.into()).request("amr").unwrap(), Request::ApplyAction { plan_id, .. } if plan_id == ID));
    }

    #[test]
    fn quoting_follows_windows_rules() {
        assert_eq!(quote_arg("abc"), r#""abc""#);
        assert_eq!(quote_arg(r#"a"b"#), r#""a\"b""#);
        assert_eq!(quote_arg(r"a\b"), r#""a\b""#);
        assert_eq!(quote_arg(r#"a\"b"#), r#""a\\\"b""#);
        assert_eq!(quote_arg(r"a\"), r#""a\\""#);
    }

    #[cfg(windows)]
    #[test]
    fn quoted_values_survive_command_line_parsing() {
        use windows::Win32::Foundation::{HLOCAL, LocalFree};
        use windows::Win32::UI::Shell::CommandLineToArgvW;
        use windows::core::HSTRING;

        let value = r#"{"check_id":"os.uac","subject":"C:\\Program Files\\x \"y\"\\","note":"a  b"}"#;
        let line = HSTRING::from(format!("khandaq-app.exe {ACCEPT} {}", quote_arg(value)));
        let mut n = 0;
        let argv = unsafe { CommandLineToArgvW(&line, &mut n) };
        assert_eq!(n, 3);
        let got = unsafe { (*argv.add(2)).to_string().unwrap() };
        unsafe { LocalFree(Some(HLOCAL(argv as _))) };
        assert_eq!(got, value);
    }

    #[test]
    fn service_takes_only_start() {
        let e = Elevated::parse(SERVICE, "start").unwrap();
        assert_eq!(e, Elevated::StartService);
        assert_eq!(Elevated::parse(SERVICE, "\"start\"").unwrap(), e);
        assert_eq!(e.request("amr"), None, "goes to the service manager, not the agent");
        assert_eq!(from_args(&args(&[e.flag(), &e.value()])), Some(Ok(Elevated::StartService)));
        for bad in ["", "stop", "install", "start now", "uninstall"] {
            assert!(Elevated::parse(SERVICE, bad).is_err(), "{bad}");
        }
        assert!(matches!(from_args(&args(&[SERVICE])), Some(Err(_))));
        assert!(matches!(from_args(&args(&[SERVICE, "start", "--demo"])), Some(Err(_))));
    }

    #[test]
    fn exit_codes_map_to_outcomes() {
        assert_eq!(exit_outcome(0), Outcome::Done);
        assert_eq!(exit_outcome(1), Outcome::Declined);
        assert!(matches!(exit_outcome(2), Outcome::Failed(_)));
        assert_eq!(exit_outcome(EXIT_EXPIRED), Outcome::Expired);
        assert_eq!(exit_outcome(EXIT_UNREACHABLE), Outcome::Unreachable);
        assert_eq!(exit_outcome(EXIT_REFUSED), Outcome::Refused);
        assert_eq!(exit_outcome(crate::service::EXIT_REINSTALL), Outcome::Reinstall);
        assert_eq!(exit_outcome(crate::service::EXIT_NOT_STARTED), Outcome::NotStarted);
        assert!(matches!(exit_outcome(77), Outcome::Failed(m) if m.contains("77")));
    }

    #[test]
    fn agent_failures_become_distinct_exit_codes() {
        use crate::client::ClientError;
        let agent = |m: &str| ClientError::Agent(m.into());
        assert_eq!(exit_for(&agent("this plan has expired; plan the action again")), EXIT_EXPIRED);
        assert_eq!(exit_for(&agent("unknown plan_id; plan the action again")), EXIT_EXPIRED);
        assert_eq!(exit_for(&agent("plan_id is not one this agent issues")), EXIT_EXPIRED);
        assert_eq!(exit_for(&agent("Update apps is already running")), EXIT_REFUSED);
        assert_eq!(exit_for(&ClientError::Timeout), EXIT_UNREACHABLE);
        assert_eq!(exit_for(&ClientError::Protocol("x".into())), EXIT_UNREACHABLE);
    }

    #[test]
    fn the_footer_says_how_long_the_plan_lasts_and_whether_undo_exists() {
        use khandaq_core::ActionPlan;
        let strings = Strings::load(crate::format::Lang::En);
        let mut plan = ActionPlan {
            action_id: "fix.setting".into(),
            args: Default::default(),
            summary: "s".into(),
            items: vec![],
            reboot_may_be_required: false,
            warnings: vec![],
            planned_at: UtcTimestamp::now(),
        };
        let planned =
            |plan: &ActionPlan| PlannedAction { plan_id: ID.into(), plan: plan.clone(), expires_at: UtcTimestamp::now(), planned_by: None };
        assert!(!plan_footer(&strings, &planned(&plan)).contains("undo"));
        plan.args.insert("run".into(), "abc".into());
        let footer = plan_footer(&strings, &planned(&plan));
        assert!(footer.starts_with("Valid until "), "{footer}");
        assert!(footer.contains("undo"), "{footer}");
    }
}
