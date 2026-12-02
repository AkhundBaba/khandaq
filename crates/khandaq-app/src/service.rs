//! "Start protection": starting, or repairing, the agent service from the app
//! when it is not answering.
//!
//! Two halves, so the part that runs as administrator stays small:
//!
//! - The app, as the signed-in person, only *reads* the service's state
//!   ([`query`]: every user may query a service on Windows; `systemctl show`
//!   needs no rights on Linux) and decides what would fix it ([`plan`]). That
//!   choice picks the button's words ("Start", "Restart", "Repair") and tells
//!   the app when no button can help (the agent program itself is gone: the
//!   installer has to put it back, [`Plan::Reinstall`]).
//! - The elevated helper (`khandaq-app --service start`, started through UAC
//!   through the platform's administrator prompt by `elevate::spawn`) takes no other value, reads the state again
//!   itself, never trusting the unelevated side, and carries out the same plan
//!   ([`run_elevated`]). It never runs anything but the service manager and the
//!   installed agent program at a fixed, administrator-only path ([`installed_agent`]),
//!   and exits as soon as the service runs (or has visibly failed).
//!
//! What the steps are:
//!
//! | Found | Steps |
//! |---|---|
//! | not registered, agent installed | `khandaq-agent service install` (+ `sc sidtype` on Windows), start |
//! | registered, its program missing, agent installed | point the service at the installed agent, start |
//! | disabled (or masked) | set to automatic start (unmask, enable), start |
//! | stopped, failed, starting, stopping | start (waits for a start or stop under way) |
//! | running but not answering | stop, start |
//! | agent program missing | nothing here: [`Plan::Reinstall`] |
//!
//! On Windows the installed agent must sit in the app's own folder under
//! Program Files (where the installer puts both): a LocalSystem service must
//! never be pointed at a program an ordinary user can replace. On Linux it is
//! `/usr/bin/khandaq-agent`, root-owned all the way up. On macOS it is
//! `/usr/local/libexec/al-khandaq/khandaq-agent`, checked the same way.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::Serialize;

/// How long the helper waits for the service to report running (or stopped).
const WAIT: Duration = Duration::from_secs(45);
/// How long a stopped service may take to show the start under way.
const SETTLE: Duration = Duration::from_secs(5);

/// What the service manager says about the agent service.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Running,
    Starting,
    Stopping,
    Stopped,
    /// Not registered with the service manager.
    Missing,
    /// The service manager could not be asked (no systemd, an error).
    Unknown,
}

/// The service as found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    pub state: State,
    /// Windows: start type Disabled. Linux: the unit is disabled or masked.
    pub disabled: bool,
    /// Linux: the unit is masked (`systemctl unmask` before enabling).
    pub masked: bool,
    /// The program the service is registered to run is missing.
    pub program_missing: bool,
}

/// The agent program the installer put on this computer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Agent {
    pub path: PathBuf,
    pub present: bool,
    /// Only administrators (root) can change it or any folder above it.
    pub trusted: bool,
}

/// One change, in the order [`plan`] lists them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Step {
    /// Register the service from the installed agent (`service install`).
    Register,
    /// Point the registered service at the installed agent.
    Repoint,
    /// Automatic start (Windows); unmask and enable (Linux).
    Enable,
    Stop,
    Start,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Plan {
    Steps(Vec<Step>),
    /// The agent program is missing (or not where it is safe to run as a
    /// service): only the installer can repair this.
    Reinstall,
    /// No service manager this app knows how to drive (no systemd, an error).
    Manual,
}

impl Plan {
    /// The button the UI shows: `start`, `restart`, `repair`, `reinstall` or `manual`.
    pub fn kind(&self) -> &'static str {
        match self {
            Plan::Steps(s) if s.iter().any(|s| matches!(s, Step::Register | Step::Repoint | Step::Enable)) => "repair",
            Plan::Steps(s) if s.contains(&Step::Stop) => "restart",
            Plan::Steps(_) => "start",
            Plan::Reinstall => "reinstall",
            Plan::Manual => "manual",
        }
    }
}

/// What would get the service running. Pure: [`query`] and [`installed_agent`] supply the facts.
pub fn plan(found: &Found, agent: &Agent) -> Plan {
    let usable = agent.present && agent.trusted;
    let mut steps = Vec::new();
    match found.state {
        State::Unknown => return Plan::Manual,
        State::Missing if usable => return Plan::Steps(vec![Step::Register, Step::Start]),
        State::Missing => return Plan::Reinstall,
        _ if found.program_missing && !usable => return Plan::Reinstall,
        _ if found.program_missing => steps.push(Step::Repoint),
        _ => {}
    }
    if found.disabled {
        steps.push(Step::Enable);
    }
    // Running yet not answering (hung, or its endpoint taken): start it afresh.
    if found.state == State::Running && !found.program_missing {
        steps.push(Step::Stop);
    }
    steps.push(Step::Start);
    Plan::Steps(steps)
}

/// The program path in a Windows service command line: quoted, or unquoted up
/// to the first `.exe`, or up to the first space.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn image_program(command_line: &str) -> PathBuf {
    let s = command_line.trim();
    if let Some(rest) = s.strip_prefix('"') {
        return PathBuf::from(rest.split('"').next().unwrap_or(rest));
    }
    let lower = s.to_ascii_lowercase();
    match lower.find(".exe") {
        Some(i) => PathBuf::from(&s[..i + 4]),
        None => PathBuf::from(s.split(' ').next().unwrap_or(s)),
    }
}

/// `path` lies inside `root`, comparing whole components without regard to case (Windows paths).
#[cfg_attr(not(windows), allow(dead_code))]
pub fn inside_ignoring_case(path: &Path, root: &Path) -> bool {
    let lower = |p: &Path| p.components().map(|c| c.as_os_str().to_string_lossy().to_lowercase()).collect::<Vec<_>>();
    let (p, r) = (lower(path), lower(root));
    !r.is_empty() && p.len() > r.len() && p[..r.len()] == r[..]
}

/// `systemctl show` output (`Key=value` lines) for the agent unit.
#[cfg(any(test, all(unix, not(target_os = "macos"))))]
pub fn parse_systemctl_show(text: &str) -> Found {
    let get = |key: &str| text.lines().find_map(|l| l.strip_prefix(key)?.strip_prefix('=')).unwrap_or("").trim();
    let masked = get("LoadState") == "masked" || get("UnitFileState").starts_with("masked");
    let state = match (get("LoadState"), get("ActiveState")) {
        ("not-found", _) => State::Missing,
        ("", _) => State::Unknown,
        (_, "active" | "reloading") => State::Running,
        (_, "activating") => State::Starting,
        (_, "deactivating") => State::Stopping,
        (_, "inactive" | "failed") => State::Stopped,
        _ => State::Unknown,
    };
    let disabled = masked || get("UnitFileState") == "disabled";
    Found { state, disabled, masked, program_missing: false }
}

/// The service, the installed agent and the plan, as the signed-in person sees them.
#[derive(Debug, Clone, Serialize)]
pub struct Check {
    pub kind: &'static str,
    pub state: State,
}

pub fn check() -> Check {
    let found = query(SERVICE);
    let plan = plan(&found, &installed_agent());
    Check { kind: plan.kind(), state: found.state }
}

/// Helper exit codes for this change, besides `elevate::EXIT_DONE` and `EXIT_FAILED`.
pub const EXIT_REINSTALL: i32 = 6;
pub const EXIT_NOT_STARTED: i32 = 7;

/// The elevated side of "Start protection": read the state again, carry out
/// the plan, wait for the service. Returns the helper's exit code.
pub fn run_elevated(strings: &crate::format::Strings) -> i32 {
    let found = query(SERVICE);
    let agent = installed_agent();
    let steps = match plan(&found, &agent) {
        Plan::Steps(steps) => steps,
        Plan::Reinstall => return EXIT_REINSTALL,
        Plan::Manual => {
            crate::elevate::show_error(strings, "this computer's service manager cannot be driven from the app");
            return crate::elevate::EXIT_FAILED;
        }
    };
    tracing::info!("starting the agent service: {found:?}, {steps:?}");
    for step in steps {
        if let Err(message) = os::apply(step, &agent.path) {
            crate::elevate::show_error(strings, &message);
            return crate::elevate::EXIT_FAILED;
        }
    }
    match wait_for(SERVICE, State::Running) {
        State::Running => crate::elevate::EXIT_DONE,
        _ => EXIT_NOT_STARTED,
    }
}

/// Polls until the service reaches `want`, settles in another state, or [`WAIT`] passes.
fn wait_for(name: &str, want: State) -> State {
    let started = Instant::now();
    loop {
        let state = query(name).state;
        let settled = !matches!(state, State::Starting | State::Stopping);
        // Right after a start request the service may still show Stopped for
        // a moment; only believe a settled other state after a few seconds.
        if state == want || (settled && started.elapsed() >= SETTLE) || started.elapsed() >= WAIT {
            return state;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

#[cfg(windows)]
pub const SERVICE: &str = khandaq_core::agent_link::WINDOWS_SERVICE;
#[cfg(all(unix, not(target_os = "macos")))]
pub const SERVICE: &str = "khandaq-agent.service";
#[cfg(target_os = "macos")]
pub const SERVICE: &str = "org.alkhandaq.agent";

pub use os::{installed_agent, query, reinstall};

#[cfg(windows)]
mod os {
    use std::os::windows::process::CommandExt;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::time::{Duration, Instant};

    use windows::Win32::Foundation::{ERROR_SERVICE_ALREADY_RUNNING, ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SERVICE_NOT_ACTIVE};
    use windows::Win32::System::Services::{
        ChangeServiceConfigW, CloseServiceHandle, ControlService, ENUM_SERVICE_TYPE, OpenSCManagerW, OpenServiceW, QUERY_SERVICE_CONFIGW,
        QueryServiceConfigW, QueryServiceStatus, SC_HANDLE, SC_MANAGER_CONNECT, SERVICE_AUTO_START, SERVICE_CHANGE_CONFIG,
        SERVICE_CONTROL_STOP, SERVICE_DISABLED, SERVICE_ERROR, SERVICE_NO_CHANGE, SERVICE_QUERY_CONFIG, SERVICE_QUERY_STATUS,
        SERVICE_RUNNING, SERVICE_START, SERVICE_START_PENDING, SERVICE_START_TYPE, SERVICE_STATUS, SERVICE_STOP, SERVICE_STOP_PENDING,
        SERVICE_STOPPED, StartServiceW,
    };
    use windows::core::{HSTRING, PCWSTR};

    use super::{Agent, Found, SERVICE, State, Step};

    /// No console window flashes up for `sc.exe` or the agent.
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const AGENT_EXE: &str = "khandaq-agent.exe";

    struct Handle(SC_HANDLE);
    impl Drop for Handle {
        fn drop(&mut self) {
            // SAFETY: we own the handle.
            let _ = unsafe { CloseServiceHandle(self.0) };
        }
    }

    fn open(name: &str, access: u32) -> windows::core::Result<Handle> {
        // SAFETY: plain calls; the guards close the handles.
        unsafe {
            let scm = Handle(OpenSCManagerW(None, None, SC_MANAGER_CONNECT)?);
            Ok(Handle(OpenServiceW(scm.0, &HSTRING::from(name), access)?))
        }
    }

    fn status(svc: &Handle) -> Option<u32> {
        let mut s = SERVICE_STATUS::default();
        // SAFETY: valid handle and out-pointer.
        unsafe { QueryServiceStatus(svc.0, &mut s) }.ok()?;
        Some(s.dwCurrentState.0)
    }

    /// The registered command line and start type.
    fn config(svc: &Handle) -> Option<(String, SERVICE_START_TYPE)> {
        let mut needed = 0u32;
        // SAFETY: size query, then an 8-byte aligned buffer of that size.
        unsafe {
            let _ = QueryServiceConfigW(svc.0, None, 0, &mut needed);
            if needed == 0 {
                return None;
            }
            let mut buf = vec![0u64; (needed as usize).div_ceil(8)];
            let cfg = buf.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>();
            QueryServiceConfigW(svc.0, Some(cfg), needed, &mut needed).ok()?;
            Some(((*cfg).lpBinaryPathName.to_string().ok()?, (*cfg).dwStartType))
        }
    }

    /// Read only; works for every signed-in user.
    pub fn query(name: &str) -> Found {
        let unknown = Found { state: State::Unknown, disabled: false, masked: false, program_missing: false };
        let svc = match open(name, SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG) {
            Ok(s) => s,
            Err(e) if e.code() == ERROR_SERVICE_DOES_NOT_EXIST.to_hresult() => return Found { state: State::Missing, ..unknown },
            Err(_) => return unknown,
        };
        let state = match status(&svc).map(windows::Win32::System::Services::SERVICE_STATUS_CURRENT_STATE) {
            Some(SERVICE_RUNNING) => State::Running,
            Some(SERVICE_START_PENDING) => State::Starting,
            Some(SERVICE_STOP_PENDING) => State::Stopping,
            Some(SERVICE_STOPPED) => State::Stopped,
            // Paused and continuing are not states the agent uses; starting it again is right.
            Some(_) => State::Stopped,
            None => return unknown,
        };
        let Some((command_line, start)) = config(&svc) else { return Found { state, ..unknown } };
        let program = super::image_program(&command_line);
        Found { state, disabled: start == SERVICE_DISABLED, masked: false, program_missing: !program.is_file() }
    }

    /// `ProgramFilesDir` from the registry (not `%ProgramFiles%`, which the caller sets).
    fn program_files() -> Option<PathBuf> {
        let key =
            winreg::RegKey::predef(winreg::enums::HKEY_LOCAL_MACHINE).open_subkey(r"SOFTWARE\Microsoft\Windows\CurrentVersion").ok()?;
        key.get_value::<String, _>("ProgramFilesDir").ok().map(PathBuf::from)
    }

    fn system32() -> PathBuf {
        let root = winreg::RegKey::predef(winreg::enums::HKEY_LOCAL_MACHINE)
            .open_subkey(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion")
            .and_then(|k| k.get_value::<String, _>("SystemRoot"))
            .unwrap_or_else(|_| r"C:\Windows".into());
        PathBuf::from(root).join("System32")
    }

    /// `khandaq-agent.exe` next to this app; trusted only under Program Files.
    pub fn installed_agent() -> Agent {
        let path = std::env::current_exe().ok().and_then(|e| Some(e.parent()?.join(AGENT_EXE))).unwrap_or_else(|| PathBuf::from(AGENT_EXE));
        let trusted = program_files().is_some_and(|pf| super::inside_ignoring_case(&path, &pf));
        Agent { present: path.is_file(), trusted, path }
    }

    fn run(program: &Path, args: &[&str]) -> Result<(), String> {
        let out = Command::new(program)
            .args(args)
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| format!("cannot run {}: {e}", program.display()))?;
        if out.status.success() {
            return Ok(());
        }
        let said = String::from_utf8_lossy(if out.stderr.is_empty() { &out.stdout } else { &out.stderr }).trim().to_owned();
        Err(format!("`{} {}` failed ({}): {said}", program.display(), args.join(" "), out.status))
    }

    fn change_config(start: SERVICE_START_TYPE, command_line: Option<&str>) -> Result<(), String> {
        let svc = open(SERVICE, SERVICE_CHANGE_CONFIG).map_err(|e| e.message())?;
        let line = command_line.map(HSTRING::from);
        let path = line.as_ref().map_or(PCWSTR::null(), |l| PCWSTR(l.as_ptr()));
        // SAFETY: valid handle; null pointers leave the other settings unchanged.
        unsafe {
            ChangeServiceConfigW(
                svc.0,
                ENUM_SERVICE_TYPE(SERVICE_NO_CHANGE),
                start,
                SERVICE_ERROR(SERVICE_NO_CHANGE),
                path,
                PCWSTR::null(),
                None,
                PCWSTR::null(),
                PCWSTR::null(),
                PCWSTR::null(),
                PCWSTR::null(),
            )
        }
        .map_err(|e| e.message())
    }

    fn wait_state(svc: &Handle, want: windows::Win32::System::Services::SERVICE_STATUS_CURRENT_STATE) -> bool {
        let deadline = Instant::now() + Duration::from_secs(30);
        while Instant::now() < deadline {
            if status(svc) == Some(want.0) {
                return true;
            }
            std::thread::sleep(Duration::from_millis(250));
        }
        false
    }

    /// One step, as administrator.
    pub fn apply(step: Step, agent: &Path) -> Result<(), String> {
        match step {
            // What the installers do: the agent registers itself (automatic
            // start, restart on failure), then the service SID type.
            Step::Register => {
                run(agent, &["service", "install"])?;
                run(&system32().join("sc.exe"), &["sidtype", SERVICE, "unrestricted"])
            }
            Step::Repoint => change_config(SERVICE_START_TYPE(SERVICE_NO_CHANGE), Some(&format!("\"{}\" service run", agent.display()))),
            Step::Enable => change_config(SERVICE_AUTO_START, None),
            Step::Stop => {
                let svc = open(SERVICE, SERVICE_STOP | SERVICE_QUERY_STATUS).map_err(|e| e.message())?;
                let mut s = SERVICE_STATUS::default();
                // SAFETY: valid handle and out-pointer.
                match unsafe { ControlService(svc.0, SERVICE_CONTROL_STOP, &mut s) } {
                    Err(e) if e.code() != ERROR_SERVICE_NOT_ACTIVE.to_hresult() => return Err(e.message()),
                    _ => {}
                }
                if wait_state(&svc, SERVICE_STOPPED) { Ok(()) } else { Err("the service did not stop within 30 seconds".into()) }
            }
            Step::Start => {
                let svc = open(SERVICE, SERVICE_START | SERVICE_QUERY_STATUS).map_err(|e| e.message())?;
                if status(&svc) == Some(SERVICE_STOP_PENDING.0) {
                    wait_state(&svc, SERVICE_STOPPED);
                }
                // SAFETY: valid handle; no arguments.
                match unsafe { StartServiceW(svc.0, None) } {
                    Err(e) if e.code() != ERROR_SERVICE_ALREADY_RUNNING.to_hresult() => Err(e.message()),
                    _ => Ok(()),
                }
            }
        }
    }

    /// The MSI's upgrade code, the same in every Al-Khandaq MSI (packaging/windows/Product.wxs).
    const UPGRADE_CODE: &str = "B6535E8F-15E8-437E-9663-9361F2004ECE";

    /// Starts the installer's repair (`msiexec /fa`), which asks for
    /// administrator approval itself. `Err` when Al-Khandaq was not installed
    /// from the MSI (the Inno setup has no repair).
    pub fn reinstall() -> Result<(), String> {
        let packed = super::pack_guid(UPGRADE_CODE).ok_or("bad upgrade code")?;
        let key = winreg::RegKey::predef(winreg::enums::HKEY_LOCAL_MACHINE)
            .open_subkey(format!(r"SOFTWARE\Classes\Installer\UpgradeCodes\{packed}"))
            .map_err(|_| "Al-Khandaq was not installed from its MSI".to_owned())?;
        let product = key
            .enum_values()
            .filter_map(Result::ok)
            .find_map(|(name, _)| super::pack_guid(&name))
            .ok_or("no installed Al-Khandaq MSI product")?;
        Command::new(system32().join("msiexec.exe"))
            .args(["/fa", &format!("{{{product}}}")])
            .spawn()
            .map(drop)
            .map_err(|e| format!("cannot start the installer: {e}"))
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
mod os {
    use std::path::{Path, PathBuf};
    use std::process::Command;

    use super::{Agent, Found, SERVICE, State, Step};

    const AGENT: &str = "/usr/bin/khandaq-agent";

    fn systemctl() -> Option<PathBuf> {
        khandaq_core::safe::unix::system_binary("systemctl")
    }

    /// `systemctl show`; read only, no rights needed.
    pub fn query(name: &str) -> Found {
        let unknown = Found { state: State::Unknown, disabled: false, masked: false, program_missing: false };
        if !Path::new("/run/systemd/system").is_dir() {
            return unknown;
        }
        let Some(systemctl) = systemctl() else { return unknown };
        match Command::new(systemctl).args(["show", name, "-p", "LoadState", "-p", "ActiveState", "-p", "UnitFileState"]).output() {
            Ok(out) if out.status.success() => {
                let mut found = super::parse_systemctl_show(&String::from_utf8_lossy(&out.stdout));
                found.program_missing = found.state != State::Missing && !Path::new(AGENT).is_file();
                found
            }
            _ => unknown,
        }
    }

    pub fn installed_agent() -> Agent {
        let path = PathBuf::from(AGENT);
        Agent { present: path.is_file(), trusted: crate::elevate::unsafe_ancestor(&path).is_none(), path }
    }

    fn run(program: &Path, args: &[&str]) -> Result<(), String> {
        let out = Command::new(program).args(args).output().map_err(|e| format!("cannot run {}: {e}", program.display()))?;
        if out.status.success() {
            return Ok(());
        }
        let said = String::from_utf8_lossy(if out.stderr.is_empty() { &out.stdout } else { &out.stderr }).trim().to_owned();
        Err(format!("`{} {}` failed ({}): {said}", program.display(), args.join(" "), out.status))
    }

    /// One step, as root.
    pub fn apply(step: Step, agent: &Path) -> Result<(), String> {
        let systemctl = systemctl().ok_or("cannot find systemctl")?;
        match step {
            // Writes the unit to /etc/systemd/system and enables it.
            Step::Register => run(agent, &["service", "install"]),
            // The packaged unit names /usr/bin/khandaq-agent; there is nothing to re-point.
            Step::Repoint => Err(format!("{} is missing; reinstall Al-Khandaq", agent.display())),
            Step::Enable => {
                run(&systemctl, &["unmask", SERVICE])?;
                run(&systemctl, &["enable", SERVICE])
            }
            Step::Stop => run(&systemctl, &["stop", SERVICE]),
            Step::Start => {
                // A unit that failed too often refuses to start until this.
                let _ = run(&systemctl, &["reset-failed", SERVICE]);
                run(&systemctl, &["start", SERVICE])
            }
        }
    }

    /// Packages are reinstalled with the package manager, in a terminal.
    pub fn reinstall() -> Result<(), String> {
        Err("reinstall the khandaq package with your package manager".into())
    }
}

#[cfg(target_os = "macos")]
#[path = "service_macos.rs"]
mod os;

/// A GUID in the Windows Installer's packed registry form, or back (the
/// transform is its own inverse): the first three groups reversed, the rest
/// with each byte's two digits swapped. Accepts braces and dashes or neither.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn pack_guid(guid: &str) -> Option<String> {
    let hex: Vec<char> = guid.chars().filter(|c| !matches!(c, '{' | '}' | '-')).collect();
    if hex.len() != 32 || !hex.iter().all(char::is_ascii_hexdigit) {
        return None;
    }
    let mut out = String::with_capacity(36);
    for (start, len) in [(0, 8), (8, 4), (12, 4)] {
        out.extend(hex[start..start + len].iter().rev());
    }
    for pair in hex[16..].chunks(2) {
        out.push(pair[1]);
        out.push(pair[0]);
    }
    let packed_input = !guid.contains('-');
    Some(if packed_input {
        // Unpacking: give the usual dashed form back.
        format!("{}-{}-{}-{}-{}", &out[..8], &out[8..12], &out[12..16], &out[16..20], &out[20..]).to_uppercase()
    } else {
        out.to_uppercase()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found(state: State) -> Found {
        Found { state, disabled: false, masked: false, program_missing: false }
    }

    fn agent(present: bool, trusted: bool) -> Agent {
        Agent { path: PathBuf::from("agent"), present, trusted }
    }

    #[test]
    fn a_stopped_service_is_started() {
        let a = agent(true, true);
        assert_eq!(plan(&found(State::Stopped), &a), Plan::Steps(vec![Step::Start]));
        assert_eq!(plan(&found(State::Starting), &a), Plan::Steps(vec![Step::Start]));
        assert_eq!(plan(&found(State::Stopping), &a), Plan::Steps(vec![Step::Start]));
        assert_eq!(plan(&found(State::Stopped), &a).kind(), "start");
        // Starting needs no agent program of our own: the registered one runs.
        assert_eq!(plan(&found(State::Stopped), &agent(false, false)), Plan::Steps(vec![Step::Start]));
    }

    #[test]
    fn a_running_service_that_does_not_answer_is_restarted() {
        let p = plan(&found(State::Running), &agent(true, true));
        assert_eq!(p, Plan::Steps(vec![Step::Stop, Step::Start]));
        assert_eq!(p.kind(), "restart");
    }

    #[test]
    fn a_disabled_service_is_enabled_first() {
        let f = Found { disabled: true, ..found(State::Stopped) };
        let p = plan(&f, &agent(true, true));
        assert_eq!(p, Plan::Steps(vec![Step::Enable, Step::Start]));
        assert_eq!(p.kind(), "repair");
    }

    #[test]
    fn a_missing_service_is_registered_from_the_installed_agent_only() {
        assert_eq!(plan(&found(State::Missing), &agent(true, true)), Plan::Steps(vec![Step::Register, Step::Start]));
        assert_eq!(plan(&found(State::Missing), &agent(false, true)), Plan::Reinstall);
        // A program an ordinary user could replace never becomes a service.
        assert_eq!(plan(&found(State::Missing), &agent(true, false)), Plan::Reinstall);
    }

    #[test]
    fn a_service_whose_program_is_gone_is_repointed_or_reinstalled() {
        let f = Found { program_missing: true, ..found(State::Stopped) };
        assert_eq!(plan(&f, &agent(true, true)), Plan::Steps(vec![Step::Repoint, Step::Start]));
        assert_eq!(plan(&f, &agent(false, true)), Plan::Reinstall);
        assert_eq!(plan(&f, &agent(true, true)).kind(), "repair");
        assert_eq!(Plan::Reinstall.kind(), "reinstall");
    }

    #[test]
    fn no_service_manager_means_manual() {
        assert_eq!(plan(&found(State::Unknown), &agent(true, true)), Plan::Manual);
        assert_eq!(Plan::Manual.kind(), "manual");
    }

    #[test]
    fn service_command_lines_name_their_program() {
        assert_eq!(
            image_program(r#""C:\Program Files\Al-Khandaq\khandaq-agent.exe" service run"#),
            PathBuf::from(r"C:\Program Files\Al-Khandaq\khandaq-agent.exe")
        );
        assert_eq!(image_program(r"C:\Tools\KHANDAQ-AGENT.EXE service run"), PathBuf::from(r"C:\Tools\KHANDAQ-AGENT.EXE"));
        assert_eq!(image_program("agent run"), PathBuf::from("agent"));
    }

    /// Windows paths: only Windows splits them at backslashes.
    #[cfg(windows)]
    #[test]
    fn program_files_containment_ignores_case_but_not_components() {
        let pf = Path::new(r"C:\Program Files");
        assert!(inside_ignoring_case(Path::new(r"C:\PROGRAM FILES\Al-Khandaq\khandaq-agent.exe"), pf));
        assert!(!inside_ignoring_case(Path::new(r"C:\Program Files Evil\khandaq-agent.exe"), pf));
        assert!(!inside_ignoring_case(Path::new(r"C:\Users\x\khandaq-agent.exe"), pf));
        assert!(!inside_ignoring_case(pf, pf));
    }

    #[test]
    fn systemctl_show_is_read() {
        let f = parse_systemctl_show("LoadState=loaded\nActiveState=failed\nUnitFileState=enabled\n");
        assert_eq!(f, found(State::Stopped));
        let f = parse_systemctl_show("LoadState=loaded\nActiveState=active\nUnitFileState=disabled\n");
        assert_eq!(f, Found { disabled: true, ..found(State::Running) });
        let f = parse_systemctl_show("LoadState=masked\nActiveState=inactive\nUnitFileState=masked\n");
        assert_eq!(f, Found { disabled: true, masked: true, ..found(State::Stopped) });
        assert_eq!(parse_systemctl_show("LoadState=not-found\nActiveState=inactive\n").state, State::Missing);
        assert_eq!(parse_systemctl_show("").state, State::Unknown);
        assert_eq!(parse_systemctl_show("LoadState=loaded\nActiveState=activating\n").state, State::Starting);
    }

    #[test]
    fn guids_pack_as_windows_installer_stores_them() {
        // The Al-Khandaq upgrade code and its registry key name.
        assert_eq!(pack_guid("B6535E8F-15E8-437E-9663-9361F2004ECE").as_deref(), Some("F8E5356B8E51E734693639162F00E4EC"));
        assert_eq!(pack_guid("F8E5356B8E51E734693639162F00E4EC").as_deref(), Some("B6535E8F-15E8-437E-9663-9361F2004ECE"));
        assert_eq!(pack_guid("{B6535E8F-15E8-437E-9663-9361F2004ECE}").as_deref(), Some("F8E5356B8E51E734693639162F00E4EC"));
        assert_eq!(pack_guid("not a guid"), None);
    }

    /// Read only, against services that are not Al-Khandaq's: a name nobody
    /// registers, and the Event Log, which always runs.
    #[cfg(windows)]
    #[test]
    fn the_service_manager_is_read_without_rights() {
        assert_eq!(query("KhandaqTest4B-no-such-service").state, State::Missing);
        let event_log = query("EventLog");
        assert_eq!(event_log.state, State::Running);
        assert!(!event_log.disabled && !event_log.program_missing, "{event_log:?}");
    }

    /// Read only: a unit nobody installs is missing (or unknown without systemd).
    #[cfg(all(unix, not(target_os = "macos")))]
    #[test]
    fn systemd_is_read_without_rights() {
        let state = query("khandaq-test-4b-no-such-unit.service").state;
        let systemd = Path::new("/run/systemd/system").is_dir();
        assert_eq!(state, if systemd { State::Missing } else { State::Unknown });
    }

    /// The test binary is not under Program Files, so it never counts as an installed agent.
    #[test]
    fn a_build_folder_agent_is_not_trusted() {
        let a = installed_agent();
        assert!(!a.trusted || !cfg!(windows), "{a:?}");
    }
}
