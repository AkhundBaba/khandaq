//! The upgrade helper: `khandaq-agent update-run --plan <file>`.
//!
//! The service cannot replace itself while running, so it copies its own
//! executable into the protected staging folder and starts that copy as a
//! detached process (Windows: `DETACHED_PROCESS`, breaking away from any
//! job; Linux: a transient `systemd-run` unit outside the service's cgroup;
//! macOS: a new session, so launchd's stop of the agent's job (it signals
//! the job's process group) does not reach it), so the package's restart of
//! the service does not kill it. The helper:
//!
//! 0. re-hashes the package against the size and SHA-256 the signed
//!    manifest gave (carried in the plan), right before running it, and the
//!    N-1 package right before a rollback; a mismatch refuses the step;
//! 1. runs the installer (`msiexec /i`, the Inno setup, `apt-get install`,
//!    `rpm -U`, `installer -pkg`), which stops, replaces and restarts the
//!    service (on macOS the package's postinstall runs `service install`);
//! 2. waits for the new version's heartbeat (`state/heartbeat.json`, written
//!    by every agent every 30 s) within the health timeout;
//! 3. if it does not come, reinstalls the previous package (N-1) and waits
//!    for the old version's heartbeat;
//! 4. on success keeps the new package as the next N-1; writes the result
//!    (`state/update-result.json`) for the agent to report.

use std::path::{Path, PathBuf};
use std::time::Duration;

use khandaq_core::selfupdate::UpgradeResult;
use khandaq_time::UtcTimestamp;
use serde::{Deserialize, Serialize};

pub const HEARTBEAT: &str = "heartbeat.json";
pub const RESULT: &str = "update-result.json";
pub const PLAN: &str = "update-plan.json";

/// A package's size and SHA-256, as verified when it was staged.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Digest {
    pub size: u64,
    pub sha256: String,
}

impl Digest {
    pub fn of(path: &Path) -> Result<Self, String> {
        khandaq_update::sha256_file(path).map(|(size, sha256)| Self { size, sha256 }).map_err(|e| e.to_string())
    }

    /// The file still has this size and hash.
    pub fn check(&self, path: &Path) -> Result<(), String> {
        if self.sha256.len() != 64 {
            return Err("no verified hash recorded".into());
        }
        khandaq_update::verify_digest(path, self.size, &self.sha256).map_err(|e| e.to_string())
    }
}

/// What the service hands the helper.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Plan {
    pub run_id: String,
    pub from: String,
    pub to: String,
    /// `msi`, `exe`, `deb`, `rpm`, `pkg`, `pkg-agent`.
    pub kind: String,
    pub package: PathBuf,
    /// The signed manifest's size and SHA-256 of `package`.
    pub package_digest: Digest,
    pub rollback: Option<PathBuf>,
    /// Of `rollback`: from the manifest, or measured when the kept package was staged.
    #[serde(default)]
    pub rollback_digest: Option<Digest>,
    pub heartbeat: PathBuf,
    pub result: PathBuf,
    pub log_dir: PathBuf,
    /// The new package moves here after a healthy upgrade (the next N-1).
    pub keep_dir: PathBuf,
    pub health_timeout_secs: u64,
    /// Log the installer commands instead of running them (development builds).
    #[serde(default)]
    pub simulate: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Heartbeat {
    pub version: String,
    pub pid: u32,
    pub at: UtcTimestamp,
}

/// What the helper does to the machine; a fake in tests.
pub trait Machine {
    fn install(&self, kind: &str, package: &Path, log: &Path) -> Result<(), String>;
    /// Before reinstalling N-1: MSI refuses a downgrade (MajorUpgrade), so
    /// the new product is removed first. Others install over it.
    fn remove(&self, kind: &str, package: &Path, log: &Path) -> Result<(), String>;
    fn heartbeat(&self) -> Option<Heartbeat>;
    fn now(&self) -> UtcTimestamp;
    fn sleep(&self, d: Duration);
}

fn healthy(m: &dyn Machine, version: &str, since: UtcTimestamp, timeout: Duration) -> bool {
    let deadline = m.now() + khandaq_time::TimeDelta::from_std(timeout).unwrap_or(khandaq_time::TimeDelta::minutes(10));
    loop {
        if m.heartbeat().is_some_and(|h| h.version == version && h.at >= since) {
            return true;
        }
        if m.now() >= deadline {
            return false;
        }
        m.sleep(Duration::from_secs(5));
    }
}

fn log(plan: &Plan, what: &str) -> PathBuf {
    plan.log_dir.join(format!("update-{}-{what}.log", plan.to))
}

/// Runs the plan to the end and says how it went. Never panics on errors:
/// everything becomes the result's `detail`.
pub fn run(plan: &Plan, m: &dyn Machine) -> UpgradeResult {
    let timeout = Duration::from_secs(plan.health_timeout_secs);
    let result = |ok, rolled_back, detail: String| UpgradeResult {
        from: plan.from.clone(),
        to: plan.to.clone(),
        ok,
        rolled_back,
        detail,
        finished_at: m.now(),
    };
    if let Err(e) = plan.package_digest.check(&plan.package) {
        return result(
            false,
            false,
            format!("the package changed after it was verified ({e}); nothing was installed, {} still runs", plan.from),
        );
    }
    let started = m.now();
    let problem = match m.install(&plan.kind, &plan.package, &log(plan, "install")) {
        Err(e) => {
            // A failed MSI or package transaction rolls itself back.
            return if healthy(m, &plan.from, started, timeout) {
                result(false, false, format!("the installer failed ({e}); {} is still running", plan.from))
            } else {
                result(false, false, format!("the installer failed ({e}) and {} did not report back", plan.from))
            };
        }
        Ok(()) if healthy(m, &plan.to, started, timeout) => {
            keep(plan);
            return result(true, false, format!("{} installed and running", plan.to));
        }
        Ok(()) => format!("{} did not report healthy within {} s", plan.to, plan.health_timeout_secs),
    };
    let Some(previous) = &plan.rollback else {
        return result(false, false, format!("{problem}; no package of {} to go back to", plan.from));
    };
    if let Err(e) = plan.rollback_digest.as_ref().ok_or_else(|| "no verified hash".to_string()).and_then(|d| d.check(previous)) {
        return result(false, false, format!("{problem}; the package of {} failed its check ({e}), so it was not reinstalled", plan.from));
    }
    let back = m.now();
    if let Err(e) = m.remove(&plan.kind, &plan.package, &log(plan, "remove")) {
        return result(false, false, format!("{problem}; removing it for the rollback failed: {e}"));
    }
    if let Err(e) = m.install(&plan.kind, previous, &log(plan, "rollback")) {
        return result(false, false, format!("{problem}; reinstalling {} failed: {e}", plan.from));
    }
    if healthy(m, &plan.from, back, timeout) {
        result(false, true, format!("{problem}; rolled back to {}", plan.from))
    } else {
        result(false, true, format!("{problem}; reinstalled {} but it did not report back either", plan.from))
    }
}

/// The installed package becomes the only one kept (the next rollback target).
fn keep(plan: &Plan) {
    let Some(name) = plan.package.file_name() else { return };
    if std::fs::create_dir_all(&plan.keep_dir).is_err() {
        return;
    }
    if let Ok(rd) = std::fs::read_dir(&plan.keep_dir) {
        for e in rd.flatten() {
            if e.file_name() != name {
                let _ = std::fs::remove_file(e.path());
            }
        }
    }
    let _ = std::fs::copy(&plan.package, plan.keep_dir.join(name));
}

/// The real machine.
pub struct System {
    pub simulate: bool,
    pub heartbeat: PathBuf,
}

fn run_command(program: &Path, args: &[String], ok_codes: &[i32]) -> Result<(), String> {
    tracing::info!(program = %program.display(), ?args, "upgrade helper runs");
    let status = std::process::Command::new(program).args(args).status().map_err(|e| format!("{}: {e}", program.display()))?;
    match status.code() {
        Some(c) if ok_codes.contains(&c) => Ok(()),
        Some(c) => Err(format!("{} exited with {c}", program.display())),
        None => Err(format!("{} was killed", program.display())),
    }
}

/// The installer command for `kind`, as (program, arguments, success codes).
pub fn install_command(kind: &str, package: &Path, log: &Path) -> Result<(PathBuf, Vec<String>, Vec<i32>), String> {
    let pkg = package.display().to_string();
    let log = log.display().to_string();
    Ok(match kind {
        "msi" => (
            msiexec(),
            vec!["/i".into(), pkg, "/qn".into(), "/norestart".into(), "REBOOT=ReallySuppress".into(), "/l*v".into(), log],
            vec![0, 1641, 3010],
        ),
        "exe" => (
            package.to_path_buf(),
            vec!["/VERYSILENT".into(), "/SUPPRESSMSGBOXES".into(), "/NORESTART".into(), "/SP-".into(), format!("/LOG={log}")],
            vec![0],
        ),
        "deb" => (
            PathBuf::from("/usr/bin/apt-get"),
            vec!["install".into(), "-y".into(), "--allow-downgrades".into(), "-o".into(), "DPkg::Lock::Timeout=600".into(), pkg],
            vec![0],
        ),
        "rpm" => (PathBuf::from("/usr/bin/rpm"), vec!["-U".into(), "--oldpackage".into(), "--replacepkgs".into(), pkg], vec![0]),
        // Installer takes older versions too, which the N-1 rollback needs.
        "pkg" | "pkg-agent" => (PathBuf::from("/usr/sbin/installer"), vec!["-pkg".into(), pkg, "-target".into(), "/".into()], vec![0]),
        other => return Err(format!("unknown package kind {other:?}")),
    })
}

fn msiexec() -> PathBuf {
    let root = std::env::var_os("SystemRoot").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    root.join("System32").join("msiexec.exe")
}

impl Machine for System {
    fn install(&self, kind: &str, package: &Path, log: &Path) -> Result<(), String> {
        let (program, args, ok) = install_command(kind, package, log)?;
        if self.simulate {
            tracing::warn!(program = %program.display(), ?args, "SIMULATED install (update.dev_simulate_install): nothing runs");
            return Ok(());
        }
        // SAFETY of the environment: apt must never prompt.
        if kind == "deb" {
            // Only this helper process; nothing else runs here concurrently.
            unsafe { std::env::set_var("DEBIAN_FRONTEND", "noninteractive") };
        }
        run_command(&program, &args, &ok)
    }

    fn remove(&self, kind: &str, package: &Path, log: &Path) -> Result<(), String> {
        if kind != "msi" {
            return Ok(());
        }
        let args =
            vec!["/x".into(), package.display().to_string(), "/qn".into(), "/norestart".into(), "/l*v".into(), log.display().to_string()];
        if self.simulate {
            tracing::warn!(?args, "SIMULATED msiexec remove");
            return Ok(());
        }
        run_command(&msiexec(), &args, &[0, 1605, 1641, 3010])
    }

    fn heartbeat(&self) -> Option<Heartbeat> {
        serde_json::from_slice(&std::fs::read(&self.heartbeat).ok()?).ok()
    }

    fn now(&self) -> UtcTimestamp {
        UtcTimestamp::now()
    }

    fn sleep(&self, d: Duration) {
        std::thread::sleep(d);
    }
}

/// The `update-run` entry point.
pub fn helper_main(plan_path: &Path) -> std::process::ExitCode {
    let plan: Plan =
        match std::fs::read(plan_path).map_err(|e| e.to_string()).and_then(|b| serde_json::from_slice(&b).map_err(|e| e.to_string())) {
            Ok(p) => p,
            Err(e) => {
                eprintln!("update-run: cannot read {}: {e}", plan_path.display());
                return std::process::ExitCode::FAILURE;
            }
        };
    let _ = std::fs::create_dir_all(&plan.log_dir);
    let appender = tracing_appender::rolling::never(&plan.log_dir, format!("update-{}-helper.log", plan.to));
    let _ = tracing_subscriber::fmt().with_writer(appender).with_ansi(false).try_init();
    tracing::info!(from = %plan.from, to = %plan.to, kind = %plan.kind, simulate = plan.simulate, "upgrade helper started");
    let machine = System { simulate: plan.simulate, heartbeat: plan.heartbeat.clone() };
    let result = run(&plan, &machine);
    tracing::info!(ok = result.ok, rolled_back = result.rolled_back, detail = %result.detail, "upgrade helper finished");
    let body = serde_json::to_vec_pretty(&serde_json::json!({ "run_id": plan.run_id, "result": result })).unwrap_or_default();
    let tmp = plan.result.with_extension("json.new");
    let written = std::fs::write(&tmp, body).and_then(|_| std::fs::rename(&tmp, &plan.result));
    if let Err(e) = written {
        tracing::error!(error = %e, "could not write the upgrade result");
    }
    if result.ok { std::process::ExitCode::SUCCESS } else { std::process::ExitCode::FAILURE }
}

/// Copies this executable into `dir` and starts it detached on `plan`.
pub fn spawn_helper(dir: &Path, plan: &Path) -> Result<(), String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let name = if cfg!(windows) { "khandaq-update-helper.exe" } else { "khandaq-update-helper" };
    let helper = dir.join(name);
    std::fs::copy(&exe, &helper).map_err(|e| format!("copying the helper: {e}"))?;
    let args = ["update-run".to_string(), "--plan".to_string(), plan.display().to_string()];
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        const CREATE_BREAKAWAY_FROM_JOB: u32 = 0x0100_0000;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let base = DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW;
        let start = |flags| {
            std::process::Command::new(&helper)
                .args(&args)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .creation_flags(flags)
                .spawn()
        };
        // Breaking away fails inside a job that forbids it; then run inside it.
        start(base | CREATE_BREAKAWAY_FROM_JOB)
            .or_else(|_| start(base))
            .map(|_| ())
            .map_err(|e| format!("starting the upgrade helper: {e}"))
    }
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::process::CommandExt;
        std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o700)).map_err(|e| e.to_string())?;
        let mut cmd = std::process::Command::new(&helper);
        cmd.args(&args).stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null());
        // SAFETY: setsid is async-signal-safe; the child leaves the agent's
        // process group, which launchd signals when it stops the agent.
        unsafe {
            cmd.pre_exec(|| if libc::setsid() == -1 { Err(std::io::Error::last_os_error()) } else { Ok(()) });
        }
        cmd.spawn().map(drop).map_err(|e| format!("starting the upgrade helper: {e}"))
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o700)).map_err(|e| e.to_string())?;
        let unit = format!("khandaq-update-{}", UtcTimestamp::now().strftime("%Y%m%d%H%M%S"));
        // By absolute path: the agent is root, and $PATH is not ours to trust.
        let systemd_run = crate::service::tool("systemd-run")?;
        let status = std::process::Command::new(systemd_run)
            .args(["--unit", &unit, "--collect", "--quiet", "--no-block", "--property=KillMode=process"])
            .arg(&helper)
            .args(&args)
            .status()
            .map_err(|e| format!("systemd-run: {e}"))?;
        if status.success() { Ok(()) } else { Err(format!("systemd-run exited with {status}")) }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};

    use super::*;

    /// A machine whose installs change which version heartbeats, after `delay` ticks.
    struct Fake {
        clock: Cell<UtcTimestamp>,
        running: RefCell<String>,
        /// Version that heartbeats after each install; None: nothing does.
        installs: RefCell<Vec<Option<String>>>,
        fail_install: Cell<bool>,
        log: RefCell<Vec<String>>,
    }

    impl Fake {
        fn new(running: &str, after_installs: &[Option<&str>]) -> Self {
            Self {
                clock: Cell::new(UtcTimestamp::now()),
                running: RefCell::new(running.into()),
                installs: RefCell::new(after_installs.iter().map(|v| v.map(String::from)).collect()),
                fail_install: Cell::new(false),
                log: RefCell::new(Vec::new()),
            }
        }
    }

    impl Machine for Fake {
        fn install(&self, kind: &str, package: &Path, _log: &Path) -> Result<(), String> {
            self.log.borrow_mut().push(format!("install {kind} {}", package.display()));
            if self.fail_install.get() {
                return Err("exit 1603".into());
            }
            let next = self.installs.borrow_mut().remove(0);
            *self.running.borrow_mut() = next.unwrap_or_default();
            Ok(())
        }
        fn remove(&self, kind: &str, package: &Path, _log: &Path) -> Result<(), String> {
            self.log.borrow_mut().push(format!("remove {kind} {}", package.display()));
            Ok(())
        }
        fn heartbeat(&self) -> Option<Heartbeat> {
            let v = self.running.borrow().clone();
            (!v.is_empty()).then(|| Heartbeat { version: v, pid: 1, at: self.clock.get() })
        }
        fn now(&self) -> UtcTimestamp {
            self.clock.get()
        }
        fn sleep(&self, d: Duration) {
            self.clock.set(self.clock.get() + khandaq_time::TimeDelta::from_std(d).unwrap());
        }
    }

    fn plan_in(tag: &str, rollback: bool) -> Plan {
        let dir = std::env::temp_dir().join(format!("kq-helper-{}-{tag}-{rollback}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("new.msi"), b"new").unwrap();
        std::fs::write(dir.join("old.msi"), b"old").unwrap();
        Plan {
            run_id: "r".into(),
            from: "1.0.0".into(),
            to: "1.1.0".into(),
            kind: "msi".into(),
            package: dir.join("new.msi"),
            package_digest: Digest::of(&dir.join("new.msi")).unwrap(),
            rollback: rollback.then(|| dir.join("old.msi")),
            rollback_digest: rollback.then(|| Digest::of(&dir.join("old.msi")).unwrap()),
            heartbeat: dir.join(HEARTBEAT),
            result: dir.join(RESULT),
            log_dir: dir.clone(),
            keep_dir: dir.join("installed"),
            health_timeout_secs: 120,
            simulate: false,
        }
    }

    #[test]
    fn a_healthy_upgrade_keeps_the_new_package() {
        let p = plan_in("healthy", true);
        std::fs::create_dir_all(&p.keep_dir).unwrap();
        std::fs::write(p.keep_dir.join("older.msi"), b"older").unwrap();
        let m = Fake::new("1.0.0", &[Some("1.1.0")]);
        let r = run(&p, &m);
        assert!(r.ok && !r.rolled_back, "{r:?}");
        assert_eq!(m.log.borrow().len(), 1);
        assert!(p.keep_dir.join("new.msi").is_file());
        assert!(!p.keep_dir.join("older.msi").exists(), "only one N-1 is kept");
        let _ = std::fs::remove_dir_all(&p.log_dir);
    }

    #[test]
    fn an_unhealthy_upgrade_is_rolled_back() {
        let p = plan_in("unhealthy", true);
        // The new version never heartbeats; after the rollback the old one does.
        let m = Fake::new("1.0.0", &[None, Some("1.0.0")]);
        let r = run(&p, &m);
        assert!(!r.ok && r.rolled_back, "{r:?}");
        assert!(r.detail.contains("rolled back to 1.0.0"), "{}", r.detail);
        let log = m.log.borrow();
        assert!(log[0].starts_with("install msi") && log[0].ends_with("new.msi"));
        assert!(log[1].starts_with("remove msi"), "MSI removes the new product before the downgrade");
        assert!(log[2].ends_with("old.msi"));
    }

    #[test]
    fn a_crashing_new_version_without_n1_is_reported() {
        let p = plan_in("non1", false);
        let m = Fake::new("1.0.0", &[Some("1.0.9-wrong")]);
        let r = run(&p, &m);
        assert!(!r.ok && !r.rolled_back);
        assert!(r.detail.contains("no package of 1.0.0"), "{}", r.detail);
    }

    #[test]
    fn a_failed_installer_leaves_the_old_version() {
        let p = plan_in("failed", true);
        let m = Fake::new("1.0.0", &[]);
        m.fail_install.set(true);
        let r = run(&p, &m);
        assert!(!r.ok && !r.rolled_back);
        assert!(r.detail.contains("1603") && r.detail.contains("still running"), "{}", r.detail);
    }

    #[test]
    fn a_package_changed_after_staging_is_never_installed() {
        let p = plan_in("swapped", true);
        std::fs::write(&p.package, b"NEW").unwrap();
        let m = Fake::new("1.0.0", &[Some("1.1.0")]);
        let r = run(&p, &m);
        assert!(!r.ok && !r.rolled_back && r.detail.contains("changed after it was verified"), "{r:?}");
        assert!(m.log.borrow().is_empty(), "the installer never ran");
        // A plan from before digests existed (empty hash) is refused as well.
        let mut old = plan_in("nodigest", false);
        old.package_digest = Digest::default();
        assert!(!run(&old, &Fake::new("1.0.0", &[Some("1.1.0")])).ok);
        // A swapped N-1 is not reinstalled.
        let p = plan_in("swapped-n1", true);
        std::fs::write(p.rollback.as_ref().unwrap(), b"evil").unwrap();
        let m = Fake::new("1.0.0", &[None, Some("1.0.0")]);
        let r = run(&p, &m);
        assert!(!r.rolled_back && r.detail.contains("failed its check"), "{r:?}");
        assert_eq!(m.log.borrow().len(), 1, "only the new package's install ran");
        for t in ["swapped", "nodigest", "swapped-n1"] {
            let _ = std::fs::remove_dir_all(old.log_dir.parent().unwrap().join(format!("kq-helper-{}-{t}-true", std::process::id())));
            let _ = std::fs::remove_dir_all(old.log_dir.parent().unwrap().join(format!("kq-helper-{}-{t}-false", std::process::id())));
        }
    }

    #[test]
    fn installer_commands() {
        let (prog, args, ok) = install_command("msi", Path::new(r"C:\s\a.msi"), Path::new(r"C:\l\x.log")).unwrap();
        assert!(prog.ends_with("msiexec.exe"));
        assert_eq!(args[0], "/i");
        assert!(args.contains(&"/qn".to_string()) && ok.contains(&3010));
        let (prog, args, _) = install_command("deb", Path::new("/var/cache/khandaq/update/k.deb"), Path::new("/x")).unwrap();
        assert_eq!(prog, PathBuf::from("/usr/bin/apt-get"));
        assert!(args.contains(&"--allow-downgrades".to_string()));
        assert!(install_command("zip", Path::new("x"), Path::new("y")).is_err());
        let (prog, args, ok) =
            install_command("pkg", Path::new("/Library/Caches/khandaq/update/Al-Khandaq-1.1.0.pkg"), Path::new("/x")).unwrap();
        assert_eq!(prog, PathBuf::from("/usr/sbin/installer"));
        assert_eq!(args, ["-pkg", "/Library/Caches/khandaq/update/Al-Khandaq-1.1.0.pkg", "-target", "/"]);
        assert_eq!(ok, [0]);
        assert_eq!(
            install_command("pkg-agent", Path::new("agent.pkg"), Path::new("/x")).unwrap(),
            install_command("pkg", Path::new("agent.pkg"), Path::new("/x")).unwrap()
        );
    }
}
