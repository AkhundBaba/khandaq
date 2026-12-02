//! Process list and helper-program runs shared by both platforms.

use std::io::ErrorKind;
use std::process::{Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

use crate::snapshot::Process;

/// Keeps a `sysinfo::System` between polls so image paths are read once per process.
pub struct ProcessTable {
    system: Option<System>,
}

impl ProcessTable {
    pub fn new() -> Self {
        Self { system: System::new().ok() }
    }

    /// Refreshes and returns every process with its image path (when readable).
    pub fn snapshot(&mut self) -> Vec<Process> {
        let Some(system) = self.system.as_mut() else { return Vec::new() };
        system.refresh_processes_specifics(ProcessesToUpdate::All, true, ProcessRefreshKind::nothing().with_exe(UpdateKind::OnlyIfNotSet));
        system
            .processes()
            .iter()
            .map(|(pid, p)| Process {
                pid: pid.as_u32(),
                name: p.name().to_string_lossy().into_owned(),
                exe: p.exe().map(|e| e.to_string_lossy().into_owned()).filter(|e| !e.is_empty()),
                signer: None,
            })
            .collect()
    }
}

impl Default for ProcessTable {
    fn default() -> Self {
        Self::new()
    }
}

// Used by the Linux actions only (Windows has its own runner, macOS none yet).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
/// Runs `command` without a console or input and returns its stdout, or an
/// error when it is missing, fails to start, or overruns `timeout`.
pub fn output(command: &mut Command, timeout: Duration) -> Result<String, String> {
    let program = command.get_program().to_string_lossy().into_owned();
    let child = command.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn();
    let child = match child {
        Ok(child) => child,
        Err(err) if err.kind() == ErrorKind::NotFound => return Err(format!("{program} is not installed")),
        Err(err) => return Err(format!("{program}: {err}")),
    };
    let (tx, rx) = std::sync::mpsc::channel();
    thread::spawn(move || {
        let _ = tx.send(child.wait_with_output());
    });
    match rx.recv_timeout(timeout) {
        Ok(Ok(out)) => Ok(String::from_utf8_lossy(&out.stdout).into_owned()),
        Ok(Err(err)) => Err(format!("{program}: {err}")),
        Err(_) => Err(format!("{program} did not finish within {} s", timeout.as_secs())),
    }
}

/// Runs `command` to completion, polling `cancelled`; kills it on timeout or cancel.
pub fn run(command: &mut Command, timeout: Duration, cancelled: &dyn Fn() -> bool) -> Result<ExitStatus, String> {
    let program = command.get_program().to_string_lossy().into_owned();
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("could not start {program}: {e}"))?;
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(status),
            Ok(None) if cancelled() => {
                let _ = child.kill();
                let _ = child.wait();
                return Err("cancelled".into());
            }
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(250)),
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("{program} did not finish within {} min", timeout.as_secs() / 60));
            }
            Err(e) => return Err(format!("{program}: {e}")),
        }
    }
}
