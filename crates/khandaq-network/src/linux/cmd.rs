//! Runs read-only helper commands (`ufw`, `nft`, `nmcli`, ...) with a timeout.

use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug)]
pub(crate) enum CmdError {
    /// The program is not installed.
    NotFound,
    /// Non-zero exit; carries stderr (or stdout when stderr is empty).
    Failed(String),
    TimedOut,
}

impl CmdError {
    pub(crate) fn describe(&self) -> String {
        match self {
            CmdError::NotFound => "not installed".into(),
            CmdError::Failed(msg) => msg.clone(),
            CmdError::TimedOut => format!("timed out after {}s", TIMEOUT.as_secs()),
        }
    }

    /// The command refused to run without root.
    pub(crate) fn needs_root(&self) -> bool {
        match self {
            CmdError::Failed(msg) => {
                let m = msg.to_ascii_lowercase();
                m.contains("root") || m.contains("permission denied") || m.contains("operation not permitted")
            }
            _ => false,
        }
    }
}

/// Finds `name` in the sbin/bin directories, which a non-root PATH may lack.
fn locate(name: &str) -> Option<String> {
    ["/usr/sbin", "/sbin", "/usr/bin", "/bin", "/usr/local/sbin", "/usr/local/bin"]
        .iter()
        .map(|dir| format!("{dir}/{name}"))
        .find(|p| Path::new(p).is_file())
}

fn drain(mut pipe: impl Read + Send + 'static) -> thread::JoinHandle<String> {
    thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = pipe.read_to_end(&mut buf);
        String::from_utf8_lossy(&buf).into_owned()
    })
}

/// Runs `program args...` in the C locale and returns its stdout.
pub(crate) fn run(program: &str, args: &[&str]) -> Result<String, CmdError> {
    let path = locate(program).ok_or(CmdError::NotFound)?;
    let mut child = Command::new(path)
        .args(args)
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| if e.kind() == std::io::ErrorKind::NotFound { CmdError::NotFound } else { CmdError::Failed(e.to_string()) })?;
    // Read both pipes on threads so a large ruleset cannot fill the pipe and stall the child.
    let stdout = drain(child.stdout.take().expect("piped stdout"));
    let stderr = drain(child.stderr.take().expect("piped stderr"));

    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if start.elapsed() < TIMEOUT => thread::sleep(Duration::from_millis(20)),
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(CmdError::TimedOut);
            }
            Err(e) => return Err(CmdError::Failed(e.to_string())),
        }
    };
    let out = stdout.join().unwrap_or_default();
    let err = stderr.join().unwrap_or_default();
    if status.success() {
        Ok(out)
    } else {
        let msg = if err.trim().is_empty() { out } else { err };
        Err(CmdError::Failed(format!("{} ({status})", msg.trim())))
    }
}
