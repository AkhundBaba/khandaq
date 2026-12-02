//! Live reads for the Linux checks. Every function answers `None`/empty off
//! Linux so the probes compile everywhere; [`super::LinuxCheck`] never calls
//! them there.

use std::time::Duration;

/// Output of an external command that ran to completion.
#[derive(Debug, Clone)]
pub struct CmdOutput {
    pub success: bool,
    pub stdout: String,
    pub stderr: String,
}

#[cfg(target_os = "linux")]
mod imp {
    use std::io::Read;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    use super::CmdOutput;

    pub fn read_trimmed(path: &str) -> Option<String> {
        std::fs::read_to_string(path).ok().map(|s| s.trim().to_string())
    }

    pub fn read_bytes(path: &str) -> Option<Vec<u8>> {
        std::fs::read(path).ok()
    }

    pub fn exists(path: &str) -> bool {
        Path::new(path).exists()
    }

    /// Sorted entry names of a directory; empty when it is missing.
    pub fn dir_names(path: &str) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(path)
            .map(|d| d.filter_map(|e| e.ok()).map(|e| e.file_name().to_string_lossy().into_owned()).collect())
            .unwrap_or_default();
        names.sort();
        names
    }

    /// Finds an executable on `PATH`, plus the sbin directories a non-root
    /// user's `PATH` often lacks.
    pub fn which(name: &str) -> Option<PathBuf> {
        let path = std::env::var_os("PATH").unwrap_or_default();
        std::env::split_paths(&path)
            .chain(["/usr/sbin", "/sbin", "/usr/bin", "/bin"].map(PathBuf::from))
            .map(|dir| dir.join(name))
            .find(|p| p.is_file())
    }

    /// Runs a command with a hard timeout; `None` if it is missing, cannot
    /// start or times out (it is killed then).
    pub fn run(name: &str, args: &[&str], timeout: Duration) -> Option<CmdOutput> {
        let program = which(name)?;
        let mut child = Command::new(program)
            .args(args)
            .env("LC_ALL", "C")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .ok()?;
        // Drain pipes on threads so a chatty child cannot block on a full pipe.
        let drain = |pipe: Option<Box<dyn Read + Send>>| {
            std::thread::spawn(move || {
                let mut buf = Vec::new();
                if let Some(mut p) = pipe {
                    let _ = p.read_to_end(&mut buf);
                }
                String::from_utf8_lossy(&buf).into_owned()
            })
        };
        let out = drain(child.stdout.take().map(|p| Box::new(p) as Box<dyn Read + Send>));
        let err = drain(child.stderr.take().map(|p| Box::new(p) as Box<dyn Read + Send>));

        let deadline = Instant::now() + timeout;
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(50)),
                _ => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
            }
        };
        Some(CmdOutput { success: status.success(), stdout: out.join().unwrap_or_default(), stderr: err.join().unwrap_or_default() })
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use std::path::PathBuf;
    use std::time::Duration;

    use super::CmdOutput;

    pub fn read_trimmed(_: &str) -> Option<String> {
        None
    }

    pub fn read_bytes(_: &str) -> Option<Vec<u8>> {
        None
    }

    pub fn exists(_: &str) -> bool {
        false
    }

    pub fn dir_names(_: &str) -> Vec<String> {
        Vec::new()
    }

    pub fn which(_: &str) -> Option<PathBuf> {
        None
    }

    pub fn run(_: &str, _: &[&str], _: Duration) -> Option<CmdOutput> {
        None
    }
}

pub use imp::{dir_names, exists, read_bytes, read_trimmed, run, which};

/// Generous enough for `fwupdmgr security`, which can take several seconds.
pub const CMD_TIMEOUT: Duration = Duration::from_secs(60);
