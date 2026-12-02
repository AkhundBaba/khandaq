//! Live reads for the Linux probes. Every function answers `None`/empty off
//! Linux so the probes compile everywhere.

use std::time::Duration;

/// Output of an external command that ran to completion.
#[derive(Debug, Clone)]
pub struct CmdOutput {
    pub success: bool,
    pub stdout: String,
}

/// Short: these are local IPC tools (`pw-dump`, `pactl`, `bluetoothctl`).
pub const CMD_TIMEOUT: Duration = Duration::from_secs(5);

#[cfg(target_os = "linux")]
mod imp {
    use std::io::Read;
    use std::path::PathBuf;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant, SystemTime};

    use khandaq_time::UtcTimestamp;

    use super::CmdOutput;

    pub fn read_trimmed(path: &str) -> Option<String> {
        std::fs::read_to_string(path).ok().map(|s| s.trim().to_string())
    }

    pub fn read_link(path: &str) -> Option<String> {
        std::fs::read_link(path).ok().map(|p| p.to_string_lossy().into_owned())
    }

    /// Sorted entry names of a directory; `None` when it cannot be read.
    pub fn dir_names(path: &str) -> Option<Vec<String>> {
        let mut names: Vec<String> =
            std::fs::read_dir(path).ok()?.filter_map(|e| e.ok()).map(|e| e.file_name().to_string_lossy().into_owned()).collect();
        names.sort();
        Some(names)
    }

    fn to_utc(t: SystemTime) -> Option<UtcTimestamp> {
        Some(UtcTimestamp::from(t))
    }

    pub fn modified(path: &str) -> Option<UtcTimestamp> {
        std::fs::metadata(path).ok()?.modified().ok().and_then(to_utc)
    }

    /// Birth time (statx); `None` where the filesystem does not record it.
    pub fn created(path: &str) -> Option<UtcTimestamp> {
        std::fs::metadata(path).ok()?.created().ok().and_then(to_utc)
    }

    pub fn which(name: &str) -> Option<PathBuf> {
        let path = std::env::var_os("PATH").unwrap_or_default();
        std::env::split_paths(&path)
            .chain(["/usr/sbin", "/sbin", "/usr/bin", "/bin"].map(PathBuf::from))
            .map(|dir| dir.join(name))
            .find(|p| p.is_file())
    }

    /// Runs a command with extra environment and a hard timeout; `None` if it
    /// is missing, cannot start or times out (it is killed then).
    pub fn run(name: &str, args: &[&str], env: &[(&str, &str)], timeout: Duration) -> Option<CmdOutput> {
        let program = which(name)?;
        let mut cmd = Command::new(program);
        cmd.args(args).env("LC_ALL", "C").stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null());
        for (k, v) in env {
            cmd.env(k, v);
        }
        let mut child = cmd.spawn().ok()?;
        let mut pipe = child.stdout.take()?;
        let reader = std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = pipe.read_to_end(&mut buf);
            String::from_utf8_lossy(&buf).into_owned()
        });
        let deadline = Instant::now() + timeout;
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
                _ => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
            }
        };
        Some(CmdOutput { success: status.success(), stdout: reader.join().unwrap_or_default() })
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use std::time::Duration;

    use khandaq_time::UtcTimestamp;

    use super::CmdOutput;

    pub fn read_trimmed(_: &str) -> Option<String> {
        None
    }
    pub fn read_link(_: &str) -> Option<String> {
        None
    }
    pub fn dir_names(_: &str) -> Option<Vec<String>> {
        None
    }
    pub fn modified(_: &str) -> Option<UtcTimestamp> {
        None
    }
    pub fn created(_: &str) -> Option<UtcTimestamp> {
        None
    }
    pub fn run(_: &str, _: &[&str], _: &[(&str, &str)], _: Duration) -> Option<CmdOutput> {
        None
    }
}

pub use imp::{created, dir_names, modified, read_link, read_trimmed, run};

/// Whether the process runs as root.
pub fn is_root() -> bool {
    khandaq_core::platform::is_elevated()
}
