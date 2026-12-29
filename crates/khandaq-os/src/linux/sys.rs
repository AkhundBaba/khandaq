//! Live-read plumbing for the Linux probes: file reads and read-only commands
//! with a timeout.

use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

/// Directories searched for tools; a non-root `PATH` often lacks the sbin ones.
#[cfg(not(target_os = "macos"))]
const TOOL_DIRS: &[&str] = &["/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"];
/// macOS (this file is shared with the macOS probes): only Apple's own,
/// SIP-protected directories. `/usr/local/bin` may belong to a user (Homebrew
/// on Intel Macs), and the agent runs these tools as root.
#[cfg(target_os = "macos")]
const TOOL_DIRS: &[&str] = &["/usr/sbin", "/usr/bin", "/sbin", "/bin", "/usr/libexec"];

pub struct Output {
    pub status: ExitStatus,
    pub stdout: String,
    pub stderr: String,
}

impl Output {
    pub fn ok(&self) -> bool {
        self.status.success()
    }
}

/// Reads a file to a string, or `None` when it is missing or unreadable.
pub fn read(path: impl AsRef<Path>) -> Option<String> {
    std::fs::read_to_string(path).ok()
}

/// Full path of a tool, looked up in the standard system directories.
pub fn which(name: &str) -> Option<PathBuf> {
    TOOL_DIRS.iter().map(|d| Path::new(d).join(name)).find(|p| p.is_file())
}

/// Runs a tool with `LC_ALL=C` and no stdin, killing it after `timeout`.
/// `NotFound` when the tool is not installed.
pub fn run(name: &str, args: &[&str], timeout: Duration) -> io::Result<Output> {
    let program = which(name).ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("{name} is not installed")))?;
    let mut child =
        Command::new(&program).args(args).env("LC_ALL", "C").stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()?;

    // Drain both pipes on threads so a chatty child cannot block on a full pipe.
    let drain = |pipe: Option<Box<dyn Read + Send>>| {
        thread::spawn(move || {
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
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(io::Error::new(io::ErrorKind::TimedOut, format!("{name} timed out after {}s", timeout.as_secs())));
        }
        thread::sleep(Duration::from_millis(25));
    };
    Ok(Output { status, stdout: out.join().unwrap_or_default(), stderr: err.join().unwrap_or_default() })
}

/// File names in a directory, sorted; empty when it is missing or unreadable.
pub fn list_dir(dir: impl AsRef<Path>) -> Vec<String> {
    let mut names: Vec<String> =
        std::fs::read_dir(dir).map(|d| d.flatten().filter_map(|e| e.file_name().into_string().ok()).collect()).unwrap_or_default();
    names.sort();
    names
}

/// Whole days since a file was last modified.
pub fn age_days(path: impl AsRef<Path>) -> Option<i64> {
    let modified = std::fs::metadata(path).ok()?.modified().ok()?;
    let age = SystemTime::now().duration_since(modified).unwrap_or_default();
    Some((age.as_secs() / 86_400) as i64)
}

/// Whether a file has any execute bit set.
pub fn is_executable(path: impl AsRef<Path>) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).map(|m| m.permissions().mode() & 0o111 != 0).unwrap_or(false)
}

/// `systemctl is-active <unit>` reports "active".
pub fn unit_active(unit: &str) -> Option<bool> {
    let out = run("systemctl", &["is-active", unit], Duration::from_secs(10)).ok()?;
    Some(out.stdout.trim() == "active")
}

/// The other name of a program or library on a system with a merged `/usr`,
/// where `/bin`, `/sbin` and `/lib*` are links into `/usr`.
pub fn merged_usr_alias(path: &str) -> Option<String> {
    let merged = |p: &str| ["/bin/", "/sbin/", "/lib/", "/lib32/", "/lib64/", "/libx32/"].iter().any(|d| p.starts_with(d));
    match path.strip_prefix("/usr") {
        Some(rest) => merged(rest).then(|| rest.to_string()),
        None => merged(path).then(|| format!("/usr{path}")),
    }
}

/// Whether an installed Debian package provides the file. dpkg knows a file only
/// by the name its package used, and on a merged `/usr` that can be the other one:
/// fuse3 ships `/bin/fusermount3`, which is found on disk as `/usr/bin/fusermount3`.
/// The other name counts only when it is the same file.
pub fn packaged_file(path: &str) -> bool {
    let owned = |p: &str| run("dpkg-query", &["-S", p], Duration::from_secs(10)).is_ok_and(|o| o.ok());
    let same = |a: &str| std::fs::canonicalize(a).is_ok_and(|x| std::fs::canonicalize(path).is_ok_and(|y| x == y));
    owned(path) || merged_usr_alias(path).is_some_and(|alias| same(&alias) && owned(&alias))
}

/// Whether a Debian package is installed, via `dpkg-query`.
pub fn package_installed(package: &str) -> Option<bool> {
    let out = run("dpkg-query", &["-W", "-f=${Status}", package], Duration::from_secs(15)).ok()?;
    // "install ok installed" or "hold ok installed"; removed packages keep "config-files".
    Some(out.stdout.trim().ends_with(" ok installed"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_merged_usr_file_has_two_names() {
        let alias = merged_usr_alias;
        assert_eq!(alias("/usr/bin/fusermount3").as_deref(), Some("/bin/fusermount3"));
        assert_eq!(alias("/sbin/mount.nfs").as_deref(), Some("/usr/sbin/mount.nfs"));
        assert_eq!(alias("/usr/lib/openssh/ssh-keysign").as_deref(), Some("/lib/openssh/ssh-keysign"));
        for own in ["/usr/local/bin/helper", "/opt/x/bin/helper", "/usr/libexec/helper", "/tmp/bin/x"] {
            assert_eq!(alias(own), None, "{own}");
        }
    }
}
