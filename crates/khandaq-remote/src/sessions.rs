//! Incoming sessions from the logs TeamViewer, AnyDesk and RustDesk keep.
//!
//! Best effort and cheap: we read a few known files (only their last
//! megabyte), never event logs or databases. Times in these logs are local.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use khandaq_time::{CivilDateTime, UtcTimestamp};

use crate::catalogue::SessionLog;

/// Longest tail of a log we read.
const TAIL_BYTES: u64 = 1024 * 1024;

#[derive(Debug, Clone, PartialEq)]
pub struct Session {
    pub log: SessionLog,
    pub started: CivilDateTime,
    pub ended: Option<CivilDateTime>,
    /// Remote ID, name or address as the log gives it.
    pub remote: String,
    /// Local account (TeamViewer) or how it was accepted (AnyDesk: User, Passwd, Token, REJECTED).
    pub detail: Option<String>,
    pub source: PathBuf,
}

impl Session {
    pub fn started_utc(&self) -> Option<UtcTimestamp> {
        khandaq_time::resolve_local(self.started, khandaq_time::TimeZone::system()).map(|date| UtcTimestamp::from(date.timestamp()))
    }

    /// AnyDesk logs refused attempts too.
    pub fn was_rejected(&self) -> bool {
        self.detail.as_deref().is_some_and(|d| d.eq_ignore_ascii_case("rejected"))
    }
}

pub fn app_name(log: SessionLog) -> &'static str {
    match log {
        SessionLog::Teamviewer => "TeamViewer",
        SessionLog::Anydesk => "AnyDesk",
        SessionLog::Rustdesk => "RustDesk",
    }
}

/// TeamViewer `Connections_incoming.txt`: tab-separated
/// `id, name, start, end, local user, type, guid` with `dd-mm-yyyy hh:mm:ss` times.
pub fn parse_teamviewer(text: &str, source: &Path) -> Vec<Session> {
    let parse = |s: &str| CivilDateTime::strptime("%d-%m-%Y %H:%M:%S", s.trim()).ok();
    text.lines()
        .filter_map(|line| {
            let f: Vec<&str> = line.split('\t').collect();
            let started = parse(f.get(2)?)?;
            let id = f[0].trim();
            let name = f.get(1).map(|s| s.trim()).unwrap_or("");
            let remote = match (id, name) {
                (id, "") => id.to_string(),
                (id, name) => format!("{name} ({id})"),
            };
            Some(Session {
                log: SessionLog::Teamviewer,
                started,
                ended: f.get(3).and_then(|s| parse(s)),
                remote,
                detail: f.get(4).map(|s| s.trim().to_string()).filter(|s| !s.is_empty()),
                source: source.to_path_buf(),
            })
        })
        .collect()
}

/// AnyDesk `connection_trace.txt`:
/// `Incoming    2026-10-29, 16:40    User    123456789    123456789`.
pub fn parse_anydesk(text: &str, source: &Path) -> Vec<Session> {
    text.lines()
        .filter_map(|line| {
            let t: Vec<&str> = line.split_whitespace().collect();
            if !t.first()?.eq_ignore_ascii_case("incoming") {
                return None;
            }
            let stamp = format!("{} {}", t.get(1)?.trim_end_matches(','), t.get(2)?);
            let started = CivilDateTime::strptime("%Y-%m-%d %H:%M", &stamp).ok()?;
            Some(Session {
                log: SessionLog::Anydesk,
                started,
                ended: None,
                remote: t.get(4).unwrap_or(&"").to_string(),
                detail: t.get(3).map(|s| s.to_string()),
                source: source.to_path_buf(),
            })
        })
        .collect()
}

/// RustDesk server log lines such as
/// `[2026-10-29 16:40:12.123 +01:00] INFO [src/server/connection.rs:1] #12 Connection opened from 1.2.3.4:5678.`
pub fn parse_rustdesk(text: &str, source: &Path) -> Vec<Session> {
    const MARK: &str = "Connection opened from ";
    text.lines()
        .filter_map(|line| {
            let at = line.find(MARK)?;
            let stamp = line.strip_prefix('[')?.get(..19)?;
            let started = CivilDateTime::strptime("%Y-%m-%d %H:%M:%S", stamp).ok()?;
            let remote = line[at + MARK.len()..].split_whitespace().next()?.trim_end_matches('.');
            Some(Session {
                log: SessionLog::Rustdesk,
                started,
                ended: None,
                remote: remote.to_string(),
                detail: None,
                source: source.to_path_buf(),
            })
        })
        .collect()
}

/// Every incoming session we can find, oldest first.
pub fn collect() -> Vec<Session> {
    let mut sessions = Vec::new();
    for (log, path) in log_files() {
        let Some(text) = read_tail(&path) else { continue };
        sessions.extend(match log {
            SessionLog::Teamviewer => parse_teamviewer(&text, &path),
            SessionLog::Anydesk => parse_anydesk(&text, &path),
            SessionLog::Rustdesk => parse_rustdesk(&text, &path),
        });
    }
    sessions.sort_by_key(|s| s.started);
    sessions.dedup_by(|a, b| a.log == b.log && a.started == b.started && a.remote == b.remote);
    sessions
}

/// Last session of one app, if its log has any.
pub fn last_incoming(sessions: &[Session], log: SessionLog) -> Option<&Session> {
    sessions.iter().rev().find(|s| s.log == log && !s.was_rejected())
}

/// Reads up to the last [`TAIL_BYTES`] of a file as text (UTF-8 or UTF-16LE).
fn read_tail(path: &Path) -> Option<String> {
    // shortcut: probed then opened by path, so only a link swapped in between is followed; open through `userfile` once these logs get an owner.
    // `kind` refuses a link at the last name, and on Windows one anywhere on the path.
    if khandaq_core::safe::userfile::kind(path) != Some(khandaq_core::safe::userfile::Kind::File) {
        return None;
    }
    let mut file = File::open(path).ok()?; // path-ok: the shortcut above
    let len = file.metadata().ok()?.len();
    if len > TAIL_BYTES {
        file.seek(SeekFrom::Start(len - TAIL_BYTES)).ok()?;
    }
    let mut buf = Vec::new();
    file.read_to_end(&mut buf).ok()?;
    if buf.starts_with(&[0xFF, 0xFE]) {
        let units: Vec<u16> = buf[2..].as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).collect();
        return Some(String::from_utf16_lossy(&units));
    }
    Some(String::from_utf8_lossy(&buf).into_owned())
}

/// Children of `dir` (one level), ignoring errors.
fn children(dir: &Path) -> Vec<PathBuf> {
    // Never through a link partway on Windows (users' AppData folders are listed here).
    khandaq_core::safe::userfile::list(dir).unwrap_or_default().into_iter().map(|(n, _)| dir.join(n)).collect()
}

fn logs_in(dir: &Path) -> Vec<PathBuf> {
    children(dir).into_iter().filter(|p| p.extension().is_some_and(|e| e.eq_ignore_ascii_case("log"))).collect()
}

#[cfg(windows)]
fn log_files() -> Vec<(SessionLog, PathBuf)> {
    let env = |k: &str, d: &str| std::env::var_os(k).map(PathBuf::from).unwrap_or_else(|| PathBuf::from(d));
    let mut out = Vec::new();
    for base in [env("ProgramFiles", r"C:\Program Files"), env("ProgramFiles(x86)", r"C:\Program Files (x86)")] {
        out.push((SessionLog::Teamviewer, base.join("TeamViewer").join("Connections_incoming.txt")));
    }
    out.push((SessionLog::Anydesk, env("ProgramData", r"C:\ProgramData").join("AnyDesk").join("connection_trace.txt")));
    let windir = env("SystemRoot", r"C:\Windows");
    let service_profile = windir.join(r"ServiceProfiles\LocalService\AppData\Roaming");
    for roaming in std::iter::once(service_profile).chain(
        children(&PathBuf::from(format!(r"{}\Users", env("SystemDrive", "C:").display()))).into_iter().map(|u| u.join(r"AppData\Roaming")),
    ) {
        out.push((SessionLog::Anydesk, roaming.join(r"AnyDesk\connection_trace.txt")));
        out.extend(logs_in(&roaming.join(r"RustDesk\log\server")).into_iter().map(|p| (SessionLog::Rustdesk, p)));
    }
    out
}

#[cfg(unix)]
fn log_files() -> Vec<(SessionLog, PathBuf)> {
    let mut out = Vec::new();
    for dir in children(Path::new("/var/log"))
        .into_iter()
        .filter(|p| p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with("teamviewer")))
    {
        for name in ["connections_incoming.txt", "Connections_incoming.txt"] {
            out.push((SessionLog::Teamviewer, dir.join(name)));
        }
    }
    out.push((SessionLog::Teamviewer, PathBuf::from("/opt/teamviewer/logfiles/connections_incoming.txt")));
    out.push((SessionLog::Anydesk, PathBuf::from("/etc/anydesk/connection_trace.txt")));
    let homes = children(Path::new("/home")).into_iter().chain([PathBuf::from("/root")]);
    for home in homes {
        out.push((SessionLog::Anydesk, home.join(".anydesk/connection_trace.txt")));
        out.extend(logs_in(&home.join(".local/share/logs/RustDesk/server")).into_iter().map(|p| (SessionLog::Rustdesk, p)));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Windows: logs under a user folder reached through a junction partway are not read.
    #[cfg(windows)]
    #[test]
    fn never_reads_past_a_junction_partway() {
        let dir = std::env::temp_dir().join(format!("khandaq-remote-partway-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("real").join("server")).unwrap();
        std::fs::write(dir.join("real").join("server").join("a.log"), "x").unwrap();
        std::fs::create_dir(dir.join("link")).unwrap();
        khandaq_core::safe::windows::set_mount_point(&dir.join("link"), &dir.join("real")).unwrap();
        let via = dir.join("link").join("server");
        assert!(via.join("a.log").exists(), "the junction works");
        let (direct, linked) = (logs_in(&dir.join("real").join("server")), logs_in(&via));
        let tail = read_tail(&via.join("a.log"));
        let _ = std::fs::remove_dir(dir.join("link"));
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(direct.len(), 1);
        assert!(linked.is_empty() && tail.is_none());
    }

    #[test]
    fn teamviewer_log() {
        let text = "123456789\tAlex Doe\t29-10-2026 16:40:12\t29-10-2026 17:02:55\tamr\tRemoteControl\t{a1b2}\r\n\
                    987654321\t\t01-10-2026 09:00:00\t01-10-2026 09:05:00\tamr\tRemoteControl\t{c3d4}\n\
                    garbage line\n";
        let s = parse_teamviewer(text, Path::new("x"));
        assert_eq!(s.len(), 2);
        assert_eq!(s[0].remote, "Alex Doe (123456789)");
        assert_eq!(s[0].started, "2026-10-29T16:40:12".parse::<CivilDateTime>().unwrap());
        assert_eq!(s[0].ended, Some("2026-10-29T17:02:55".parse::<CivilDateTime>().unwrap()));
        assert_eq!(s[0].detail.as_deref(), Some("amr"));
        assert_eq!(s[1].remote, "987654321");
    }

    #[test]
    fn anydesk_log() {
        let text = "* Date: 2026-10-01\n\
                    Incoming    2026-10-29, 16:40    User      123456789    123456789\n\
                    Outgoing    2026-10-29, 17:00    User      111111111    111111111\n\
                    Incoming    2026-10-30, 08:01    REJECTED  222222222    222222222\n";
        let s = parse_anydesk(text, Path::new("x"));
        assert_eq!(s.len(), 2);
        assert_eq!(s[0].started, "2026-10-29T16:40:00".parse::<CivilDateTime>().unwrap());
        assert_eq!(s[0].remote, "123456789");
        assert!(s[1].was_rejected());
        assert_eq!(last_incoming(&s, SessionLog::Anydesk).unwrap().remote, "123456789");
    }

    #[test]
    fn rustdesk_log() {
        let text = "[2026-10-29 16:40:12.123456 +01:00] INFO [src/server/connection.rs:812] #7 Connection opened from 203.0.113.9:51234.\n\
                    [2026-10-29 16:41:00.000000 +01:00] INFO [src/server.rs:1] something else\n";
        let s = parse_rustdesk(text, Path::new("x"));
        assert_eq!(s.len(), 1);
        assert_eq!(s[0].remote, "203.0.113.9:51234");
        assert_eq!(s[0].started, "2026-10-29T16:40:12".parse::<CivilDateTime>().unwrap());
    }
}
