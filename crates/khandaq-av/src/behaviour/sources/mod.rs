//! Event sources, one set per OS. Each runs on its own thread(s), turns
//! what it sees into [`Event`]s and hands them to the engine through a
//! bounded channel; a full channel drops events (counted) rather than
//! blocking the OS facility feeding it.
//!
//! | OS | Processes | Files | Network |
//! |----|-----------|-------|---------|
//! | Windows | ETW Microsoft-Windows-Kernel-Process (or Sysmon 1) | ETW Microsoft-Windows-Kernel-File (or Sysmon 11/23/26) | ETW DNS-Client, Kernel-Network (or Sysmon 3/22) |
//! | Linux | proc connector (netlink), `/proc` | fanotify (root), else inotify on the canary folders and homes | `/proc/net/tcp*` polling |
//! | macOS | `ps` polling | FSEvents on home folders | none (needs the Endpoint Security / Network Extension entitlements) |
//!
//! File opens (`file_access`) come only for watched paths ([`ReadWatch`]):
//! ETW Kernel-File Create on Windows, fanotify `FAN_OPEN` on the watched
//! folders on Linux, none on macOS.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{SyncSender, TrySendError};

use khandaq_core::StopToken;

use super::event::Event;
use crate::config;

#[cfg(windows)]
pub mod etw;
#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(target_os = "macos")]
pub mod macos;
#[cfg(windows)]
pub mod sysmon;

/// Sends events to the engine without blocking.
#[derive(Clone)]
pub struct Emitter {
    tx: SyncSender<Event>,
    pub dropped: Arc<AtomicU64>,
    pub name: &'static str,
}

impl Emitter {
    pub fn new(tx: SyncSender<Event>, name: &'static str) -> Self {
        Self { tx, dropped: Arc::new(AtomicU64::new(0)), name }
    }

    /// Returns false once the engine has gone away.
    pub fn send(&self, e: Event) -> bool {
        match self.tx.try_send(e) {
            Ok(()) => true,
            Err(TrySendError::Full(_)) => {
                self.dropped.fetch_add(1, Ordering::Relaxed);
                true
            }
            Err(TrySendError::Disconnected(_)) => false,
        }
    }
}

/// Which file opens to forward as `file_access` events: paths holding one of
/// the rules' needles (lowercase), and the decoy files (as they are on disk).
/// Both are compiled into one case-insensitive pattern: ETW asks this for
/// every file opened on the machine, so it must not allocate.
#[derive(Debug, Clone, Default)]
pub struct ReadWatch {
    pub needles: Vec<String>,
    pub files: Vec<String>,
    pattern: Option<regex::Regex>,
}

impl ReadWatch {
    pub fn new(needles: Vec<String>, files: Vec<String>) -> Self {
        let parts: Vec<String> =
            needles.iter().map(|n| regex::escape(n)).chain(files.iter().map(|f| format!("^{}$", regex::escape(f)))).collect();
        let pattern = (!parts.is_empty())
            .then(|| regex::RegexBuilder::new(&parts.join("|")).case_insensitive(true).size_limit(1 << 22).build())
            .and_then(|r| r.map_err(|e| tracing::warn!(error = %e, "file opens will not be watched")).ok());
        Self { needles, files, pattern }
    }

    pub fn is_empty(&self) -> bool {
        self.pattern.is_none()
    }

    /// Whether the opened `path` (any case) is watched.
    pub fn hit(&self, path: &str) -> bool {
        self.pattern.as_ref().is_some_and(|p| p.is_match(path))
    }
}

/// What started.
#[derive(Default)]
pub struct Started {
    pub names: Vec<String>,
    pub problems: Vec<String>,
    /// Advice about Sysmon (Windows).
    pub sysmon_note: Option<String>,
    pub emitters: Vec<Emitter>,
}

impl Started {
    pub fn dropped(&self) -> impl Iterator<Item = String> + '_ {
        self.emitters.iter().filter_map(|e| {
            let n = e.dropped.load(Ordering::Relaxed);
            (n > 0).then(|| format!("{n} ({})", e.name))
        })
    }
}

/// Starts this OS's sources. They stop when `stop` is signalled or the
/// receiving end is dropped.
pub fn start(tx: SyncSender<Event>, stop: &StopToken, cfg: &config::Behaviour, watch: &ReadWatch) -> Started {
    #[cfg(windows)]
    {
        let mut s = Started::default();
        let sysmon = sysmon::installed();
        if sysmon && cfg.use_sysmon {
            let em = Emitter::new(tx.clone(), "sysmon");
            match sysmon::start(em.clone(), stop) {
                Ok(()) => {
                    s.names.push("sysmon".into());
                    s.emitters.push(em);
                }
                Err(e) => s.problems.push(format!("Sysmon: {e}")),
            }
        } else if !sysmon {
            s.sysmon_note = Some("not_installed".into());
        }
        // ETW always: Sysmon may be configured to log little, and DNS-Client
        // and file writes (for the ransomware heuristics) come from ETW.
        let em = Emitter::new(tx, "etw");
        match etw::start(em.clone(), stop, s.names.iter().any(|n| n == "sysmon"), watch.clone()) {
            Ok(names) => {
                s.names.extend(names);
                s.emitters.push(em);
            }
            Err(e) => s.problems.push(format!("ETW: {e}")),
        }
        s
    }
    #[cfg(target_os = "linux")]
    {
        let _ = cfg;
        linux::start(tx, stop, watch)
    }
    #[cfg(target_os = "macos")]
    {
        // shortcut: FSEvents reports no reads, so no `file_access` events on macOS; upgrade with Endpoint Security.
        let _ = (cfg, watch);
        macos::start(tx, stop)
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        let _ = (tx, stop, cfg, watch);
        Started { problems: vec!["no event source on this OS".into()], ..Default::default() }
    }
}

#[cfg(test)]
mod tests {
    use super::ReadWatch;

    #[test]
    fn read_watch_matches_needles_and_decoys_whatever_their_case() {
        let w = ReadWatch::new(vec![r"\.ssh\".into()], vec![r"C:\Users\Alex\.aws\credentials".into()]);
        assert!(w.hit(r"c:\users\alex\.ssh\id_rsa"));
        assert!(w.hit(r"C:\Users\Alex\.SSH\id_rsa"));
        assert!(w.hit(r"c:\users\alex\.aws\credentials"));
        assert!(!w.hit(r"c:\users\alex\.aws\credentials.bak"), "decoys match whole paths");
        assert!(!w.hit(r"c:\users\alex\.aws\config"));
        assert!(!w.hit(r"c:\users\alex\documents\a.txt"));
        assert!(ReadWatch::default().is_empty() && !w.is_empty());
    }
}
