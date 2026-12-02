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
pub fn start(tx: SyncSender<Event>, stop: &StopToken, cfg: &config::Behaviour) -> Started {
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
        match etw::start(em.clone(), stop, s.names.iter().any(|n| n == "sysmon")) {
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
        linux::start(tx, stop)
    }
    #[cfg(target_os = "macos")]
    {
        let _ = cfg;
        macos::start(tx, stop)
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        let _ = (tx, stop, cfg);
        Started { problems: vec!["no event source on this OS".into()], ..Default::default() }
    }
}
