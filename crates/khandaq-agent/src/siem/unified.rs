//! macOS: security events in the unified log, the Mac's counterpart of the
//! Windows Event Log. `[event_log] enabled` (on by default) turns it on.
//!
//! Written through `syslog(3)`, which macOS routes into the unified log
//! (subsystem-less, process `khandaq-agent`, facility `auth`), so SIEM
//! agents and `log show --predicate 'process == "khandaq-agent"'` see them
//! without a network syslog server. Each line is the event's stable name,
//! id and the message with its `key: value` pairs on one line.

use std::ffi::CString;

use super::{Event, Level, Sink};

/// One line: "khandaq.av.detection (2001) message | key: value | key: value".
pub fn line(event: &Event) -> String {
    let mut s = format!("{} ({}) {}", event.name, event.id, event.message);
    for (k, v) in &event.data {
        s.push_str(&format!(" | {k}: {v}"));
    }
    // syslog(3) takes a C string; keep it one line and NUL-free.
    s.replace(['\0', '\r', '\n'], " ")
}

fn priority(level: Level) -> libc::c_int {
    match level {
        Level::Info => libc::LOG_INFO,
        Level::Warning => libc::LOG_WARNING,
        Level::Error => libc::LOG_ERR,
    }
}

pub struct UnifiedLogSink;

impl UnifiedLogSink {
    pub fn open() -> Self {
        static IDENT: &std::ffi::CStr = c"khandaq-agent";
        // SAFETY: IDENT is a static C string, as openlog requires.
        unsafe { libc::openlog(IDENT.as_ptr(), libc::LOG_PID, libc::LOG_AUTH) };
        Self
    }
}

impl Sink for UnifiedLogSink {
    fn name(&self) -> &'static str {
        "unified_log"
    }

    fn send(&mut self, event: &Event) -> Result<(), String> {
        let msg = CString::new(line(event)).map_err(|e| e.to_string())?;
        // SAFETY: a fixed "%s" format with one C string argument.
        unsafe { libc::syslog(priority(event.level) | libc::LOG_AUTH, c"%s".as_ptr(), msg.as_ptr()) };
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_line_per_event() {
        let e =
            super::super::Event::new(super::super::EventId::AgentStarted, Level::Warning, "Scan finished\nwith findings").with("failed", 3);
        let l = line(&e);
        assert!(!l.contains('\n'));
        assert!(l.contains("failed: 3"), "{l}");
        assert_eq!(priority(Level::Error), libc::LOG_ERR);
    }
}
