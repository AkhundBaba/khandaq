//! Windows Event Log output: log "Al-Khandaq" (Applications and Services
//! Logs), source "Al-Khandaq", event ids from [`super::EventId`].
//!
//! The message file is the .NET Framework's `EventLogMessages.dll`, part of
//! every supported Windows: it holds the message "%1" for every id, so
//! Event Viewer shows the event's own text and SIEM collectors (Windows Event
//! Forwarding, Splunk UF, Elastic Agent, Wazuh) read the id and the text
//! without a custom manifest.
//!
//! Registering the log and source needs an administrator: the installer
//! does it, and the service (SYSTEM) repeats it at every start. An
//! unregistered source still writes, to the Application log, with a
//! "description cannot be found" preamble.

use std::os::windows::ffi::OsStrExt;

use windows::Win32::Foundation::HANDLE;
use windows::Win32::System::EventLog::{
    DeregisterEventSource, EVENTLOG_ERROR_TYPE, EVENTLOG_INFORMATION_TYPE, EVENTLOG_WARNING_TYPE, RegisterEventSourceW, ReportEventW,
};
use windows::core::PCWSTR;

use super::{Event, Level, Sink};

pub const SOURCE: &str = "Al-Khandaq";
pub const MESSAGE_FILE: &str = r"%SystemRoot%\Microsoft.NET\Framework64\v4.0.30319\EventLogMessages.dll";
const LOG_KEY: &str = r"SYSTEM\CurrentControlSet\Services\EventLog\Al-Khandaq";

fn wide(s: &str) -> Vec<u16> {
    std::ffi::OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

/// Creates the log and the source (administrators only). Idempotent.
pub fn register() -> std::io::Result<()> {
    use winreg::RegKey;
    use winreg::enums::{HKEY_LOCAL_MACHINE, RegType};
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let (log, _) = hklm.create_subkey(LOG_KEY)?;
    if log.get_value::<u32, _>("MaxSize").is_err() {
        log.set_value("MaxSize", &(20u32 * 1024 * 1024))?;
    }
    let (src, _) = log.create_subkey(SOURCE)?;
    let file = winreg::RegValue { bytes: wide(MESSAGE_FILE).iter().flat_map(|c| c.to_le_bytes()).collect(), vtype: RegType::REG_EXPAND_SZ };
    src.set_raw_value("EventMessageFile", &file)?;
    src.set_value("TypesSupported", &7u32)?;
    Ok(())
}

/// Whether the source is registered (any user can read this).
pub fn is_registered() -> bool {
    use winreg::RegKey;
    use winreg::enums::HKEY_LOCAL_MACHINE;
    RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey(format!(r"{LOG_KEY}\{SOURCE}")).is_ok()
}

pub struct EventLogSink {
    handle: HANDLE,
}

// SAFETY: an event source handle may be used from any thread; the sink
// lives on the SIEM thread only.
unsafe impl Send for EventLogSink {}

impl EventLogSink {
    pub fn open() -> Result<Self, String> {
        if khandaq_core::platform::is_elevated()
            && let Err(e) = register()
        {
            tracing::warn!(error = %e, "could not register the Al-Khandaq event log");
        }
        if !is_registered() {
            tracing::warn!("event source Al-Khandaq is not registered; events go to the Application log");
        }
        let name = wide(SOURCE);
        // SAFETY: `name` is NUL-terminated and outlives the call.
        let handle = unsafe { RegisterEventSourceW(PCWSTR::null(), PCWSTR(name.as_ptr())) }.map_err(|e| e.to_string())?;
        Ok(Self { handle })
    }

    pub fn write(&self, event: &Event) -> Result<(), String> {
        let kind = match event.level {
            Level::Info => EVENTLOG_INFORMATION_TYPE,
            Level::Warning => EVENTLOG_WARNING_TYPE,
            Level::Error => EVENTLOG_ERROR_TYPE,
        };
        // One insertion string; an event record holds at most 31839 characters.
        let mut text = event.text();
        if text.len() > 31_000 {
            let mut cut = 31_000;
            while !text.is_char_boundary(cut) {
                cut -= 1;
            }
            text.truncate(cut);
        }
        let s = wide(&text);
        let strings = [PCWSTR(s.as_ptr())];
        // SAFETY: the handle is open; `strings` points at NUL-terminated
        // buffers that outlive the call.
        unsafe { ReportEventW(self.handle, kind, 0, event.id, None, 0, Some(&strings), None) }.map_err(|e| e.to_string())
    }
}

impl Drop for EventLogSink {
    fn drop(&mut self) {
        // SAFETY: closes the handle opened in `open`.
        let _ = unsafe { DeregisterEventSource(self.handle) };
    }
}

impl Sink for EventLogSink {
    fn name(&self) -> &'static str {
        "event_log"
    }

    fn send(&mut self, event: &Event) -> Result<(), String> {
        self.write(event)
    }
}
