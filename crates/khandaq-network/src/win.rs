//! Small Win32 helpers shared by the probes.

use khandaq_time::UtcTimestamp;
use windows::Win32::Foundation::{CloseHandle, RPC_E_CHANGED_MODE};
use windows::Win32::System::Com::{COINIT_MULTITHREADED, CoInitializeEx, CoUninitialize};
use windows::Win32::System::Threading::{OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW};
use windows::core::PWSTR;

use khandaq_core::CheckError;

/// Keeps COM initialised on the current (runner worker) thread.
pub struct ComGuard {
    uninit: bool,
}

impl ComGuard {
    pub fn init() -> Result<Self, CheckError> {
        let hr = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
        if hr == RPC_E_CHANGED_MODE {
            // Already initialised as STA by someone else; COM is usable, just not ours to tear down.
            return Ok(Self { uninit: false });
        }
        hr.ok().map_err(|e| CheckError::Win32(format!("CoInitializeEx: {e}")))?;
        Ok(Self { uninit: true })
    }
}

impl Drop for ComGuard {
    fn drop(&mut self) {
        if self.uninit {
            unsafe { CoUninitialize() };
        }
    }
}

/// NUL-terminated UTF-16 copy of `s`.
pub fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Reads a UTF-16 buffer up to its first NUL.
pub fn from_wide(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}

/// Reads a NUL-terminated UTF-16 pointer; empty for null.
pub fn pwstr(p: PWSTR) -> String {
    if p.is_null() {
        return String::new();
    }
    unsafe { p.to_string().unwrap_or_default() }
}

/// Executable file name of a process, or `pid N` when it cannot be opened.
pub fn process_name(pid: u32) -> String {
    match pid {
        0 => return "System Idle Process".into(),
        4 => return "System".into(),
        _ => {}
    }
    let path = unsafe {
        OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok().and_then(|handle| {
            let mut buf = [0u16; 1024];
            let mut len = buf.len() as u32;
            let ok = QueryFullProcessImageNameW(handle, PROCESS_NAME_WIN32, PWSTR(buf.as_mut_ptr()), &mut len).is_ok();
            let _ = CloseHandle(handle);
            ok.then(|| String::from_utf16_lossy(&buf[..len as usize]))
        })
    };
    match path {
        Some(p) => p.rsplit('\\').next().unwrap_or(&p).to_string(),
        None => format!("pid {pid}"),
    }
}

/// Converts a FILETIME (100 ns ticks since 1601) to UTC.
pub fn filetime_to_utc(ticks: u64) -> Option<UtcTimestamp> {
    const EPOCH_DIFF: u64 = 116_444_736_000_000_000;
    let since_unix = ticks.checked_sub(EPOCH_DIFF)?;
    UtcTimestamp::from_timestamp((since_unix / 10_000_000) as i64, ((since_unix % 10_000_000) * 100) as u32)
}
