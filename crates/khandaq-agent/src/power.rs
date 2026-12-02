//! How scans share the machine: background priority while they run, and
//! whether the machine runs on battery.
//!
//! Windows: [`ScanPriority`] puts the whole agent process in background mode
//! (`PROCESS_MODE_BACKGROUND_BEGIN`: low CPU, I/O and memory priority) and
//! EcoQoS (`PROCESS_POWER_THROTTLING_EXECUTION_SPEED`) while a scan runs, and
//! takes both back when it ends. The process, not the thread, because the
//! runner runs each check on its own thread and Windows threads do not
//! inherit priority. Actions are never slowed: a scan that starts while an
//! action runs keeps normal priority.
//!
//! Linux: nice and I/O priority are per thread there and new threads inherit
//! them, so [`lower_this_thread`] on the agent loop thread once puts every
//! check thread it spawns at nice 10 and the idle I/O class, without
//! touching the IPC and action threads.

/// Lowers the calling thread (and threads it creates) on Linux; no-op elsewhere.
pub fn lower_this_thread() {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: plain syscalls on the calling thread (who = 0 is "this thread"
        // for PRIO_PROCESS on Linux, and for ioprio_set IOPRIO_WHO_PROCESS).
        unsafe {
            let tid = libc::syscall(libc::SYS_gettid) as libc::id_t;
            if libc::setpriority(libc::PRIO_PROCESS, tid, 10) != 0 {
                tracing::debug!("could not lower the scan thread's CPU priority");
            }
            const IOPRIO_WHO_PROCESS: libc::c_long = 1;
            const IOPRIO_CLASS_IDLE: libc::c_long = 3;
            const IOPRIO_CLASS_SHIFT: libc::c_long = 13;
            if libc::syscall(libc::SYS_ioprio_set, IOPRIO_WHO_PROCESS, 0 as libc::c_long, IOPRIO_CLASS_IDLE << IOPRIO_CLASS_SHIFT) != 0 {
                tracing::debug!("could not lower the scan thread's I/O priority");
            }
        }
    }
}

/// Background priority for the life of a scan (Windows); see the module docs.
pub struct ScanPriority {
    #[cfg(windows)]
    active: bool,
}

impl ScanPriority {
    /// `enabled`: `[schedule] low_priority`. `actions_running`: leave
    /// priority alone so a running fix or update is not slowed down.
    pub fn enter(enabled: bool, actions_running: bool) -> Self {
        #[cfg(windows)]
        {
            let active = enabled && !actions_running && win::set(true);
            Self { active }
        }
        #[cfg(not(windows))]
        {
            let _ = (enabled, actions_running);
            Self {}
        }
    }
}

impl Drop for ScanPriority {
    fn drop(&mut self) {
        #[cfg(windows)]
        if self.active {
            win::set(false);
        }
    }
}

#[cfg(windows)]
mod win {
    use windows::Win32::System::Threading::{
        GetCurrentProcess, PROCESS_MODE_BACKGROUND_BEGIN, PROCESS_MODE_BACKGROUND_END, PROCESS_POWER_THROTTLING_CURRENT_VERSION,
        PROCESS_POWER_THROTTLING_EXECUTION_SPEED, PROCESS_POWER_THROTTLING_STATE, ProcessPowerThrottling, SetPriorityClass,
        SetProcessInformation,
    };

    /// Turns background mode and EcoQoS on or off; true when background mode took.
    pub fn set(on: bool) -> bool {
        // SAFETY: the pseudo-handle of this process needs no closing; the
        // throttling struct lives for the call.
        unsafe {
            let process = GetCurrentProcess();
            let mode = if on { PROCESS_MODE_BACKGROUND_BEGIN } else { PROCESS_MODE_BACKGROUND_END };
            let ok = SetPriorityClass(process, mode).is_ok();
            let state = PROCESS_POWER_THROTTLING_STATE {
                Version: PROCESS_POWER_THROTTLING_CURRENT_VERSION,
                ControlMask: PROCESS_POWER_THROTTLING_EXECUTION_SPEED,
                StateMask: if on { PROCESS_POWER_THROTTLING_EXECUTION_SPEED } else { 0 },
            };
            let _ = SetProcessInformation(
                process,
                ProcessPowerThrottling,
                std::ptr::from_ref(&state).cast(),
                size_of::<PROCESS_POWER_THROTTLING_STATE>() as u32,
            );
            if on && !ok {
                tracing::debug!("could not enter background priority for the scan");
            }
            ok
        }
    }
}

/// The machine runs on battery now (not on mains power). Unknown counts as mains.
pub fn on_battery() -> bool {
    #[cfg(windows)]
    {
        let mut status = windows::Win32::System::Power::SYSTEM_POWER_STATUS::default();
        // SAFETY: fills the struct we pass.
        if unsafe { windows::Win32::System::Power::GetSystemPowerStatus(&mut status) }.is_ok() {
            // 0 = offline (battery), 1 = online, 255 = unknown.
            return status.ACLineStatus == 0;
        }
        false
    }
    #[cfg(target_os = "linux")]
    {
        linux_on_battery(std::path::Path::new("/sys/class/power_supply"))
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        khandaq_core::platform::macos_on_battery()
    }
}

/// On battery when there is a battery discharging and no mains supply online.
#[cfg(any(target_os = "linux", test))]
fn linux_on_battery(root: &std::path::Path) -> bool {
    let Ok(entries) = std::fs::read_dir(root) else { return false };
    let read = |p: std::path::PathBuf| std::fs::read_to_string(p).map(|s| s.trim().to_owned()).unwrap_or_default();
    let (mut mains_online, mut discharging) = (false, false);
    for e in entries.flatten() {
        let dir = e.path();
        match read(dir.join("type")).as_str() {
            "Mains" | "USB" => mains_online |= read(dir.join("online")) == "1",
            "Battery" => discharging |= read(dir.join("status")) == "Discharging",
            _ => {}
        }
    }
    discharging && !mains_online
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linux_power_supply_reading() {
        let root = std::env::temp_dir().join(format!("khandaq-power-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let supply = |name: &str, files: &[(&str, &str)]| {
            std::fs::create_dir_all(root.join(name)).unwrap();
            for (f, v) in files {
                std::fs::write(root.join(name).join(f), format!("{v}\n")).unwrap();
            }
        };
        assert!(!linux_on_battery(&root), "no power_supply folder: mains");
        supply("BAT0", &[("type", "Battery"), ("status", "Discharging")]);
        supply("AC", &[("type", "Mains"), ("online", "0")]);
        assert!(linux_on_battery(&root));
        supply("AC", &[("type", "Mains"), ("online", "1")]);
        assert!(!linux_on_battery(&root));
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn priority_can_be_entered_and_left() {
        let guard = ScanPriority::enter(true, false);
        drop(guard);
        let _ = on_battery();
        lower_this_thread_is_harmless();
    }

    fn lower_this_thread_is_harmless() {
        std::thread::spawn(lower_this_thread).join().unwrap();
    }
}
