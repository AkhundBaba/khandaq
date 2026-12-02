//! Panic hook: every panic in the agent (including one inside a check that
//! the runner then contains) is logged and leaves a crash record,
//! `crash-YYYYMMDDTHHMMSSZ-<n>.txt` in the log folder, written through the
//! folder's verified handle like the logs. The newest [`KEEP`] records are
//! kept; `khandaq-agent diag` collects them.
//!
//! A record holds the version, thread, message, location and a backtrace.
//! Release builds carry no symbols; resolve the addresses with the `.pdb`
//! files from the release's `symbols` folder (`packaging/build-windows.ps1`)
//! and the image base the record states.

use std::fmt::Write as _;
use std::io::Write as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use crate::dir::Dir;
use crate::paths::Paths;

/// Crash records kept.
pub const KEEP: usize = 20;
/// Prefix of crash record file names.
pub const PREFIX: &str = "crash-";

static SEQ: AtomicU32 = AtomicU32::new(0);

/// Installs the hook; the default hook (stderr) still runs after it.
pub fn install(paths: &Paths) {
    let dir = paths.log_dir();
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let record = record(info);
        tracing::error!(target: "panic", "{}", record.lines().take(4).collect::<Vec<_>>().join(" | "));
        if let Some(dir) = &dir {
            let _ = write(dir, &record);
        }
        previous(info);
    }));
}

fn record(info: &std::panic::PanicHookInfo<'_>) -> String {
    let message = info
        .payload()
        .downcast_ref::<&str>()
        .map(|s| (*s).to_owned())
        .or_else(|| info.payload().downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "(non-text panic payload)".into());
    let thread = std::thread::current();
    let mut out = String::new();
    let _ = writeln!(out, "khandaq-agent {} panicked", env!("CARGO_PKG_VERSION"));
    let _ = writeln!(out, "thread: {}", thread.name().unwrap_or("<unnamed>"));
    let _ = writeln!(out, "message: {message}");
    if let Some(l) = info.location() {
        let _ = writeln!(out, "location: {}:{}:{}", l.file(), l.line(), l.column());
    }
    let _ = writeln!(out, "time: {}", khandaq_time::UtcTimestamp::now().to_rfc3339());
    let _ = writeln!(out, "os: {} {}", std::env::consts::OS, std::env::consts::ARCH);
    if let Some(base) = image_base() {
        let _ = writeln!(out, "image base: {base:#x}");
    }
    let _ = writeln!(out, "\nbacktrace:\n{}", std::backtrace::Backtrace::force_capture());
    out
}

#[cfg(windows)]
fn image_base() -> Option<usize> {
    // SAFETY: GetModuleHandleW(NULL) returns this executable's handle, which
    // is its load address; nothing is freed.
    let module = unsafe { windows::Win32::System::LibraryLoader::GetModuleHandleW(None) }.ok()?;
    Some(module.0 as usize)
}

#[cfg(not(windows))]
fn image_base() -> Option<usize> {
    None
}

fn write(dir: &Arc<Dir>, record: &str) -> std::io::Result<()> {
    let name =
        format!("{PREFIX}{}-{}.txt", khandaq_time::UtcTimestamp::now().strftime("%Y%m%dT%H%M%SZ"), SEQ.fetch_add(1, Ordering::Relaxed));
    let mut f = dir.append(&name)?;
    f.write_all(record.as_bytes())?;
    prune(dir);
    Ok(())
}

fn prune(dir: &Dir) {
    let Ok(names) = dir.list() else { return };
    let mut crashes: Vec<String> =
        names.into_iter().filter_map(|n| n.into_string().ok()).filter(|n| n.starts_with(PREFIX) && n.ends_with(".txt")).collect();
    crashes.sort();
    let excess = crashes.len().saturating_sub(KEEP);
    for old in &crashes[..excess] {
        let _ = dir.remove_file(old);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_panic_leaves_a_record_and_old_ones_are_pruned() {
        let base = std::env::temp_dir().join(format!("khandaq-crash-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        for i in 0..KEEP + 3 {
            std::fs::write(base.join(format!("{PREFIX}20200101T0000{i:02}Z-0.txt")), "old").unwrap();
        }
        let dir = Arc::new(crate::dir::open(&base).unwrap());
        let hook_dir = dir.clone();
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            let _ = write(&hook_dir, &record(info));
        }));
        let _ = std::thread::Builder::new().name("boom".into()).spawn(|| panic!("test panic 42")).unwrap().join();
        std::panic::set_hook(previous);

        let mut names: Vec<String> =
            std::fs::read_dir(&base).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
        names.sort();
        // The hook is process-wide, so a panic in a parallel test may add a record too.
        assert_eq!(names.len(), KEEP);
        assert!(!names.iter().any(|n| n.contains("T000000Z")), "the oldest records went first");
        let newest = names
            .iter()
            .map(|n| std::fs::read_to_string(base.join(n)).unwrap())
            .find(|t| t.contains("test panic 42"))
            .expect("a record of the test panic");
        assert!(newest.contains("message: test panic 42"), "{newest}");
        assert!(newest.contains("thread: boom"));
        assert!(newest.contains("location: "));
        drop(dir);
        std::fs::remove_dir_all(&base).unwrap();
    }
}
