//! One app per person on Linux, like `winshell` on Windows: a second start
//! hands its arguments to the running app over a Unix socket and exits, so
//! there is never a second window or tray icon.
//!
//! Both files live in a folder only this person can use: `$XDG_RUNTIME_DIR`
//! on Linux (mode 0700), and on macOS, which has none, the per-user
//! `$TMPDIR` under /var/folders. Without either there is no safe place for
//! them, and every start runs on its own.

use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::Duration;

use tauri::AppHandle;

/// Held for the life of the process: whoever holds it is the running app.
static LOCK: OnceLock<File> = OnceLock::new();

fn base(demo: bool) -> Option<PathBuf> {
    let macos_tmp = || if cfg!(target_os = "macos") { std::env::var_os("TMPDIR") } else { None };
    let dir = PathBuf::from(std::env::var_os("XDG_RUNTIME_DIR").or_else(macos_tmp)?);
    dir.is_dir().then(|| dir.join(if demo { "al-khandaq-app-demo" } else { "al-khandaq-app" }))
}

fn socket_path(demo: bool) -> Option<PathBuf> {
    base(demo).map(|b| b.with_extension("sock"))
}

/// True if another app instance holds the lock.
pub fn already_running(demo: bool) -> bool {
    let Some(lock_path) = base(demo).map(|b| b.with_extension("lock")) else { return false };
    let Ok(file) = OpenOptions::new().create(true).truncate(false).write(true).open(&lock_path) else { return false };
    match file.try_lock() {
        Ok(()) => {
            let _ = LOCK.set(file);
            false
        }
        Err(std::fs::TryLockError::WouldBlock) => true,
        Err(std::fs::TryLockError::Error(e)) => {
            tracing::warn!("single-instance lock unavailable: {e}");
            false
        }
    }
}

/// Hands `args` to the running instance. False when it is not listening (yet).
pub fn forward(args: &[String], demo: bool) -> bool {
    let Some(path) = socket_path(demo) else { return false };
    let Ok(mut stream) = UnixStream::connect(path) else { return false };
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let mut text = args.join("\n");
    text.push_str("\n\0\n");
    stream.write_all(text.as_bytes()).is_ok()
}

/// Listens for later starts; call once, from the instance that holds the lock.
pub fn install(app: &AppHandle, demo: bool, on_args: impl Fn(&AppHandle, Vec<String>) + Send + Sync + 'static) {
    if LOCK.get().is_none() {
        return;
    }
    let Some(path) = socket_path(demo) else { return };
    // Left over from an instance that ended without cleaning up: we hold the
    // lock, so nobody else is listening on it.
    let _ = std::fs::remove_file(&path);
    let listener = match UnixListener::bind(&path) {
        Ok(l) => l,
        Err(e) => {
            tracing::warn!("cannot listen for a second start: {e}");
            return;
        }
    };
    let app = app.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let mut args = Vec::new();
            for line in BufReader::new(stream).lines().take(64) {
                let Ok(line) = line else { break };
                if line == "\0" {
                    break;
                }
                if !line.is_empty() {
                    args.push(line);
                }
            }
            on_args(&app, args);
        }
    });
}
