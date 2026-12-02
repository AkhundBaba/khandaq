//! Graceful shutdown on Unix: SIGTERM (systemd stop) and SIGINT (Ctrl+C)
//! become `Command::Stop`, so the agent finishes the current tick, closes the
//! database and removes its socket. A second signal exits immediately.

use std::io;
use std::sync::mpsc::Sender;

use crate::agent::Command;

/// Blocks SIGTERM and SIGINT and hands them to a dedicated `sigwait` thread.
/// Call before any other thread is spawned: threads inherit the signal mask,
/// and a thread that has not blocked them would take the default action
/// (terminate). Child processes get a clean mask from `std::process`.
pub fn forward_to(commands: Sender<Command>) -> io::Result<()> {
    // SAFETY: sigset_t is plain data initialised by sigemptyset before use.
    let set = unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGTERM);
        libc::sigaddset(&mut set, libc::SIGINT);
        let rc = libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc));
        }
        set
    };
    std::thread::Builder::new().name("signals".into()).spawn(move || {
        let mut stopping = false;
        loop {
            let mut sig = 0;
            // SAFETY: `set` lives on this thread's stack for the whole loop.
            if unsafe { libc::sigwait(&set, &mut sig) } != 0 {
                continue;
            }
            if stopping {
                tracing::warn!(signal = sig, "second signal; exiting now");
                std::process::exit(128 + sig);
            }
            tracing::info!(signal = sig, "stop requested; finishing the current scan");
            stopping = true;
            let _ = commands.send(Command::Stop);
        }
    })?;
    Ok(())
}
