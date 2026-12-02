//! Running a helper program (winget, snap, apt-get) with a time limit.

use std::io::{ErrorKind, Read};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

/// Runs `command` and returns its stdout. `Ok(None)` when the program is not
/// installed; `Err` when it could not start or did not finish within `timeout`.
pub fn output(command: &mut Command, timeout: Duration) -> Result<Option<String>, String> {
    Ok(output_with_code(command, timeout)?.map(|(_, stdout)| stdout))
}

/// Like [`output`], with the exit code (`None` when killed by a signal).
pub fn output_with_code(command: &mut Command, timeout: Duration) -> Result<Option<(Option<i32>, String)>, String> {
    let program = command.get_program().to_string_lossy().into_owned();
    let mut child = match command.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn() {
        Ok(child) => child,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(format!("{program}: {err}")),
    };
    let mut stdout = child.stdout.take().ok_or("no stdout")?;
    let reader = thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stdout.read_to_end(&mut buf);
        buf
    });
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(100)),
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("{program} did not finish within {} s", timeout.as_secs()));
            }
            Err(err) => return Err(err.to_string()),
        }
    };
    let bytes = reader.join().map_err(|_| "reader thread panicked")?;
    Ok(Some((status.code(), String::from_utf8_lossy(&bytes).into_owned())))
}
