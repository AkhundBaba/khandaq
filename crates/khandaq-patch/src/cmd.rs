//! Running package managers with explicit arguments and a time limit.
//!
//! Never goes through a shell: every call is a program plus an argument list.
//! Both output streams are captured so they can go into the outcome detail.
//!
//! Each child runs in its own kill group: a Windows Job Object with
//! kill-on-close, or a new process group on Linux. A timeout kills the whole
//! tree (installers start installers), and output is only waited for until a
//! deadline, so a grandchild that keeps a pipe open cannot hang the caller.

use std::io::{ErrorKind, Read};
use std::process::{Command, Stdio};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

/// After the process ends (or is killed), how long to wait for the rest of
/// its output.
const DRAIN: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Output {
    /// Exit code; `None` when the process was killed by a signal.
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

impl Output {
    pub fn success(&self) -> bool {
        self.code == Some(0)
    }

    /// The last few non-empty lines of both streams, for an outcome detail.
    pub fn tail(&self, lines: usize) -> String {
        let all: Vec<&str> = self
            .stdout
            .lines()
            .chain(self.stderr.lines())
            .map(|l| l.rsplit('\r').next().unwrap_or(l).trim())
            .filter(|l| !l.is_empty() && !is_spinner(l))
            .collect();
        all[all.len().saturating_sub(lines)..].join("\n")
    }
}

/// winget draws a spinner and progress bars that carry no information.
pub fn is_spinner(line: &str) -> bool {
    line.chars().all(|c| "-\\|/ █▒".contains(c)) || line.contains("██") || line.contains("▒▒")
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunError {
    /// The program is not installed.
    NotFound(String),
    Failed(String),
    TimedOut(String, Duration),
}

impl std::fmt::Display for RunError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RunError::NotFound(p) => write!(f, "{p} is not installed"),
            RunError::Failed(e) => f.write_str(e),
            RunError::TimedOut(p, t) => write!(f, "{p} did not finish within {} s", t.as_secs()),
        }
    }
}

/// Runs `program args…` with `env` added, killing it after `timeout`.
pub fn run(program: &str, args: &[&str], env: &[(&str, &str)], timeout: Duration) -> Result<Output, RunError> {
    let mut command = Command::new(program);
    command.args(args).envs(env.iter().copied());
    run_command(command, timeout)
}

/// [`run`] for commands that change the system: outside the agent's
/// sandbox on Linux (`khandaq_core::host_exec`).
pub fn run_change(program: &str, args: &[&str], env: &[(&str, &str)], timeout: Duration) -> Result<Output, RunError> {
    let mut command = Command::new(program);
    command.args(args).envs(env.iter().copied());
    run_command(khandaq_core::host_exec::outside_agent_sandbox(command), timeout)
}

pub fn run_command(command: Command, timeout: Duration) -> Result<Output, RunError> {
    run_streaming(command, timeout, &mut |_| {})
}

/// Like [`run_command`], calling `on_line` with each stdout line as it
/// arrives (lines end at `\n` or `\r`, so progress redraws count).
pub fn run_streaming(mut command: Command, timeout: Duration, on_line: &mut dyn FnMut(&str)) -> Result<Output, RunError> {
    let program = command.get_program().to_string_lossy().into_owned();
    group::prepare(&mut command);
    let mut child = match command.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn() {
        Ok(child) => child,
        Err(err) if err.kind() == ErrorKind::NotFound => return Err(RunError::NotFound(program)),
        Err(err) => return Err(RunError::Failed(format!("{program}: {err}"))),
    };
    // Dropped (and the tree killed) however this function returns.
    let tree = group::Tree::adopt(&child);
    let (tx, rx) = mpsc::channel::<Chunk>();
    let mut readers = 0;
    if let Some(s) = child.stdout.take() {
        spawn_reader(Box::new(s), Stream::Out, tx.clone());
        readers += 1;
    }
    if let Some(s) = child.stderr.take() {
        spawn_reader(Box::new(s), Stream::Err, tx.clone());
        readers += 1;
    }
    drop(tx);

    let deadline = Instant::now() + timeout;
    let mut collected = Collected::default();
    let mut status = None;
    let mut timed_out = false;
    loop {
        match rx.recv_timeout(Duration::from_millis(100)) {
            Ok(chunk) => {
                if collected.take(chunk, on_line) {
                    readers -= 1;
                }
            }
            Err(RecvTimeoutError::Disconnected) => readers = 0,
            Err(RecvTimeoutError::Timeout) => {}
        }
        if status.is_none() {
            match child.try_wait() {
                Ok(Some(s)) => status = Some(s),
                Ok(None) if Instant::now() < deadline => {}
                Ok(None) => {
                    timed_out = true;
                    tree.kill(&mut child);
                    status = child.wait().ok();
                }
                Err(e) => {
                    tree.kill(&mut child);
                    return Err(RunError::Failed(format!("{program}: {e}")));
                }
            }
        }
        if status.is_some() && (readers == 0 || timed_out) {
            break;
        }
    }
    // The process is gone; whatever it left in the pipes arrives quickly.
    // A grandchild holding them open is killed with the tree below.
    tree.kill(&mut child);
    let drain_until = Instant::now() + DRAIN;
    while readers > 0 {
        let left = drain_until.saturating_duration_since(Instant::now());
        match rx.recv_timeout(left) {
            Ok(chunk) => {
                if collected.take(chunk, on_line) {
                    readers -= 1;
                }
            }
            Err(_) => break,
        }
    }
    collected.flush(on_line);
    if timed_out {
        return Err(RunError::TimedOut(program, timeout));
    }
    Ok(Output { code: status.and_then(|s| s.code()), stdout: collected.out, stderr: collected.err })
}

#[derive(Clone, Copy)]
enum Stream {
    Out,
    Err,
}

enum Chunk {
    Data(Stream, Vec<u8>),
    Closed,
}

fn spawn_reader(mut stream: Box<dyn Read + Send>, which: Stream, tx: mpsc::Sender<Chunk>) {
    thread::spawn(move || {
        let mut buf = [0u8; 8192];
        loop {
            match stream.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if tx.send(Chunk::Data(which, buf[..n].to_vec())).is_err() {
                        return;
                    }
                }
            }
        }
        let _ = tx.send(Chunk::Closed);
    });
}

#[derive(Default)]
struct Collected {
    out_bytes: Vec<u8>,
    err_bytes: Vec<u8>,
    out: String,
    err: String,
    /// Bytes of the stdout line not yet passed to `on_line`.
    pending: Vec<u8>,
}

impl Collected {
    /// Returns true when a stream closed.
    fn take(&mut self, chunk: Chunk, on_line: &mut dyn FnMut(&str)) -> bool {
        match chunk {
            Chunk::Closed => {
                self.out = String::from_utf8_lossy(&self.out_bytes).into_owned();
                self.err = String::from_utf8_lossy(&self.err_bytes).into_owned();
                true
            }
            Chunk::Data(Stream::Err, bytes) => {
                self.err_bytes.extend_from_slice(&bytes);
                self.err = String::from_utf8_lossy(&self.err_bytes).into_owned();
                false
            }
            Chunk::Data(Stream::Out, bytes) => {
                self.out_bytes.extend_from_slice(&bytes);
                self.out = String::from_utf8_lossy(&self.out_bytes).into_owned();
                for b in bytes {
                    if b == b'\n' || b == b'\r' {
                        self.emit(on_line);
                    } else {
                        self.pending.push(b);
                    }
                }
                false
            }
        }
    }

    fn emit(&mut self, on_line: &mut dyn FnMut(&str)) {
        if !self.pending.is_empty() {
            let line = String::from_utf8_lossy(&self.pending).into_owned();
            self.pending.clear();
            let line = line.trim();
            if !line.is_empty() {
                on_line(line);
            }
        }
    }

    fn flush(&mut self, on_line: &mut dyn FnMut(&str)) {
        self.emit(on_line);
        self.out = String::from_utf8_lossy(&self.out_bytes).into_owned();
        self.err = String::from_utf8_lossy(&self.err_bytes).into_owned();
    }
}

#[cfg(windows)]
mod group {
    use std::os::windows::io::AsRawHandle;
    use std::process::{Child, Command};

    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JobObjectExtendedLimitInformation, SetInformationJobObject, TerminateJobObject,
    };

    pub fn prepare(_: &mut Command) {}

    /// A Job Object holding the child and everything it starts. Closing the
    /// handle kills them all (kill-on-close), so a panic or early return in
    /// the caller cannot leave an installer running.
    pub struct Tree(Option<HANDLE>);

    impl Tree {
        pub fn adopt(child: &Child) -> Self {
            // SAFETY: a fresh unnamed job; the child handle is valid while `child` lives.
            // The child runs briefly before it is assigned; package managers
            // start their own children well after that.
            unsafe {
                let Ok(job) = CreateJobObjectW(None, None) else { return Self(None) };
                let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
                info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
                let set = SetInformationJobObject(
                    job,
                    JobObjectExtendedLimitInformation,
                    &info as *const _ as *const _,
                    size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                );
                let process = HANDLE(child.as_raw_handle());
                if set.is_err() || AssignProcessToJobObject(job, process).is_err() {
                    tracing::debug!("could not put a child process in a job object; only it is killed on timeout");
                    let _ = CloseHandle(job);
                    return Self(None);
                }
                Self(Some(job))
            }
        }

        pub fn kill(&self, child: &mut Child) {
            if let Some(job) = self.0 {
                // SAFETY: the job handle is owned by `self`.
                unsafe {
                    let _ = TerminateJobObject(job, 1);
                }
            }
            let _ = child.kill();
        }
    }

    impl Drop for Tree {
        fn drop(&mut self) {
            if let Some(job) = self.0.take() {
                // SAFETY: closed once; kill-on-close ends anything still in it.
                unsafe {
                    let _ = CloseHandle(job);
                }
            }
        }
    }
}

#[cfg(unix)]
mod group {
    use std::os::unix::process::CommandExt;
    use std::process::{Child, Command};

    /// The child leads a new process group, so the whole tree can be signalled.
    pub fn prepare(command: &mut Command) {
        command.process_group(0);
    }

    pub struct Tree(i32);

    impl Tree {
        pub fn adopt(child: &Child) -> Self {
            Self(child.id() as i32)
        }

        pub fn kill(&self, child: &mut Child) {
            // SAFETY: signals the group the child leads; ESRCH once it is gone.
            unsafe {
                libc::kill(-self.0, libc::SIGKILL);
            }
            let _ = child.kill();
        }
    }

    impl Drop for Tree {
        fn drop(&mut self) {
            // Anything the child left behind in its group.
            unsafe {
                libc::kill(-self.0, libc::SIGKILL);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tail_skips_spinners_and_blank_lines() {
        let o = Output {
            code: Some(0),
            stdout: "   - \r   \\ \r\nFound Git [Git.Git]\n  ██████▒▒▒▒  40 MB / 60 MB\n\nSuccessfully installed\n".into(),
            stderr: String::new(),
        };
        assert_eq!(o.tail(2), "Found Git [Git.Git]\nSuccessfully installed");
    }

    #[test]
    fn missing_program_is_not_found() {
        let e = run("khandaq-no-such-program", &[], &[], Duration::from_secs(5)).unwrap_err();
        assert!(matches!(e, RunError::NotFound(_)));
    }

    #[test]
    fn collects_lines_split_on_cr_and_lf() {
        let mut c = Collected::default();
        let mut lines = Vec::new();
        let mut on = |l: &str| lines.push(l.to_string());
        c.take(Chunk::Data(Stream::Out, b"one\r\ntw".to_vec()), &mut on);
        c.take(Chunk::Data(Stream::Out, b"o\r 30%\rthree".to_vec()), &mut on);
        c.take(Chunk::Data(Stream::Err, b"oops\n".to_vec()), &mut on);
        c.flush(&mut on);
        assert_eq!(lines, ["one", "two", "30%", "three"]);
        assert_eq!(c.err, "oops\n");
        assert!(c.out.starts_with("one\r\ntwo"));
    }

    fn shell(script: &str) -> Command {
        if cfg!(windows) {
            let mut c = Command::new("cmd");
            c.args(["/C", script]);
            c
        } else {
            let mut c = Command::new("sh");
            c.args(["-c", script]);
            c
        }
    }

    #[test]
    fn exit_code_and_output() {
        let out = run_command(shell("echo hello&& exit 3"), Duration::from_secs(20)).unwrap();
        assert_eq!(out.code, Some(3));
        assert!(out.stdout.contains("hello"));
    }

    /// A child that starts a grandchild holding the pipes open: the timeout
    /// kills the whole tree and returns at once instead of waiting on the pipes.
    #[test]
    fn timeout_kills_the_tree_and_does_not_wait_for_grandchildren() {
        let script = if cfg!(windows) { "ping -n 30 127.0.0.1 >nul | ping -n 30 127.0.0.1" } else { "sleep 30 & sleep 30" };
        let started = Instant::now();
        let err = run_command(shell(script), Duration::from_millis(800)).unwrap_err();
        assert!(matches!(err, RunError::TimedOut(..)), "{err:?}");
        assert!(started.elapsed() < Duration::from_secs(12), "took {:?}", started.elapsed());
    }

    #[test]
    fn streams_lines_as_they_arrive() {
        let mut seen = Vec::new();
        let out = run_streaming(shell("echo a&& echo b"), Duration::from_secs(20), &mut |l| seen.push(l.to_string())).unwrap();
        assert!(out.success());
        assert_eq!(seen, ["a", "b"]);
    }
}
